# -*- coding: utf-8 -*-
"""gate_manifest_check —— 防止 gate 无限增殖、且防止「加了但没人管」。

门禁的成本不是抽象的：63 条全量实测 **11651 秒（194 分钟）**，前 15 条占 89.1%。
所以「再顺手加一个 gate」必须付得起三件事，否则就是往台账里塞腐烂的尸体：

  C1 有 deps      —— 它守着哪个文件。空 deps = 不知道守什么 = 无法按需选择，
                     只能在全量里混着跑，于是每次都被迫付它的钱。
  C2 有描述        —— 一句话说清判什么。没有就是将来没人敢删、也没人敢跑。
  C3 有实测耗时    —— 进了 manifest 但 cost 为空，说明从没被真的执行过。
  C4 已登记 ORDER  —— 盘上有、ORDER 里没有，是「写了但没接线」。
  C5 tier 与实测自洽 —— tier 是从 cost 推出来的，不许手改。
  C6 规模上限      —— 条数超过 BUDGET 就红，逼先删再增。
  C7 deps 指向真实文件 —— 写了一个不存在的路径 = 依赖声明是假的。
  C8 AGENTS.md 字节  —— 它有**注入上限**（实测 65244 B），超了会被宿主静默截断，
                     截断点落在半句话中间。2026-12-14 从 65240 B 压到 38278 B，
                     搬走了 7 节历史到 reports/；这条判据防止它再涨回去。
                     加在这里而不是新开一个 gate，是刻意的：加 gate 本身也有成本。

C6 是本节存在的理由。没有上限时，加 gate 的边际成本由**所有人**承担，
而收益只由加的人享受 —— 这正是 63 条里 89.1% 时间被 15 条吃掉的结构成因。

阳性对照：C6 的 BUDGET 不是拍脑袋的 63（那等于「现在这样刚好」），而是按
「fast 档能塞进 2 分钟」反推：实测 fast 档 30 条约 127 秒。上限取 72 =
现有 64 + 8 条余量，够加，但逼每次加之前想一下。
"""
import json
import os
import sys

sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "tmp", "gates.json")
RUNNER = os.path.join(ROOT, "tmp", "run_all_gates.py")
AGENTS = os.path.join(ROOT, "AGENTS.md")

# 2026-12-19：原来的单一 BUDGET=72 把两件不同的事混成一个数 —— 一条 0.1 s 的只读判据
# 与一条 60 分钟的反编译判据占同样预算，于是「先删再增」会把人推向删便宜的覆盖面、留贵的，
# 方向正好反了。改成两个各自可测的限：
#   · 默认档（每次提交真正要付的）总耗时 —— 这才是「2 分钟」那条理由在保护的东西
#   · 全量总耗时（发版才付）
# 条数上限保留为一个宽松的兜底（不是主判据），防止有人用一千条 0.01 s 的桩把台账灌满。
BUDGET = 90
FAST_BUDGET_S = 180.0     # 默认档 <= 3 分钟（实测现 128.7 s）
FULL_BUDGET_S = 14400.0   # 全量 <= 240 分钟（实测现 199 分钟）

# AGENTS.md 的注入上限实测 65244 B（65370 B 的文件被截成 65244 B）。
# 判据取 48 KB：留出 16 KB 余量，既允许加新规则，又不允许把搬走的历史塞回来。
AGENTS_BUDGET = 48 * 1024

# tier 的边界必须与 tmp/build_gate_manifest.py 的 tier() 完全一致。
TIER_EDGE = {"fast": (0, 20), "medium": (20, 200), "slow": (200, None)}

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print("  [%s] %-52s %s" % ("PASS" if cond else "FAIL", name, detail))


def order_of():
    import re
    src = open(RUNNER, encoding="utf-8").read()
    order = re.search(r'^ORDER = """(.*?)"""\.split\(\)', src, re.S | re.M)
    names = order.group(1).split()
    for m in re.finditer(r"^ORDER \+= \[(.*?)\]", src, re.S | re.M):
        names += re.findall(r'"([a-z0-9_]+)"', m.group(1))
    for m in re.finditer(r'^ORDER \+= \["([a-z0-9_]+)"\]', src, re.M):
        names.append(m.group(1))
    # OPTIONAL_GATES: registered, deliberately excluded from the default tier (a known-red gate
    # must not block everyone's commit), but still a real registration — it must appear in the
    # ledger and be runnable via --only. Counting it here stops C4 from reporting it as
    # "on disk, unregistered", which is what happened on the first attempt.
    # R51: the naive r'\[(.*?)\]' stops at the first ']' anywhere, so an entry added after a
    # comment containing brackets went unseen ("on disk, unregistered"). Anchor on the closing
    # bracket at the start of a line instead.
    m_opt = re.search(r'^OPTIONAL_GATES = \[\n(.*?)^\]', src, re.S | re.M)
    if m_opt:
        names += re.findall(r'"([a-z0-9_]+)"', m_opt.group(1))
    seen, out = set(), []
    for n in names:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def main():
    if not os.path.isfile(MANIFEST):
        print("  [FAIL] %-52s %s" % ("manifest 存在", "缺 tmp/gates.json，先跑 "
                                     "tmp/build_gate_manifest.py"))
        print("\nPASS 0   FAIL 1")
        return 1
    meta = json.load(open(MANIFEST, encoding="utf-8"))
    gates = meta["gates"]
    order = set(order_of())
    # C4 原来**只扫 *.py**。而判据本体常常是 `.mjs`（要 import 生产的 ESM），
    # `.py` 只是转发入口 —— 于是「盘上有 .mjs、但没人给它写 .py」时，
    # 本条完全看不见它：62 + 60 条断言的红/绿从来不存在于任何台账。
    # 2026-12-16 实测：9 个 .mjs 里 3 个没有 .py 入口，其中一个（skill_source）
    # 当时是**真的红的**（pass=55 fail=5），另一个（version_readers）60 条
    # 从没跑过。这与 `_git_changed` 少写 `git` 前缀是同一类缺陷：静默失效。
    #
    # 但 .mjs 不一律要求有 .py —— 有一类 .mjs 是**主门禁的子模块**：主文件
    # `import './gate_skill_onoff.mjs'` 或 `spawnSync(node, ['gate_client_runtime.mjs'])`，
    # 它自己没有独立入口，却是主门禁的一部分。判据是「是否被另一个 gate_*.mjs
    # 以文件名引用」，不是「有没有 .py」—— 后者会把合法的拆分判红。
    # 反过来，**既没有 .py 入口、也没有人引用**的 .mjs 才是真孤儿：它跑不到，
    # 也就不可能提供任何判据。
    tmp_dir = os.path.join(ROOT, "tmp")
    mjs_files = [f for f in os.listdir(tmp_dir)
                 if f.startswith("gate_") and f.endswith(".mjs")]
    # 每个 .mjs 的正文，供 C4b 判断「谁引用了谁」。
    mjs_src = {}
    for f in mjs_files:
        mjs_src[f] = open(os.path.join(tmp_dir, f), encoding="utf-8",
                          errors="replace").read()
    disk = {f[5:-3] for f in os.listdir(tmp_dir)
            if f.startswith("gate_") and f.endswith(".py")}

    no_deps = sorted(n for n, v in gates.items() if not v.get("deps"))
    check("C1 每条都有 deps", not no_deps, "空=%s" % (no_deps or "无"))

    no_desc = sorted(n for n, v in gates.items() if not (v.get("desc") or "").strip())
    check("C2 每条都有描述", not no_desc, "空=%s" % (no_desc or "无"))

    no_cost = sorted(n for n, v in gates.items() if v.get("cost") is None)
    check("C3 每条都有实测耗时", not no_cost,
          "空=%s（从没被真的执行过）" % (no_cost or "无"))

    unregistered = sorted(disk - order)
    check("C4 盘上的都已登记 ORDER", not unregistered,
          "漏=%s" % (unregistered or "无"))

    # C4b：既无 .py 入口、也不被任何别的 gate_*.mjs 引用的 .mjs = 真孤儿。
    # 它永远跑不到，所以「它是不是绿的」这个问题没有意义 —— 而这类文件一旦
    # 存在，往往是「判据写了、忘了接进来」，比红灯更危险（红灯至少有人看到）。
    mjs_orphans = []
    for f in sorted(mjs_files):
        name = f[:-4]                      # gate_x.mjs -> gate_x
        if os.path.isfile(os.path.join(tmp_dir, name + ".py")):
            continue                       # 有 .py 转发入口，已由 C4 覆盖
        # 被**别的** gate_*.mjs 引用？必须排除自身：拿 `全部正文.count(文件名) - 1`
        # 是错的 —— 它假设「每个文件正文里都提到过自己的名字」，而
        # `gate_skill_onoff.mjs` 正文一次都没提，于是被算成孤儿（C4b 第一次跑
        # 就是这么假红的）；`gate_client_runtime.mjs` 反而因为注释里写了
        # 自己的路径而侥幸通过。正确判据是「遍历别的文件找这个名字」。
        refs = sum(mjs_src[g].count(f) for g in mjs_files if g != f)
        if refs <= 0:
            mjs_orphans.append(f)
    check("C4b 没有跑不到的 .mjs 判据", not mjs_orphans,
          "孤儿=%s（既无 .py 入口，也无主门禁 import/spawn 它）"
          % (mjs_orphans or "无"))

    bad_tier = []
    for n, v in gates.items():
        c, t = v.get("cost"), v.get("tier")
        if c is None:
            continue
        lo, hi = TIER_EDGE.get(t, (None, None))
        if lo is None or c <= lo or (hi is not None and c > hi):
            bad_tier.append("%s(%s/%ss)" % (n, t, c))
    check("C5 tier 与实测自洽", not bad_tier, "不一致=%s" % (bad_tier or "无"))

    # C6a/C6b: the two limits that carry the original rationale, measured from the ledger.
    try:
        _g = json.load(open(MANIFEST, encoding="utf-8"))
        _gates = _g.get("gates") or {}
        _fast = sum((v.get("cost") or 0) for v in _gates.values() if v.get("tier") == "fast")
        _full = _g.get("total_cost") or 0
        check("C6a 默认档总耗时 <= %.0fs" % FAST_BUDGET_S, _fast <= FAST_BUDGET_S,
              "%.1fs（%d 条 fast）" % (_fast, sum(1 for v in _gates.values() if v.get("tier") == "fast")))
        check("C6b 全量总耗时 <= %.0fs" % FULL_BUDGET_S, _full <= FULL_BUDGET_S,
              "%.0fs（%.0f 分钟）" % (_full, _full / 60))
    except Exception as _ex:
        check("C6a/C6b 可计算", False, repr(_ex)[:80])
    check("C6c 条数 <= %d（兜底）" % BUDGET, len(gates) <= BUDGET,
          "现 %d 条（占比 %.0f%%）" % (len(gates), 100 * len(gates) / BUDGET))

    broken = []
    for n, v in gates.items():
        for d in v.get("deps") or []:
            if not os.path.isfile(os.path.join(ROOT, d)):
                broken.append("%s -> %s" % (n, d))
    check("C7 deps 指向真实文件", not broken, "断链=%s" % (broken or "无"))

    # C8：AGENTS.md 是每轮注入的，超上限会被宿主静默截断（截在半句话中间）。
    # 历史叙事应该搬到 reports/，本文档只留「每天都要用」的规则。
    if os.path.isfile(AGENTS):
        raw = open(AGENTS, "rb").read()
        n = len(raw)
        crlf = raw.count(b"\r\n")
        check("C8 AGENTS.md <= %d KB 且纯 LF" % (AGENTS_BUDGET // 1024),
              n <= AGENTS_BUDGET and crlf == 0,
              "%d B（余量 %d B）crlf=%d" % (n, AGENTS_BUDGET - n, crlf))

    # 成本台账：把「贵」显式报出来，别让 89.1% 藏在总数里。
    total = meta.get("total_cost") or 0
    slow = sorted(((v.get("cost") or 0), n) for n, v in gates.items())[-5:][::-1]
    print("\n  总墙钟 %.0fs（%.0f 分钟）；最贵 5 条：%s"
          % (total, total / 60, ", ".join("%s %.0fs" % (n, c) for c, n in slow)))
    print("  分档：%s" % meta.get("by_tier"))

    print("\nPASS %d   FAIL %d" % (len(PASS), len(FAIL)))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
