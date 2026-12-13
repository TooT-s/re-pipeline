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

# 64 条现存 + 8 条余量。加满之后再要加，必须先删一条。
BUDGET = 72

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
    disk = {f[5:-3] for f in os.listdir(os.path.join(ROOT, "tmp"))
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

    bad_tier = []
    for n, v in gates.items():
        c, t = v.get("cost"), v.get("tier")
        if c is None:
            continue
        lo, hi = TIER_EDGE.get(t, (None, None))
        if lo is None or c <= lo or (hi is not None and c > hi):
            bad_tier.append("%s(%s/%ss)" % (n, t, c))
    check("C5 tier 与实测自洽", not bad_tier, "不一致=%s" % (bad_tier or "无"))

    check("C6 条数 <= %d" % BUDGET, len(gates) <= BUDGET,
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
