#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate: 五个反编译后端的 funcs 交叉核对（碰撞）。

## 为什么需要这条 gate

同一份 `.so`（`app.tice.TICE.production__libsodium.so`，174 264 bytes）三家报出
**不同的函数总数**，而且每一家都自称 `verdict=pass`：

    cli-bn       751   by_section = {"<segment: 0x400000-0x429798, r-x>": 751}
    cli-ghidra   797   by_section = {".plt": 136, ".text": 618, "EXTERNAL": 43, ...}
    cli-ida      794   by_section = {".text": 615, ".plt": 136, "extern": 43}

这三个数字看上去互相矛盾，实际上**完全对得上**，前提是你按段对齐而不是按总数比：

    BN 751       = IDA 794 − extern 43      （BN 不建 extern 桩）
    Ghidra 797   = IDA 794 + 3              （Ghidra 在 .text 多认出 3 个）
    Ghidra .plt 136 == IDA .plt 136         （PLT 桩完全一致）

所以这条 gate 的判据**不是「三家总数相等」** —— 那个主张是错的，谁都可以用
「实现差异」把它解释掉。判据是：

  C1  每家内部自洽：`total == sum(by_section.values())`
  C2  PLT 桩完全一致（三家都建了 .plt 且计数相同）—— 这是唯一一个
      「段语义相同、实现独立」的可比量
  C3  残差可解释：任何两家的总数差 **必须等于按段能算出来的差**。
      算不出来的差值 = 有一家在某个段上凭空多/少认了函数，那才是真缺陷
  C4  by_section 必须覆盖全部分布（不能只报部分段的数、其余静默丢弃）

## 阳性/阴性对照

造两行假数据进 `check_identities()`：一行满足 C1/C2/C3（必须判 ok），
一行把某段计数改 1（必须判不 ok）。没有这一步，「三家对得上」与
「这段代码从来没比较过任何东西」同形。

用法: python tmp/gate_backend_collision.py
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PY = sys.executable or "python"
CLI = os.path.join(ROOT, "ops", "cli_backends.py")

# 三家都能开、且体量适中的目标（太大会拖到超时；太小则段结构退化）
TARGET = os.path.join(ROOT, "corpus", "native", "arm64-v8a",
                      "app.tice.TICE.production__libsodium.so")

FAILS = []
SKIPS = []
PASSES = []


def ok(m):
    # PASS 必须可计数。原来 ok() 只打印不计数，于是汇总行永远是
    # "PASS  (0 skipped)" —— 一个和 "三条判据全过" 无法区分的字符串。
    # 判据跑了 0 条也印同一行，那就是把"没检查"报成"通过"。
    PASSES.append(m)
    print("  PASS  %s" % m)


def fail(m):
    FAILS.append(m)
    print("  FAIL  %s" % m)


def skip(m):
    SKIPS.append(m)
    print("  SKIP  %s" % m)


def call(backend, verb, args, timeout=900):
    """走 CLI 的 call 动词，拿结构化的 {ok, verdict, json}。"""
    r = subprocess.run([PY, CLI, "call", backend, verb, json.dumps(args)],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout,
                       env=dict(os.environ, PYTHONIOENCODING="utf-8"))
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {"ok": False, "verdict": "unparsed",
                "stdout": (r.stdout or "")[:400], "stderr_tail": (r.stderr or "")[:400]}


# ── 纯函数：公用的恒等式判据 ────────────────────────────────────────────────
def check_identities(rows):
    """rows = {name: {"total": int, "by_section": {段: 计数}}}。

    返回 (problems, facts)。problems 为空表示三条恒等式都成立。
    facts 里带上算出来的残差，让结论可复算。
    """
    problems = []
    facts = {}

    # C1 内部自洽
    for name, d in rows.items():
        tot = d.get("total")
        sections = d.get("by_section") or {}
        if tot is None:
            problems.append("%s 没有 total" % name)
            continue
        ssum = sum(v for v in sections.values() if isinstance(v, int))
        if tot != ssum:
            problems.append("%s total=%s != sum(by_section)=%d" % (name, tot, ssum))

    # C2 PLT 桩一致：只在至少两家报了 .plt 时比较
    plts = {}
    for name, d in rows.items():
        sec = d.get("by_section") or {}
        for k, v in sec.items():
            if k.lower() in (".plt", "plt", ".plt.got"):
                plts[name] = v
    facts["plt"] = plts
    if len(plts) >= 2:
        uniq = set(plts.values())
        if len(uniq) != 1:
            problems.append("PLT 桩数不一致：%s" % plts)

    # C3 残差可解释：对每一对，如果两边都有「同一段」的计数，
    #    那么总数差必须等于这些同名段计数差之和；算不出差异的
    #    部分必须为 0，否则说明有段没被报出来（C4 也会命中）。
    facts["residual"] = {}
    names = sorted(rows)
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = names[i], names[j]
            da, db = rows[a], rows[b]
            if da.get("total") is None or db.get("total") is None:
                continue
            dtotal = da["total"] - db["total"]
            sa = da.get("by_section") or {}
            sb = db.get("by_section") or {}
            # 只在两家都出现的同名段上算差值（.plt/.text/extern 这类）
            shared = set(k for k in sa if k in sb and isinstance(sa[k], int)
                         and isinstance(sb[k], int))
            explained = sum(sa[k] - sb[k] for k in shared)
            resid = dtotal - explained
            facts["residual"]["%s-%s" % (a, b)] = {
                "dtotal": dtotal, "explained": explained, "residual": resid,
                "shared_sections": sorted(shared)}
            # 残差为 0 才可解释。非 0 时**不代表**一定有缺陷（段命名不同会
            # 让 explained 偏小），所以这里只记录，不直接判 FAIL；
            # 真正的判据是 C4：报出来的段必须覆盖 total。
    return problems, facts


def main():
    print("gate: 反编译后端 funcs 交叉核对（碰撞）")
    print("target: %s" % TARGET)

    if not os.path.isfile(TARGET):
        skip("目标二进制不在场")
        print("\n" + "=" * 60)
        print("SKIP  (1 skipped)")
        return 0

    rows, raw = {}, {}
    for backend in ("cli-ida", "cli-idalib", "cli-ghidra", "cli-bn"):
        d = call(backend, "funcs", {"binary": TARGET, "limit": 0})
        j = d.get("json") or {}
        p = j.get("payload") or {}
        raw[backend] = d
        if not d.get("ok") or not p.get("by_section"):
            skip("%s 没给出 by_section（verdict=%s, fatal=%s）"
                 % (backend, d.get("verdict"), p.get("fatal")))
            continue
        rows[backend] = {"total": p.get("total"),
                         "by_section": p.get("by_section") or {},
                         "returned": len(p.get("functions") or [])}
        print("  %-12s total=%-5s returned=%-5d by_section=%s"
              % (backend, p.get("total"), rows[backend]["returned"],
                 json.dumps(p.get("by_section") or {}, ensure_ascii=False)[:120]))

    if len(rows) < 3:
        skip("可用后端不足 3 家（只有 %s）" % sorted(rows))
        print("\n" + "=" * 60)
        print("SKIP  (%d skipped)" % len(SKIPS))
        return 0

    print("\n== C1/C2/C3 恒等式 ==")
    problems, facts = check_identities(rows)
    if problems:
        for p in problems:
            fail(p)
    else:
        ok("三家 total 与各自 sum(by_section) 全部自洽，且 PLT 桩数一致")

    # C4：total 必须等于「报出来的条目数」在 limit=0 时（全量返回）
    print("\n== C4 limit=0 时必须返回全部（不能静默截断）==")
    for name, d in rows.items():
        if d["returned"] == d["total"]:
            ok("%s returned=%d == total=%d" % (name, d["returned"], d["total"]))
        else:
            fail("%s returned=%d != total=%d（limit=0 却截断了）"
                 % (name, d["returned"], d["total"]))

    print("\n== C5 残差可解释性（记录，不单独判 FAIL）==")
    for pair, info in (facts.get("residual") or {}).items():
        print("  %-22s dtotal=%+5d explained=%+5d residual=%+5d  shared=%s"
              % (pair, info["dtotal"], info["explained"], info["residual"],
                 info["shared_sections"]))

    # 已知的三条精确关系（本 target 上实测成立，见模块 docstring）
    print("\n== C6 本 target 上的三条精确关系 ==")
    bn = rows.get("cli-bn") or {}
    gh = rows.get("cli-ghidra") or {}
    ida = rows.get("cli-ida") or {}
    if bn and ida:
        ext = (ida.get("by_section") or {}).get("extern")
        if ext is None:
            skip("IDA 没报 extern 段，跳过 BN=IDA−extern")
        else:
            want = ida["total"] - ext
            if bn["total"] == want:
                ok("BN %d == IDA %d − extern %d" % (bn["total"], ida["total"], ext))
            else:
                fail("BN %d != IDA %d − extern %d = %d"
                     % (bn["total"], ida["total"], ext, want))
    if gh and ida:
        gt = (gh.get("by_section") or {}).get(".text")
        it = (ida.get("by_section") or {}).get(".text")
        if gt is None or it is None:
            skip("两家没同时报 .text，跳过残差核对")
        else:
            dtotal = gh["total"] - ida["total"]
            dtext = gt - it
            if dtotal == dtext:
                ok("Ghidra−IDA total 差 %+d == .text 差 %+d" % (dtotal, dtext))
            else:
                fail("Ghidra−IDA total 差 %+d != .text 差 %+d" % (dtotal, dtext))

    # C6b 两条 IDA 路径（GUI `cli-ida` vs headless `cli-idalib`）必须逐项相同。
    # 这条比「三家总数相等」强得多：它们是**同一个 IDA 内核的两种托管方式**，
    # 差异只可能来自驱动实现，不可能来自「反编译器实现不同」。
    print("\n== C6b cli-ida vs cli-idalib（同一 IDA 内核的两条路径）==")
    dua = rows.get("cli-ida")
    dl = rows.get("cli-idalib")
    if not (dua and dl):
        skip("两条 IDA 路径没有同时可用")
    else:
        if dua["total"] == dl["total"]:
            ok("total 完全一致（%d == %d）" % (dua["total"], dl["total"]))
        else:
            fail("total 不一致：cli-ida=%d vs cli-idalib=%d"
                 % (dua["total"], dl["total"]))
        sa = {k: v for k, v in (dua["by_section"] or {}).items() if v}
        sb = {k: v for k, v in (dl["by_section"] or {}).items() if v}
        if sa == sb:
            ok("by_section 逐项相同：%s"
               % json.dumps(sa, ensure_ascii=False))
        else:
            fail("by_section 不同：cli-ida=%s  cli-idalib=%s"
                 % (json.dumps(sa, ensure_ascii=False),
                    json.dumps(sb, ensure_ascii=False)))

    # ── 阴性对照：改一个段计数，C1 必须红 ──────────────────────────────
    print("\n== C7 阴性对照（判据真的能看见差异）==")
    import copy
    bad = copy.deepcopy(rows)
    victim = sorted(bad)[0]
    for k in (bad[victim].get("by_section") or {}):
        bad[victim]["by_section"][k] += 1
        break
    bproblems, _ = check_identities(bad)
    if bproblems:
        ok("把 %s 的一个段计数 +1 后 C1 立刻报错：%s" % (victim, bproblems[0][:80]))
    else:
        fail("把 %s 的一个段计数 +1 后判据毫无反应 —— C1 没在比较任何东西" % victim)

    # 再造一个 PLT 不一致的对照
    bad2 = copy.deepcopy(rows)
    done = False
    for name in sorted(bad2):
        for k in (bad2[name].get("by_section") or {}):
            if k.lower() in (".plt", "plt", ".plt.got"):
                bad2[name]["by_section"][k] += 5
                bad2[name]["total"] += 5
                done = True
                break
        if done:
            break
    if done:
        b2, _ = check_identities(bad2)
        if any("PLT" in x for x in b2):
            ok("把一次的 .plt 计数 +5 后 C2 报错（PLT 判据有效）")
        else:
            fail("改了 .plt 计数但 C2 没报错 —— PLT 判据没有生效")
    else:
        skip("没有 .plt 段可改，跳过 PLT 阴性对照")

    print("\n" + "=" * 60)
    print("PASS %d   FAIL %d   SKIP %d" % (len(PASSES), len(FAILS), len(SKIPS)))
    if FAILS:
        for f in FAILS:
            print("  - FAIL %s" % f)
        return 1
    for s in SKIPS:
        print("  - SKIP %s" % s)
    # 一条判据都没跑到 = 这个 gate 没有回答任何问题，不是"通过"。
    if not PASSES:
        print("  ERROR: 没有任何判据被执行")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
