#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""GATE 2：比对两份执行签名，给出 gate 判定。

执行签名 = 每样本 N 个函数的 (ea, insn 数, 终止原因, 返回值, 写内存, 产出字符串)。
`tmp/probe_exec_sig2.py` 每次跑产生一份；两份必须逐函数一致，否则说明
模拟行为漂移（换 unicorn 版本、改 hook、改内存补页策略都会触发）。

用法:
  python tmp/gate_diff_sig.py                      # 默认比 tmp/sig_old.json vs tmp/sig_new.json
  python tmp/gate_diff_sig.py A.json B.json        # 比指定的两份

2026-12-12 修：原实现裸跑直接 `IndexError: list index out of range`，
因为 `sys.argv[1]` / `sys.argv[2]` 没有默认值，而 `tmp/run_all_gates.py`
是以「无参数」形式调它的 —— 于是这条 gate 在全量回归里**永远是红的**，
且红的原因与它要验的东西（签名漂移）毫无关系。一条只会因为
「调用方式不对」而失败的 gate，等于没有这条 gate。

同时补一个**阴性对照**：把其中一份的一个函数签名改掉，比对器必须报 FAIL。
没有这一步就无法区分「48/48 一致」与「比对器根本没比」（比如 so 键名
不匹配导致两边都是空列表 —— 那种情况也会打印 0/0 一致并判 PASS）。
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def compare(old, new, verbose=True):
    """返回 (ok, total, detail_lines)。ok=False 表示存在不一致或数量不等。"""
    ok = True
    total = 0
    lines = []
    keys = sorted(set(old.get("so") or {}) | set(new.get("so") or {}))
    if not keys:
        # 两份签名都没有 so 键 —— 不能判 PASS（那是「没比」而不是「一致」）
        return False, 0, ["两份签名的 so 集合都为空，无法比对"]
    for so in keys:
        a = (old.get("so") or {}).get(so) or []
        b = (new.get("so") or {}).get(so) or []
        if len(a) != len(b):
            lines.append("%-20s 函数数不同 old=%d new=%d" % (so, len(a), len(b)))
            ok = False
            continue
        bad = []
        for i, (x, y) in enumerate(zip(a, b)):
            total += 1
            if x != y:
                bad.append((i, x, y))
        lines.append("%-20s %d/%d 一致%s"
                     % (so, len(a) - len(bad), len(a),
                        "" if not bad else "  <-- FAIL"))
        if verbose:
            for i, x, y in bad[:8]:
                lines.append("   [#%d ea=0x%x] old=%s" % (i, x[0], x[1:]))
                lines.append("                new=%s" % (y[1:],))
        ok = ok and not bad
    return ok, total, lines


def main():
    args = sys.argv[1:]
    if len(args) >= 2:
        p_old, p_new = args[0], args[1]
    else:
        p_old = os.path.join(HERE, "sig_old.json")
        p_new = os.path.join(HERE, "sig_new.json")

    for p in (p_old, p_new):
        if not os.path.isfile(p):
            print("SKIP  签名文件不在场: %s" % p)
            print("GATE 2 = SKIP  (0 个函数签名)")
            return 0

    old = json.load(open(p_old, encoding="utf-8"))
    new = json.load(open(p_new, encoding="utf-8"))
    print("old module = %s" % old.get("module"))
    print("new module = %s" % new.get("module"))
    print()

    ok, total, lines = compare(old, new)
    for ln in lines:
        print(ln)
    print()

    # ── 阴性对照：改掉一个函数签名，比对器必须报 FAIL ──────────────────
    # 判据的价值上限 = 它的阳性验证强度。上面那句 "48/48 一致" 只有在
    # 「比对器确实能看见差异」时才是一个结论；否则它和「空比对」同形。
    import copy
    mut = copy.deepcopy(new)
    mutated = None
    for so, rows in (mut.get("so") or {}).items():
        if rows:
            tup = list(rows[0])
            # 只改 ea，改动最小且必然被 x != y 捕获
            tup[0] = int(tup[0]) + 4
            rows[0] = tuple(tup)
            mutated = so
            break
    if mutated is None:
        print("  FAIL 造不出阴性对照（签名里没有可比对的函数）")
        print("\nGATE 2 = FAIL")
        return 1
    mok, mtotal, _ = compare(old, mut, verbose=False)
    if mok:
        print("  FAIL 阴性对照未被捕获：改动 %s 的一个函数签名后，比对器仍判一致"
              % mutated)
        print("\nGATE 2 = FAIL")
        return 1
    print("  PASS 阴性对照被捕获：改 %s 的一个 ea 后比对器判 FAIL（%d 个签名参与）"
          % (mutated, mtotal))

    print("\nGATE 2 = %s  (%d 个函数签名)" % ("PASS" if ok else "FAIL", total))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
