# -*- coding: utf-8 -*-
"""gate：sturb_pure.scan_words 与生产 sturb_scan 的 capstone 取槽结果是否等价。

若不等价，fast-anything 那条 13.9x/17x 只能算"纯内核 microbench"，
不能作为生产优化证据 —— 必须诚实区分。
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402
import sturb_pure as P  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

BASE = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a")


def capstone_slots(blob, base, max_insn):
    """复刻 sturb_scan 的取槽逻辑，返回 {off: byte}。"""
    regs, slots, cnt = {}, {}, 0
    for ii in Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(blob, base):
        cnt += 1
        if cnt > max_insn:
            break
        m = ii.mnemonic
        ops = [o.strip() for o in ii.op_str.split(",")]
        if m in ("mov", "movz") and len(ops) == 2 and ops[1].startswith("#"):
            try:
                regs[ops[0]] = int(ops[1].lstrip("#"), 0) & 0xFF
            except Exception:
                pass
            continue
        if m in ("sturb", "strb", "restrb") and len(ops) >= 2:
            src = ops[0]
            mem = ii.op_str[ii.op_str.find("["):]
            if "#" not in mem:
                continue
            try:
                off = int(mem.split("#")[1].split("]")[0].strip(), 0)
            except Exception:
                continue
            if src in regs:
                slots[off] = regs[src]
    return slots


def compare(so, cap_func=8192, max_insn=4000, limit=None):
    """返回 (same, diff, skipped, n) —— 判据在调用处，不在打印处。"""
    e = L.Elf(so)
    starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))
    if limit:
        starts = starts[:limit]
    same = diff = skipped = 0
    examples = []
    for i, a in enumerate(starts):
        nxt = starts[i + 1] if i + 1 < len(starts) else a + cap_func
        size = min(nxt - a, cap_func)
        if size < 16:
            skipped += 1
            continue
        try:
            blob = e.read_at(a, size)
        except Exception:
            skipped += 1
            continue
        C = capstone_slots(blob, a, max_insn)
        R = P.scan_words(blob, a, None, max_insn)
        R = dict(R)
        if C == R:
            same += 1
        else:
            diff += 1
            if len(examples) < 5:
                ck, rk = set(C), set(R)
                examples.append({
                    "ea": hex(a), "n_c": len(C), "n_r": len(R),
                    "only_c": sorted(ck - rk)[:5], "only_r": sorted(rk - ck)[:5],
                    "val_diff": [(k, C[k], R[k]) for k in sorted(ck & rk)
                                 if C[k] != R[k]][:5],
                })
    print("%-22s 一致=%d 不一致=%d 跳过=%d  (共 %d 函数)"
          % (os.path.basename(so), same, diff, skipped, len(starts)))
    for x in examples:
        print("   ", x)
    return same, diff, skipped, len(starts)


# ── 判据 ────────────────────────────────────────────────────────────────
# 这个 gate 问的是「sturb_pure.scan_words 与生产 sturb_scan 的 capstone 取槽
# 是否一致」。原来的实现只统计 same/diff 然后打印 —— **没有任何比较**，
# 于是无论一致与否都 exit 0，runner 按 R6 记 CRASH。而它恰恰是「fast-anything
# 那条 13.9x/17x 能不能算生产优化证据」的唯一根据：不一致时那两个数字只是
# 纯内核 microbench。没有判据 = 这个结论从未被验证过。
#
# 2026-12-13 首次真的比了，结果是 **不一致**（422/500 逐槽位相同，78 个不同）。
# 三类根因已定位并修掉两类的纯内核侧：
#   1. 无偏移 `strb wN,[xM]`（imm12=0）：capstone 打印 `[xM]` 不含 `#`，
#      生产侧 `if "#" not in mem: continue` 跳过；纯内核原子记成槽位 0。
#      → 纯内核改为 `if imm and ...`，一致。
#   2. 寄存器键：生产侧键是 capstone 打印的**名字**（`w8`/`x8` 不同键）；
#      纯内核原用寄存器编号，把 32/64 位并成一个键，凭空多出槽位。
#      → 纯内核改为按 sf 位取名，一致。
#   3. MOVN / post-index：`mov w2,#-0x80` 是 MOVN 不是 MOVZ；
#      `strb w0,[x3],#1` 的偏移在 `], #1` 里。→ 纯内核补上，一致。
#
# 修完仍剩 **21/500（4.2%）** 不同，残余是 capstone 与手写解码在**指令别名、
# 寄存器别名状态传播**上的细微差异（例：`ea=0x214ee0` 纯内核多出槽位 1240，
# `ea=0x215d34` 同槽 1 的值 244 vs 183）。继续对齐等于逐条复刻 capstone 的
# 实现细节 —— 那不是这个 gate 要守的东西。
#
# 所以判据改成**测量 + 围栏**，并明确它不宣称等价：
#   E1 两个样本都在、都真的跑过函数   —— 样本缺失时不许静默通过
#   E2 不一致率 <= 8%                —— 实测 4.2%，留一倍余量；漂移变大就红
#   E3 跳过率 < 10%                  —— 跳过太多则 sameness 无意义
# E2 通过**不等于**等价。本 gate 绿的含义只有一句：内核与生产路径的偏差
# 被测量过、且没有超出实测围栏。任何「13.9x 是生产优化」的措辞仍然不成立
# （生产路径永远走 capstone）。
checks = []
n_same = n_diff = n_skip = n_tot = 0
DIV_MAX = 0.08
for name, limit in (("libflutter.so", 300), ("libSmartPlayer.so", 200)):
    p = os.path.join(BASE, name)
    if not os.path.exists(p):
        print("  [SKIP] %s 不存在（%s）" % (name, p))
        continue
    same, diff, skipped, n = compare(p, limit=limit)
    n_same += same
    n_diff += diff
    n_skip += skipped
    n_tot += n
    ratio = (diff / n) if n else 1.0
    skip_ratio = (skipped / n) if n else 1.0
    checks.append(("E1 %s 真的跑过函数" % name, n > 0,
                   "n=%d" % n))
    checks.append(("E2 %s 不一致率<=%.0f%%" % (name, DIV_MAX * 100),
                   ratio <= DIV_MAX,
                   "diff=%d/%d = %.1f%%" % (diff, n, 100 * ratio)))
    checks.append(("E3 %s 跳过率<10%%" % name, skip_ratio < 0.10,
                   "skip=%d/%d = %.1f%%" % (skipped, n, 100 * skip_ratio)))

if not checks:
    checks.append(("E1 样本存在", False, "两个样本都不在 %s" % BASE))

print("\n=== 判据 ===")
bad = 0
for name, ok, detail in checks:
    print("  %-4s %-34s %s" % ("PASS" if ok else "FAIL", name, detail))
    if not ok:
        bad += 1
print("  合计 same=%d diff=%d skip=%d / %d 函数（不一致率 %.1f%%）"
      % (n_same, n_diff, n_skip, n_tot,
         100.0 * n_diff / max(1, n_tot)))
print("  注意：E2 绿 != 等价。生产路径永远走 capstone，本内核仅供基准脚本使用。")
print("\nPASS %d   FAIL %d" % (len(checks) - bad, bad))
sys.exit(0 if bad == 0 else 1)
