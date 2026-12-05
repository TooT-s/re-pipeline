# -*- coding: utf-8 -*-
"""sturb 的真实热点：Cs 构造 vs disasm 本身 vs 其他。"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

SO = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a",
                  "libflutter.so")
e = L.Elf(SO)
starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))
CAP = 8192
blobs = []
for i, a in enumerate(starts):
    nxt = starts[i + 1] if i + 1 < len(starts) else a + CAP
    size = min(nxt - a, CAP)
    if size < 16:
        continue
    try:
        blobs.append((a, e.read_at(a, size)))
    except Exception:
        pass
print("defs = %d, blobs = %d" % (len(starts), len(blobs)))

N = 400

# A: 每函数新建 Cs（现状）
t0 = time.perf_counter()
tot = 0
for a, blob in blobs[:N]:
    for ii in Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(blob, a):
        tot += 1
tA = time.perf_counter() - t0
print("A 每函数新建 Cs      = %6.3f s  insn=%d" % (tA, tot))

# B: 复用同一个 Cs（只省构造）
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
t0 = time.perf_counter()
tot = 0
for a, blob in blobs[:N]:
    for ii in md.disasm(blob, a):
        tot += 1
tB = time.perf_counter() - t0
print("B 复用 Cs            = %6.3f s  insn=%d  (%.1fx)" % (tB, tot, tA / tB))

# C: 复用 Cs + 关掉不需要的细节
md2 = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md2.detail = False
t0 = time.perf_counter()
tot = 0
for a, blob in blobs[:N]:
    for ii in md2.disasm(blob, a):
        tot += 1
tC = time.perf_counter() - t0
print("C 复用+detail=False  = %6.3f s  insn=%d  (%.1fx)" % (tC, tot, tA / tC))

# D: 复用 Cs + 只取 mnemonic/op_str（跳过 detail 访问）
md3 = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
t0 = time.perf_counter()
tot = 0
mm = 0
for a, blob in blobs[:N]:
    for ii in md3.disasm(blob, a):
        tot += 1
        if ii.mnemonic in ("mov", "movz"):
            mm += 1
tD = time.perf_counter() - t0
print("D 复用+访问 mnemonic = %6.3f s  insn=%d movz=%d (%.1fx)"
      % (tD, tot, mm, tA / tD))

# 构造 Cs 单次成本
t0 = time.perf_counter()
for _ in range(2000):
    Cs(CS_ARCH_ARM64, CS_MODE_ARM)
tE = time.perf_counter() - t0
print()
print("Cs() 构造 = %.3f ms/次 -> 53183 次共 %.2f s" % (tE / 2000 * 1000, tE / 2000 * 53183))
