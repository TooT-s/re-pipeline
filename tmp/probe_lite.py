# -*- coding: utf-8 -*-
"""disasm() vs disasm_lite() 的真实差距，以及 sturb 只用到哪些字段。

sturb_scan 只用 mnemonic 与 op_str，不用任何 detail —— 正好是 disasm_lite
的返回形状。这里量它到底省多少，并验证两者对同一 blob 给出相同结果。
"""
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
print("blobs = %d" % len(blobs))

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

N = 3000


def via_disasm():
    n = 0
    for a, blob in blobs[:N]:
        for ii in md.disasm(blob, a):
            n += 1
            _ = (ii.mnemonic, ii.op_str)
    return n


def via_lite():
    n = 0
    for a, blob in blobs[:N]:
        for (addr, size, mn, ops) in md.disasm_lite(blob, a):
            n += 1
            _ = (mn, ops)
    return n


best_d = best_l = 1e9
nd = nl = 0
for _ in range(3):
    t0 = time.perf_counter()
    nd = via_disasm()
    best_d = min(best_d, time.perf_counter() - t0)
    t0 = time.perf_counter()
    nl = via_lite()
    best_l = min(best_l, time.perf_counter() - t0)
print("disasm      = %6.3f s  insn=%d" % (best_d, nd))
print("disasm_lite = %6.3f s  insn=%d  (%.2fx)" % (best_l, nl, best_d / best_l))

# 语义等价：同一 blob 两边的 (addr, mnemonic, op_str) 序列必须完全相同
bad = 0
for a, blob in blobs[:800]:
    x = [(i.address, i.mnemonic, i.op_str) for i in md.disasm(blob, a)]
    y = [(t[0], t[2], t[3]) for t in md.disasm_lite(blob, a)]
    if x != y:
        bad += 1
print("800 个 blob 中不一致 = %d" % bad)
print("=> 等价性 = %s" % ("PASS" if bad == 0 else "FAIL"))
