# -*- coding: utf-8 -*-
"""sweep 的 3.10s 里，build 1.28s 之外那 1.8s 花在哪：hook 开销还是 emu 本身？"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402
from unicorn import (UcError, UC_HOOK_CODE, UC_HOOK_MEM_WRITE_UNMAPPED,
                     UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_FETCH_UNMAPPED)  # noqa: E402

SO = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a",
                  "libSmartPlayer.so")
e = L.Elf(SO)
starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))[:40]
L.reloc_plan(e)

# A: 现状 emulate
t0 = time.perf_counter()
A = [L.emulate(e, a, [], 6000).get("insn", 0) for a in starts]
tA = time.perf_counter() - t0

# B: 只 build，不跑
t0 = time.perf_counter()
ucs = [L.build_uc(e, 6000, 0) for _ in starts]
tB = time.perf_counter() - t0

# C: build + 跑，但不装 UC_HOOK_CODE（只留 autopage）
t0 = time.perf_counter()
C = []
for a in starts:
    uc = L.build_uc(e, 6000, 0)

    def on_ap(uc_, access, address, size, value, _):
        try:
            uc_.mem_map(L.align_down(address), L.PAGE, L.UC_PROT_ALL)
        except UcError:
            pass
        return True
    uc.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, on_ap)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, on_ap)
    uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, on_ap)
    uc.reg_write(L.UC_ARM64_REG_SP, L.STACK_BASE + L.STACK_SIZE)
    try:
        uc.emu_start(a, 0, count=6000)
    except UcError:
        pass
tC = time.perf_counter() - t0

print("A 现状 emulate      = %6.2f s  insn=%d" % (tA, sum(A)))
print("B 只 build_uc x40   = %6.2f s" % tB)
print("C build + 跑(无CODE)= %6.2f s" % tC)
print()
print("=> 纯模拟时间 = %.2f s" % (tC - tB))
print("=> CODE hook 开销 = %.2f s" % (tA - tC))
print("=> build 占 %.0f%%" % (100 * tB / tA))
