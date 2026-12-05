# -*- coding: utf-8 -*-
"""拆开：真实模拟（跑到 max_insn 或自然结束）vs 固定重建开销。
用 context 复用跑同一批函数，得到"纯模拟时间"。"""
import os, sys, time
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import uc_batch_lib as L
from unicorn import Uc, UcError

SO = r"C:\Users\20484\Documents\Default Project\frax\phase3\decoded\lib\arm64-v8a\libSmartPlayer.so"
e = L.Elf(SO)
starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))[:40]

# A: 现状
t0 = time.perf_counter(); runA = {}
for a in starts:
    try: runA[a] = L.emulate(e, a, [], 20000).get("insn", 0)
    except Exception: runA[a] = -1
tA = time.perf_counter() - t0

# B: 复用同一个 UC（只 restore 寄存器），跑到同样上限
uc = L.build_uc(e, 20000, 0)
ctx = uc.context_save()
t0 = time.perf_counter(); insnB = 0
for a in starts:
    uc.context_restore(ctx)
    uc.reg_write(L.UC_ARM64_REG_SP, L.STACK_BASE + L.STACK_SIZE)
    uc.reg_write(L.UC_ARM64_REG_PC, a)
    try:
        uc.emu_start(a, 0, count=20000)
    except UcError:
        pass
    insnB += uc._insn_count if hasattr(uc, "_insn_count") else 0
tB = time.perf_counter() - t0

print("A 现状（每函数重建）  = %7.2f s   总指令 %d" % (tA, sum(v for v in runA.values() if v > 0)))
print("B 复用 UC            = %7.3f s" % tB)
print("加速 = %.0fx" % (tA / max(tB, 1e-9)))
