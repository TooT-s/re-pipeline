# -*- coding: utf-8 -*-
"""正确性闸门：复用方案必须真的执行了同样多指令，且结果一致。"""
import os, sys, time
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import uc_batch_lib as L
from unicorn import UcError, UC_HOOK_CODE

SO = r"C:\Users\20484\Documents\Default Project\frax\phase3\decoded\lib\arm64-v8a\libSmartPlayer.so"
e = L.Elf(SO)
starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))[:40]

# A
t0 = time.perf_counter(); A = []
for a in starts:
    try: A.append(L.emulate(e, a, [], 20000).get("insn", 0))
    except Exception: A.append(-1)
tA = time.perf_counter() - t0

# B with a real instruction counter
cnt = [0]
def on_code(uc_, address, size, _):
    cnt[0] += 1

uc = L.build_uc(e, 20000, 0)
ctx = uc.context_save()
uc.hook_add(UC_HOOK_CODE, on_code)
t0 = time.perf_counter(); B = []
for a in starts:
    uc.context_restore(ctx)
    uc.reg_write(L.UC_ARM64_REG_SP, L.STACK_BASE + L.STACK_SIZE)
    cnt[0] = 0
    try:
        uc.emu_start(a, 0, count=20000)
        B.append(cnt[0])
    except UcError:
        B.append(cnt[0])
tB = time.perf_counter() - t0

print("A 现状 = %.2f s   指令数组和 = %d" % (tA, sum(v for v in A if v > 0)))
print("B 复用 = %.3f s   指令数组和 = %d" % (tB, sum(B)))
print("指令数一致 =", sum(v for v in A if v>0) == sum(B))
print("逐函数指令数 A[:6] =", [v for v in A[:6]])
print("逐函数指令数 B[:6] =", B[:6])
if tB > 0:
    print("加速 = %.0fx" % (tA / tB))
