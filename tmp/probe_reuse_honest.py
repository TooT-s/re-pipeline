# -*- coding: utf-8 -*-
"""诚实量化：装齐 emulate() 的 hook 后，复用 UC 是否仍等价、仍更快。

上一版 probe_verify_reuse 的 B 方案少了 autopage hook，遇到未映射访问就退出，
所以"更快"是没做同样的活，不是真优化。这里补齐 hook 再比。
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402
from unicorn import (  # noqa: E402
    UcError, UC_HOOK_CODE, UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE_UNMAPPED, UC_HOOK_MEM_FETCH_UNMAPPED)

SO = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a",
                  "libSmartPlayer.so")
e = L.Elf(SO)
starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))[:20]

# ---- A: 现状（每函数 build_uc） ----
t0 = time.perf_counter()
A = []
for a in starts:
    try:
        A.append(L.emulate(e, a, [], 20000).get("insn", 0))
    except Exception:
        A.append(-1)
tA = time.perf_counter() - t0

# ---- B: 复用 UC，但补齐 hook（autopage 是 emulate 的默认行为） ----
uc = L.build_uc(e, 20000, 0)
ctx = uc.context_save()
cnt = [0]


def on_code(uc_, address, size, _):
    cnt[0] += 1


def on_autopage(uc_, access, address, size, value, _):
    lo = L.align_down(address)
    try:
        uc_.mem_map(lo, L.PAGE, L.UC_PROT_ALL)
    except UcError:
        pass
    return True


uc.hook_add(UC_HOOK_CODE, on_code)
uc.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, on_autopage)
uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, on_autopage)
uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, on_autopage)

t0 = time.perf_counter()
B = []
for a in starts:
    uc.context_restore(ctx)
    uc.reg_write(L.UC_ARM64_REG_SP, L.STACK_BASE + L.STACK_SIZE)
    cnt[0] = 0
    try:
        uc.emu_start(a, 0, count=20000)
    except UcError:
        pass
    B.append(cnt[0])
tB = time.perf_counter() - t0

same = sum(v for v in A if v > 0) == sum(B)
print("A 现状     = %7.2f s  指令 %d" % (tA, sum(v for v in A if v > 0)))
print("B 复用+hook= %7.3f s  指令 %d" % (tB, sum(B)))
print("指令数一致 =", same)
print("A[:8] =", [v for v in A[:8]])
print("B[:8] =", B[:8])
print()
print("固定开销 build_uc = %.3f s/次 -> 20 次共 %.2f s" % (0.636, 0.636 * 20))
print("若 B 等价，理论上限 = %.0fx" % (tA / max(tB, 1e-9)))
