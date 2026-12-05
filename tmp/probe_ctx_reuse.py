# -*- coding: utf-8 -*-
"""架构验证：build_uc 一次 + uc_context_save/restore 复用，能否替代"每函数重建"。"""
import os, sys, time
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import uc_batch_lib as L
from unicorn import Uc

SO = r"C:\Users\20484\Documents\Default Project\frax\phase3\decoded\lib\arm64-v8a\libSmartPlayer.so"
e = L.Elf(SO)

uc = L.build_uc(e, 20000, 0)
ctx = uc.context_save()
print("baseline UC built once")

# 对比 1: 复用（只 restore context）
t0 = time.perf_counter()
for _ in range(10):
    uc.context_restore(ctx)
    uc.reg_write(L.UC_ARM64_REG_SP, L.STACK_BASE + L.STACK_SIZE)
t1 = time.perf_counter()
reuse = (t1 - t0) / 10

# 对比 2: 重建
t0 = time.perf_counter()
for _ in range(3):
    L.build_uc(e, 20000, 0)
t1 = time.perf_counter()
rebuild = (t1 - t0) / 3

print("context_restore 复用 = %8.2f ms" % (reuse * 1000))
print("build_uc 重建       = %8.1f ms" % (rebuild * 1000))
print("加速 = %.0fx" % (rebuild / max(reuse, 1e-9)))
print("53183 函数: 重建 %.0f s -> 复用 %.1f s" % (53183 * rebuild, 53183 * reuse))
