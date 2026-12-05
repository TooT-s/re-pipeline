# -*- coding: utf-8 -*-
"""量化 sweep/hunt 的每函数固定开销 = build_uc 里重复的 relocation 解析。"""
import os, sys, time
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import uc_batch_lib as L

SO = r"C:\Users\20484\Documents\Default Project\frax\phase3\decoded\lib\arm64-v8a\libflutter.so"
e = L.Elf(SO)

t0 = time.perf_counter()
for _ in range(5):
    L.build_uc(e, 4000, 0)
t1 = time.perf_counter()
per = (t1 - t0) / 5
print("build_uc 单次 = %.3f s" % per)

starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))
print("可模拟函数数 = %d" % len(starts))
print("若全扫一遍 = %.1f s 的纯固定开销（%d x %.3fs）" % (len(starts) * per, len(starts), per))
print("其中 relocation 解析 ≈ %.3f s/次" % 0.546)
