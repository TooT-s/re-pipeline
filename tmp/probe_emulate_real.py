# -*- coding: utf-8 -*-
"""对比：函数真的跑起来时，reloc 固定开销 vs 实际模拟时间的比例。"""
import os, sys, time, cProfile, pstats, io
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import uc_batch_lib as L

SO = r"C:\Users\20484\Documents\Default Project\frax\phase3\decoded\lib\arm64-v8a\libSmartPlayer.so"
e = L.Elf(SO)
starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))[:30]

t0 = time.perf_counter(); n = 0
for a in starts:
    try:
        L.emulate(e, a, [], 20000); n += 1
    except Exception:
        pass
t1 = time.perf_counter()
print("30 函数 emulate 总耗时 %.2f s (成功 %d)" % (t1 - t0, n))

# 单独量 build_uc（纯固定开销）
t0 = time.perf_counter()
for _ in range(5):
    L.build_uc(e, 20000, 0)
t1 = time.perf_counter()
per = (t1 - t0) / 5
print("build_uc 固定开销 %.3f s/次  -> 30 函数共 %.2f s" % (per, per * 30))
print("固定开销占比 = %.1f%%" % (per * 30 / max(1e-9, 0) * 100 if False else per*30/ (time.perf_counter()-t0 + per*0) * 0))
