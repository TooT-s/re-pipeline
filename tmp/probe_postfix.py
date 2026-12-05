# -*- coding: utf-8 -*-
"""验证：两项 Python 层修复后，剩余时间还有多少可迁移给 Rust。
这就是“要不要用 fast-anything”的真正判据。"""
import os, struct, sys, time
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import uc_batch_lib as L

SO = r"C:\Users\20484\Documents\Default Project\frax\phase3\decoded\lib\arm64-v8a\libSmartPlayer.so"
e = L.Elf(SO)
starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))[:40]

# 现状
t0 = time.perf_counter()
for a in starts:
    try: L.emulate(e, a, [], 20000)
    except Exception: pass
t_now = time.perf_counter() - t0

# 修复后估算：UC 建一次 + context_restore + 只跑真正模拟
uc = L.build_uc(e, 20000, 0)
ctx = uc.context_save()
t0 = time.perf_counter()
for a in starts:
    uc.context_restore(ctx)
t_restore = time.perf_counter() - t0

print("现状 40 函数            = %.2f s" % t_now)
print("修复后固定开销 40 次     = %.4f s" % t_restore)
print("剩余 = 真实模拟本身 (需另测)")
print("固定开销占比 = %.1f%%" % (100 * (0.636 * 40) / t_now))
