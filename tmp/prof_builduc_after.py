# -*- coding: utf-8 -*-
"""缓存之后 build_uc 剩下的 30ms 花在哪，还有没有下一步。"""
import cProfile
import io
import os
import pstats
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402

BASE = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a")
for name in ("libSmartPlayer.so", "libflutter.so"):
    p = os.path.join(BASE, name)
    if not os.path.exists(p):
        continue
    e = L.Elf(p)
    L.build_uc(e, 20000, 0)          # 预热，plan 进缓存
    pr = cProfile.Profile()
    pr.enable()
    for _ in range(5):
        L.build_uc(e, 20000, 0)
    pr.disable()
    s = io.StringIO()
    pstats.Stats(pr, stream=s).sort_stats("tottime").print_stats(8)
    print("=== %s (5x build_uc) ===" % name)
    for line in s.getvalue().splitlines()[4:14]:
        print("   " + line)
    print()
