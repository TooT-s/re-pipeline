# -*- coding: utf-8 -*-
"""为什么 636ms vs 165ms？分离：冷/热、Elf 构造、SO 大小、reloc 数量。"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402

BASE = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a")
for name in ("libSmartPlayer.so", "libflutter.so"):
    p = os.path.join(BASE, name)
    if not os.path.exists(p):
        print("%-18s MISSING" % name)
        continue
    sz = os.path.getsize(p)
    t0 = time.perf_counter()
    e = L.Elf(p)
    t_elf = time.perf_counter() - t0
    t0 = time.perf_counter()
    L.build_uc(e, 20000, 0)
    t_cold = time.perf_counter() - t0
    hot = []
    for _ in range(3):
        t0 = time.perf_counter()
        L.build_uc(e, 20000, 0)
        hot.append((time.perf_counter() - t0) * 1000)
    rel = L.apply_relocs(L.build_uc(e, 20000, 0), e)
    nrel = rel["internal"] + rel["relative"] + rel["extern"]
    print("%-18s %6.1fMB Elf=%6.1fms cold_build=%7.1fms hot=min %6.1fms  reloc=%d"
          % (name, sz / 1e6, t_elf * 1000, t_cold * 1000, min(hot), nrel))
