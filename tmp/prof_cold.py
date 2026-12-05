# -*- coding: utf-8 -*-
"""冷路径 618ms 在哪：Elf() 解析本身 vs reloc_plan 首次解析。"""
import cProfile
import io
import os
import pstats
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402

BASE = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a")
SO = os.path.join(BASE, "libSmartPlayer.so")

pr = cProfile.Profile()
pr.enable()
e = L.Elf(SO)
plan = L.reloc_plan(e)
pr.disable()
print("=== 冷路径：Elf() + reloc_plan() 首次 ===")
print("plan 条目 = %d" % len(plan))
s = io.StringIO()
pstats.Stats(pr, stream=s).sort_stats("tottime").print_stats(12)
for line in s.getvalue().splitlines()[4:18]:
    print("   " + line)
