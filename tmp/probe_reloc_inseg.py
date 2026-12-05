# -*- coding: utf-8 -*-
"""能不能把 reloc 直接打进段数据，从而完全省掉 16864 次 mem_write？

前提：所有 reloc 目标偏移都落在某个已加载段里（否则要先 mem_map 之外的区域）。
先查偏移分布，再测"预打补丁 + 单次写段"的等价性与成本。
"""
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "ops"))
import uc_batch_lib as L  # noqa: E402

BASE = os.path.join(ROOT, "frax", "phase3", "decoded", "lib", "arm64-v8a")


def analyze(path):
    e = L.Elf(path)
    plan = L.reloc_plan(e)
    # 段：[base, base+len(data))
    segs = [(b, b + len(d)) for (b, s, f, d) in e.segs if d]

    inside = 0
    outside = []
    oversized = 0
    for off, kind, val, nm in plan:
        hit = None
        for lo, hi in segs:
            if lo <= off and off + 8 <= hi:
                hit = (lo, hi)
                break
        if hit:
            inside += 1
        else:
            # 跨段/在 bss 或未映射区
            outside.append(off)
    print("%-22s plan=%-6d 段内=%-6d 段外/跨界=%d"
          % (os.path.basename(path), len(plan), inside, len(outside)))
    if outside:
        print("     段外样例: %s" % [hex(x) for x in outside[:6]])
    return e, plan, inside, len(outside)


for n in ("libSmartPlayer.so", "libflutter.so"):
    p = os.path.join(BASE, n)
    if os.path.exists(p):
        analyze(p)
