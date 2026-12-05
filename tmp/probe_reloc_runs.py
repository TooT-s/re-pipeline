# -*- coding: utf-8 -*-
"""reloc 槽位能不能合并成连续写？量一下 run 的分布。"""
import os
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
    plan = L.reloc_plan(e)
    offs = sorted(o for o, k, v, n in plan)
    print("=== %s ===" % name)
    print("  条目 = %d, 唯一 offset = %d" % (len(plan), len(set(offs))))
    # 连续 run：相邻 offset 差 8 字节即视为同一段（8 字节槽）
    runs = 1
    span = 8
    for i in range(1, len(offs)):
        if offs[i] == offs[i - 1] + 8:
            span += 8
        else:
            runs += 1
            span = 8
    print("  合并后 run 数 = %d  (平均 %.1f 个槽/run)" % (runs, len(offs) / runs))
    # run 长度分布
    lens = []
    cur = 1
    for i in range(1, len(offs)):
        if offs[i] == offs[i - 1] + 8:
            cur += 1
        else:
            lens.append(cur)
            cur = 1
    lens.append(cur)
    lens.sort(reverse=True)
    print("  最长 5 个 run = %s" % lens[:5])
    print("  run 长度中位数 = %d" % lens[len(lens) // 2])
    print("  单槽 run 占比 = %.1f%%"
          % (100.0 * sum(1 for x in lens if x == 1) / len(lens)))
