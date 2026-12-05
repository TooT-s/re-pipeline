# -*- coding: utf-8 -*-
"""sweep --budget 40 在 libSmartPlayer.so 上还剩 1.4s 在哪。

已知：Elf() ~475ms（一次性）+ 40 x build_uc 20.2ms = 808ms + 模拟 70ms。
实测 2690ms，缺口约 1.3s 需要定位。
"""
import cProfile
import io
import os
import pstats
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "ops"))

SO = os.path.join(ROOT, "frax", "phase3", "decoded", "lib", "arm64-v8a",
                  "libSmartPlayer.so")

pr = cProfile.Profile()
pr.enable()
ret = L = None
import uc_batch_lib as L  # noqa: E402
ret = L.sweep(SO, 40) if hasattr(L, "sweep") else None
pr.disable()

if ret is None:
    # 回退：直接走 CLI 的实现函数
    print("无 L.sweep，改用模块内实现探测")
    print([n for n in dir(L) if "sweep" in n.lower()])
else:
    print("sweep 返回键 = %s" % (list(ret)[:8] if isinstance(ret, dict) else type(ret)))
    s = io.StringIO()
    pstats.Stats(pr, stream=s).sort_stats("cumtime").print_stats(18)
    for line in s.getvalue().splitlines()[4:26]:
        print("   " + line)
