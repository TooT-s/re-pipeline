# -*- coding: utf-8 -*-
"""profile 整个 sturb，看 5.98s 到底花在哪。"""
import cProfile
import pstats
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402

SO = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a",
                  "libflutter.so")
e = L.Elf(SO)
pr = cProfile.Profile()
pr.enable()
r = L.sturb_scan(e, minlen=8)
pr.disable()
print("funcs=%s with=%s n=%s" % (r["funcs"], r["funcs_with_sturb"], r["n"]))

s = io.StringIO()
ps = pstats.Stats(pr, stream=s).sort_stats("tottime")
ps.print_stats(18)
txt = s.getvalue()
# 只打前 26 行
for line in txt.splitlines()[:30]:
    print(line)
