# -*- coding: utf-8 -*-
"""量化 sturb 纯内核的吞吐，作为移植前后的基线。"""
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import sturb_pure as S  # noqa: E402

random.seed(7)
blobs = [bytes(random.getrandbits(8) for _ in range(8192)) for _ in range(200)]

t0 = time.perf_counter()
total = 0
for b in blobs:
    total += len(S.scan_words(b, 0x1000, 8))
t = time.perf_counter() - t0
print("scan_words 200 x 8KB = %.3f s  (%.2f MB/s, slots=%d)"
      % (t, 200 * 8192 / 1e6 / t, total))

# 解码侧
raw = bytes(range(96))
t0 = time.perf_counter()
for _ in range(20000):
    S.decode_delta(raw, 5)
t = time.perf_counter() - t0
print("decode_delta 20000 x 96B = %.3f s" % t)
