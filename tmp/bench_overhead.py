# -*- coding: utf-8 -*-
"""量化编排器自身（非后端）的纯 Python 每调用开销。"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import stack_mcp as S  # noqa: E402
import recli as R  # noqa: E402

# realistic large backend payload: BN/IDA raw JSON
big = json.dumps([{"addr": hex(0x1000 + i), "text": "x" * 60,
                   "func": "f_%d" % i} for i in range(4000)])

t0 = time.perf_counter()
for _ in range(20):
    out, cut = S.clip(big, 24000)
t1 = time.perf_counter()
print("clip()         %6.1f ms/call  (payload %d KB, out %d)"
      % ((t1 - t0) / 20 * 1000, len(big) // 1024, len(out)))

t0 = time.perf_counter()
for _ in range(20):
    S._looks_failed(big)
t1 = time.perf_counter()
print("_looks_failed  %6.1f ms/call" % ((t1 - t0) / 20 * 1000))

t0 = time.perf_counter()
for _ in range(50):
    ev = R.Evidence(provider="p", operation="op")
    ev.assert_count(53183, 1, "函数数 >= 1")
    ev.assert_note("样例", "text" * 20)
    ev.cap({"blocks": [{"a": i} for i in range(60)]})
    ev.verdict()
t1 = time.perf_counter()
print("envelope       %6.1f ms/call" % ((t1 - t0) / 50 * 1000))
