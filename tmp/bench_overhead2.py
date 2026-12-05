# -*- coding: utf-8 -*-
import os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import recli as R

t0 = time.perf_counter()
for _ in range(200):
    ev = R.Evidence(provider="p", operation="op")
    ev.assert_count(53183, 1, "函数数 >= 1")
    ev.assert_note("样例", "text" * 20)
    ev.cap({"blocks": [{"a": i} for i in range(60)]})
    v = ev.verdict
t1 = time.perf_counter()
print("envelope build+verdict %6.2f ms/call" % ((t1 - t0) / 200 * 1000))
print("verdict ->", v)
