# -*- coding: utf-8 -*-
"""打印 uc_batch_lib 里 writes 记录与 dump 记录的真实结构。"""
import io
import os
import re

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
LIB = os.path.join(ROOT, "ops", "uc_batch_lib.py")
src = io.open(LIB, encoding="utf-8").read()

for pat in ['res["writes"]', 'res["dumps"]', 'res["seeded"]', 'live = ']:
    for m in re.finditer(re.escape(pat), src):
        lo = max(0, m.start() - 700)
        hi = min(len(src), m.end() + 500)
        print("=" * 70)
        print("ANCHOR", pat, "at", m.start())
        print(src[lo:hi])
        break
