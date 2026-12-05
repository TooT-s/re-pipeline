# -*- coding: utf-8 -*-
"""定位 JebProbe.py 的动词分发链（缩进不定）。"""
import io
import re

s = io.open(r"ops\jebdriver\JebProbe.py", encoding="utf-8").read()
lines = s.split("\n")

# 找 JEB_VERB 的读取点
for i, l in enumerate(lines, 1):
    if "JEB_VERB" in l:
        print("ENV", i, l.rstrip()[:100])

print("---- verb == / verb in 链 ----")
pat = re.compile(r'verb\s*(==|in)\s*[\(\"\']')
hits = 0
for i, l in enumerate(lines, 1):
    if pat.search(l):
        hits += 1
        if hits <= 6 or i > len(lines) - 40:
            print(i, l.rstrip()[:110])
print("total verb-compare lines:", hits)

print("---- 顶层 def / class ----")
for i, l in enumerate(lines, 1):
    if re.match(r"^(def |class )", l):
        print(i, l.rstrip()[:100])
