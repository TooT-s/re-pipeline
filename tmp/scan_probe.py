# -*- coding: utf-8 -*-
"""查 JebProbe.py 的动词分发结构。"""
import io
import re

s = io.open(r"ops\jebdriver\JebProbe.py", encoding="utf-8").read()
print("lines", s.count("\n"))
pat = re.compile(r'^(def [A-Za-z_0-9]+|VERBS\s*=|_VERBS\s*=|        verb == "[a-z\-]+")',
                 re.M)
for m in pat.finditer(s):
    ln = s[:m.start()].count("\n") + 1
    print(ln, m.group(1)[:80])
