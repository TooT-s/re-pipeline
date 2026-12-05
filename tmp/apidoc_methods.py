# -*- coding: utf-8 -*-
"""列出 JEB apidoc 里某接口的方法与返回类型。"""
import io
import re
import sys

path = sys.argv[1]
s = io.open(path, encoding="utf-8").read()
pat = re.compile(r"^## (?:Abstract )?Method: (\S+)", re.M)
bt = re.compile(r"- return type: `([^`]+)`")
for m in pat.finditer(s):
    seg = s[m.end():m.end() + 400]
    r = bt.search(seg)
    print("%-34s %s" % (m.group(1), r.group(1) if r else ""))
