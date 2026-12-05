# -*- coding: utf-8 -*-
"""修 assert_note 调用缺参（需 claim + observed 两个）。"""
import ast
import io

SRC = "ops/ida-batch.py"
with io.open(SRC, encoding="utf-8", newline="") as fh:
    s = fh.read()
crlf = "\r\n" in s
if crlf:
    s = s.replace("\r\n", "\n")

FIXES = [
    ('        ev.assert_note("headless 一次只挂一个库, databases 是磁盘扫描而非 GUI 列表")',
     '        ev.assert_note("databases 的来源",\n'
     '                       "磁盘扫描 (headless 一次只挂一个库, 没有 GUI 列表)")'),
]
n = 0
for old, new in FIXES:
    assert old in s, "锚点缺失: %s" % old[:60]
    s = s.replace(old, new, 1)
    n += 1

if crlf:
    s = s.replace("\n", "\r\n")
ast.parse(s)
with io.open(SRC, "w", encoding="utf-8", newline="") as fh:
    fh.write(s)
print("fixed=%d" % n)
