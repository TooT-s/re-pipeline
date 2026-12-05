# -*- coding: utf-8 -*-
"""assert_true(cond, claim) -> assert_eq(bool(cond), True, claim)"""
import io, re

P = "ops/jeb-batch.py"
raw = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in raw
s = raw.replace("\r\n", "\n") if crlf else raw

n = 0
def rep(m):
    global n
    n += 1
    cond, claim = m.group(1).strip(), m.group(2).strip()
    return 'ev.assert_eq(bool(%s), True, %s)' % (cond, claim)

# 处理可能跨行的 assert_true( ... , "...")  —— 非贪婪到第一个 ", \"" 或 '", '
pat = re.compile(r'ev\.assert_true\(\s*(.+?),\s*("(?:[^"\\]|\\.)*"(?:\s*%\s*\([^)]*\))?)\s*\)',
                 re.S)
s2 = pat.sub(rep, s)
print("replaced", n)
assert "ev.assert_true" not in s2, "还有残留 assert_true"

out = s2.replace("\n", "\r\n") if crlf else s2
io.open(P, "w", encoding="utf-8", newline="").write(out)
print("ok crlf=%s" % crlf)
