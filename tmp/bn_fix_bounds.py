# -*- coding: utf-8 -*-
"""assert_count(actual, minimum:int, claim) —— minimum 必须是 int,
传 ">=1" 会 TypeError: '>=' not supported between 'int' and 'str'。"""
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
fixes = [
    ('ev.assert_count(vc, ">=1", "至少枚举到一个变量")',
     'ev.assert_count(vc, 1, "至少枚举到一个变量")'),
    ('ev.assert_count(with_def, ">=1", "至少一条定义可定位")',
     'ev.assert_count(with_def, 1, "至少一条定义可定位")'),
    ('ev.assert_count(nc, ">=1", "CFG 至少一个节点")',
     'ev.assert_count(nc, 1, "CFG 至少一个节点")'),
]
n_ok = 0
for old, new in fixes:
    o = old.replace("\n", nl); nn = new.replace("\n", nl)
    if o in s:
        s = s.replace(o, nn, 1); print("OK", new[:40]); n_ok += 1
    else:
        print("!! MISS", old[:50])
# 全仓自查还有没有字符串 minimum
import re
for m in re.finditer(r'assert_count\([^)]*">=', s):
    print("STILL STR:", m.group(0)[:80])
try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("fixed", n_ok)
