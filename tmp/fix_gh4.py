# -*- coding: utf-8 -*-
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\ghidra-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

# 1) namespaces: getAllSymbols 必须传 bool
old = '''    for sym in st.getAllSymbols():'''
new = '''    # getAllSymbols 必须显式传 bool —— 无参调用实测报
    #   `No matching overloads found for ...SymbolManager.getAllSymbols()`
    for sym in st.getAllSymbols(True):'''
assert old in s
s = s.replace(old, new, 1)

# 2) func-edit: length 允许 0x 前缀 (argparse 是 int 但调用方/CLI 可能给十六进制)
old2 = '''    length = int(args.get("length") or 0x40)'''
new2 = '''    raw_len = args.get("length")
    try:
        # 允许 "0x40" —— argparse 是 int, 但聚合器传进来的是原样字符串
        length = int(str(raw_len), 0) if raw_len not in (None, "") else 0x40
    except (TypeError, ValueError):
        return {"error": "bad --length: %r" % (raw_len,)}'''
assert old2 in s
s = s.replace(old2, new2, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
