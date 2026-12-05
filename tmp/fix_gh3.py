# -*- coding: utf-8 -*-
"""Ghidra 三个实测失败的 verb 修复:
   1) namespaces: st.getAllSymbols() 需要 bool 参数 -> getAllSymbols(True)
   2) func-edit: --length 走 argparse int, 但传进来的是 '0x40' 字符串 -> int(x,0)
   3) bookmark: 上一个用例把函数改名成 __t_fn__, 后续 target 用旧名 -> 只是测试脚本问题,
      但驱动侧应接受 0x 地址形式; 这里确认 _addr 已支持, 无需改驱动。
"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\ghidra-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

# 1) namespaces
old = '''    for sym in st.getAllSymbols():'''
new = '''    # getAllSymbols 必须显式传 bool —— 无参调用报
    #   `No matching overloads found for ...SymbolManager.getAllSymbols()`
    # (实测; 与 read_info 里那次同一个坑)。
    for sym in st.getAllSymbols(True):'''
assert old in s, "getAllSymbols call not found"
s = s.replace(old, new, 1)

# 2) func-edit length 解析
old2 = '''    size = int(args.get("length") or 0)'''
if old2 not in s:
    # 找 write_func 里怎么用 length
    i = s.find("def write_func")
    print("write_func preview:", s[i:i+900])
    raise SystemExit(1)
new2 = '''    raw_len = args.get("length")
    size = int(str(raw_len), 0) if raw_len not in (None, "") else 0'''
s = s.replace(old2, new2, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
