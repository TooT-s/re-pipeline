# -*- coding: utf-8 -*-
"""namespaces 返回 0: `ty not in (SymbolType.NAMESPACE, ...)` 在 pyghidra 的
   Java enum 代理上不可靠 —— JPype 包装的 enum 实例与模块级常量不是同一 Python
   对象, `in`/`==` 都可能失配。改用字符串比较(str(SymbolType.NAMESPACE) 这类),
   enum 的 toString 是稳定的。"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\ghidra-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

old = '''        if ty not in (SymbolType.NAMESPACE, SymbolType.CLASS, SymbolType.LIBRARY):
            continue'''
new = '''        # JPype 包装的 Java enum 与模块级常量未必是同一个 Python 对象,
        # `ty not in (SymbolType.NAMESPACE, ...)` 实测恒为 True(notepad.exe
        # 有 4 个类命名空间却返回 total=0)。改比字符串 —— enum.toString 稳定。
        if str(ty) not in _NS_TYPES:
            continue'''
assert old in s
s = s.replace(old, new, 1)

# 定义 _NS_TYPES 常量
old2 = '''def read_namespaces(program, args):
    """命名空间（含类命名空间）—— 遍历全部符号按 SymbolType 过滤。"""
    from ghidra.program.model.symbol import SymbolType'''
new2 = '''# 命名空间类符号的类型名(Ghidra SymbolType 的 toString)
_NS_TYPES = ("Namespace", "Class", "Library")


def read_namespaces(program, args):
    """命名空间（含类命名空间）—— 遍历全部符号按 SymbolType 过滤。"""
    from ghidra.program.model.symbol import SymbolType'''
assert old2 in s
s = s.replace(old2, new2, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
