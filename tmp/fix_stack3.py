# -*- coding: utf-8 -*-
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\stack_mcp.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

old = '''    if not isinstance(doc, dict):
        return False
    if doc.get("ok") is False:
        return True
    return "error" in doc and "ok" not in doc'''
new = '''    if not isinstance(doc, dict):
        return False
    if doc.get("ok") is False:
        return True
    if doc.get("ok") is True:
        return False
    # 顶层既没有 ok 也没有 error —— 可能是**按后端分组**的复合结果,
    # 例如 stack_list 在多个后端失败时返回
    #   {"jeb": {"ok": false, "error": "..."}, "ida": {"ok": false, ...}}
    # 审计 F-01: 旧实现 `return "error" in doc and "ok" not in doc` 对这类
    # 结构两个键都没有 -> False, 于是"每个后端都失败"被 MCP 标成成功。
    # 判据: 值里带 ok 键的子结果必须**至少有一个成功**, 全 false 才算失败;
    # 不带 ok 的标量值(耗时/说明)忽略。
    sub = [v for v in doc.values() if isinstance(v, dict) and "ok" in v]
    if sub:
        return all(v.get("ok") is False for v in sub)
    return "error" in doc'''
assert old in s, "looks_failed body not found"
s = s.replace(old, new, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
