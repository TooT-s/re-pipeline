# -*- coding: utf-8 -*-
"""审计 F-06: cli-ghidra 注册表 6 动词 vs 驱动 29 -> 补齐到 29。"""
import io, ast, re
P = r"C:\Users\20484\Documents\Default Project\ops\cli_backends.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

# 先看现状
m = re.search(r'"cli-ghidra":\s*\{.*?\n    \},', s, re.S)
assert m, "cli-ghidra block not found"
old_block = m.group(0)

new_block = '''"cli-ghidra": {
        "driver": "ghidra-batch.py",
        "interpreter": None,   # pyghidra 只在 re-venv 里 -> reexec 自动换解释器
        "note": "Ghidra headless via pyghidra 3.2.0; 29 verbs; "
                "写动词都包在 startTransaction/endTransaction 里并做回读一致; "
                "run 通过 ~/.claude.json 的 pyghidra-mcp 或 SDK",
        "verbs": {
            # 读：结构
            "funcs": {"needs_binary": True},
            "methods": {"needs_binary": True},
            "search": {"needs_binary": True},
            "decompile": {"needs_binary": True, "needs_target": True},
            "disasm": {"needs_binary": True, "needs_target": True},
            "info": {"needs_binary": True},
            "xrefs": {"needs_binary": True, "needs_target": True},
            "xrefs-from": {"needs_binary": True, "needs_target": True},
            "callees": {"needs_binary": True, "needs_target": True},
            "func-at": {"needs_binary": True, "needs_target": True},
            "imports": {"needs_binary": True},
            "exports": {"needs_binary": True},
            "segments": {"needs_binary": True},
            "strings": {"needs_binary": True},
            "data": {"needs_binary": True},
            "namespaces": {"needs_binary": True},
            "classes": {"needs_binary": True},
            # 读：内存
            "mem-read": {"needs_binary": True, "needs_target": True},
            # 写：注释 / 命名 / 类型
            "comment": {"needs_binary": True, "needs_target": True},
            "rename": {"needs_binary": True, "needs_target": True},
            "rename-var": {"needs_binary": True, "needs_target": True},
            "set-type": {"needs_binary": True, "needs_target": True},
            "prototype": {"needs_binary": True, "needs_target": True},
            "data-edit": {"needs_binary": True, "needs_target": True},
            "type-edit": {"needs_binary": True},
            "func-edit": {"needs_binary": True},
            "bookmark": {"needs_binary": True, "needs_target": True},
            # 批处理 / 逃生
            "batch": {"needs_binary": True},
            "script": {"needs_binary": True, "needs_script": True},
        },
    },'''
s = s.replace(old_block, new_block, 1)

# 口令词表同步
if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("replaced block len %d -> %d" % (len(old_block), len(new_block)))
