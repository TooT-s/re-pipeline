# -*- coding: utf-8 -*-
"""同步 JEB 注册表：22 -> 30 verbs（新增 8 项缺口对应动词）。"""
import io

P = "ops/cli_backends.py"
raw = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in raw
s = raw.replace("\r\n", "\n") if crlf else raw

old_note = ('"note": ("JEB 5.48 headless via custom JebRunner (Launcher\'s script branch is "\n'
            '                 "dead code: `if (ow == 4) { if (0 != 0) ... }`); real decompiler path is "\n'
            '                 "decompileClass(sig, DecompilationContext) + getDecompiledClassText(sig)"),')
assert old_note in s, "note block not found"

new_note = ('"note": ("JEB 5.48 headless via custom JebRunner (Launcher\'s script branch is "\n'
            '                 "dead code: `if (ow == 4) { if (0 != 0) ... }`); real decompiler path is "\n'
            '                 "decompileClass(sig, DecompilationContext) + getDecompiledClassText(sig); "\n'
            '                 "30 verbs incl. the 8 official-MCP gap tools (input/save/add-dex/"\n'
            '                 "bulk-auto-rename/rename-pseudo-vars/decompiler-events/unpack/analysis)"),')
s = s.replace(old_note, new_note, 1)

old_tail = ('            "move-to-package":   {"needs_binary": True, "needs_target": True},\n'
            '        },\n'
            '    },\n'
            '    "cli-jadx": {')
assert old_tail in s, "tail not found"

new_tail = ('            "move-to-package":   {"needs_binary": True, "needs_target": True},\n'
            '            # ── 对齐官方 MCP 的 8 项缺口工具（第 9 项 get_ui_fragment_information\n'
            '            #    绑定 IGraphicalClientContext，headless 永远不可实现）──\n'
            '            "input":             {"needs_binary": True, "needs_target": True},\n'
            '            "save":              {"needs_binary": True, "needs_target": True},\n'
            '            "add-dex":           {"needs_binary": True},\n'
            '            "bulk-auto-rename":  {"needs_binary": True},\n'
            '            "rename-pseudo-vars": {"needs_binary": True, "needs_target": True},\n'
            '            "decompiler-events": {"needs_binary": True},\n'
            '            "unpack":            {"needs_binary": True},\n'
            '            "analysis":          {"needs_binary": True},\n'
            '        },\n'
            '    },\n'
            '    "cli-jadx": {')
s = s.replace(old_tail, new_tail, 1)

out = s.replace("\n", "\r\n") if crlf else s
io.open(P, "w", encoding="utf-8", newline="").write(out)

# 校验
import ast
ast.parse(s)
print("ok crlf=%s" % crlf)
import re
m = re.search(r'"cli-jeb": \{(.*?)\n    \},', s, re.S)
blk = m.group(1)
verbs = re.findall(r'^\s+"([a-z][a-z0-9-]*)":\s+\{"needs_binary"', blk, re.M)
print("cli-jeb verbs =", len(verbs))
print(verbs)
