# -*- coding: utf-8 -*-
"""把 cli-jadx 从 13 verbs 同步到 26 verbs（该文件是 CRLF）。"""
import io

SRC = "ops/cli_backends.py"
with io.open(SRC, encoding="utf-8", newline="") as fh:
    s = fh.read()
crlf = "\r\n" in s
if crlf:
    s = s.replace("\r\n", "\n")

old_note = ('        "note": ("jadx 1.5.6; 13 verbs; CLI 层按产物判 verdict 不信 exit code '
            '(84 class errors, exit 1, 5169 files); semantics/xrefs/members/method/packages '
            '走 jadx.api 的 JVM 内存索引(JadxProbe.class), 是 CLI 拿不到的引用图"),')
assert old_note in s, "note 锚点缺失"
new_note = ('        "note": ("jadx 1.5.6; 26 verbs; CLI 层按产物判 verdict 不信 exit code '
            '(84 class errors, exit 1, 5169 files); semantics..packages + manifest/components/'
            'resources/resource/smali/app-classes/app-code/main-activity + 5 个 rename 全走 '
            'jadx.api 的 JVM 内存索引(JadxProbe.class), 是 CLI 拿不到的引用图; '
            'rename-variable 用两遍法(code data 必须早于 load()), 单遍 reloadCodeData 无效"),')
s = s.replace(old_note, new_note, 1)

old_block = '''            "method":    {"needs_binary": True, "needs_target": True},
            "packages":  {"needs_binary": True},
        },
    },
    "cli-kuna": {'''
assert old_block in s, "verbs 块锚点缺失"
new_block = '''            "method":    {"needs_binary": True, "needs_target": True},
            "packages":  {"needs_binary": True},
            # 官方 jadx-ai-mcp 的 13 个 GUI-only 工具，全部改走 jadx.api 落地
            "manifest":      {"needs_binary": True},
            "components":    {"needs_binary": True},
            "resources":     {"needs_binary": True},
            "resource":      {"needs_binary": True, "needs_target": True},
            "smali":         {"needs_binary": True, "needs_target": True},
            "app-classes":   {"needs_binary": True},
            "app-code":      {"needs_binary": True},
            "main-activity": {"needs_binary": True},
            "rename-class":    {"needs_binary": True, "needs_target": True},
            "rename-method":   {"needs_binary": True, "needs_target": True},
            "rename-field":    {"needs_binary": True, "needs_target": True},
            "rename-package":  {"needs_binary": True, "needs_target": True},
            "rename-variable": {"needs_binary": True, "needs_target": True},
        },
    },
    "cli-kuna": {'''
s = s.replace(old_block, new_block, 1)

# BACKEND_FLAGS: 补 --kind/--only-exported/--new-name/--class-name/--signature/--var/--reg/--ssa
old_flags = '''    "cli-jadx":   ("--out", "--limit", "--filter", "--min-len",
                   "--threads", "--deobf",
                   "--timeout", "--envelope", "--raw"),'''
assert old_flags in s, "flags 锚点缺失"
new_flags = '''    "cli-jadx":   ("--out", "--limit", "--filter", "--min-len",
                   "--threads", "--deobf",
                   "--kind", "--only-exported", "--new-name", "--class-name",
                   "--signature", "--var", "--reg", "--ssa",
                   "--timeout", "--envelope", "--raw"),'''
s = s.replace(old_flags, new_flags, 1)

if crlf:
    s = s.replace("\n", "\r\n")
with io.open(SRC, "w", encoding="utf-8", newline="") as fh:
    fh.write(s)

import ast
ast.parse(io.open(SRC, encoding="utf-8").read())
print("ok verbs=%d" % s.count('"needs_binary"'))
