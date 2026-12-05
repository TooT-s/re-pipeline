# -*- coding: utf-8 -*-
"""F-05b / F-04 修复: PASSTHROUGH_FLAGS 补齐 16 个缺失键 + ghidra 新 flag 入表。"""
import io, ast, sys

P = r"C:\Users\20484\Documents\Default Project\ops\cli_backends.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf:
    s = s.replace("\r\n", "\n")

# --- 1. PASSTHROUGH_FLAGS: 追加缺失的 key (按驱动实测类型) ---
old_tail = '''    # triage 的 --strings 是布尔(GoReSym 顺带提字符串), 不是 cli-ida 的 strings 动词
    "--strings": "flag",
}'''
new_tail = '''    # triage 的 --strings 是布尔(GoReSym 顺带提字符串), 不是 cli-ida 的 strings 动词
    "--strings": "flag",
    # --- 审计 F-05b/F-04: 下面这些在 BACKEND_FLAGS 里声明过, 却缺 PASSTHROUGH_FLAGS 键,
    # 导致 flags_for() 取交集后永远拿不到 -> schema 宣传可用、实际 100% 不可达。 ---
    # cli-ida
    "--decl": "str",
    "--rename": "str",
    "--bytes": "str",
    "--patch": "flag",
    # cli-bn
    "--script-arg": "str",
    # cli-jadx
    "--threads": "int",
    "--deobf": "flag",
    "--only-exported": "flag",
    "--new-name": "str",
    "--class-name": "str",
    "--signature": "str",
    "--var": "str",
    "--reg": "str",
    "--ssa": "str",
    # cli-android
    "--no-src": "flag",
    "--force": "flag",
    # cli-ghidra 新增写动词开关
    "--text": "str",
    "--comment-kind": "str",
    "--name": "str",
    "--var-type": "str",
    "--sig": "str",
    "--address": "str",
    "--data-type": "str",
    "--fields": "str",
    "--length": "int",
    "--action": "str",
    "--category": "str",
}'''
assert old_tail in s, "PASSTHROUGH_FLAGS tail not found"
s = s.replace(old_tail, new_tail, 1)

# --- 2. BACKEND_FLAGS["cli-ghidra"]: 补入新参数 ---
old_g = '''    "cli-ghidra": ("--out", "--limit", "--filter", "--min-size",
                   "--timeout", "--envelope", "--raw", "--keep", "--decompiler"),'''
new_g = '''    "cli-ghidra": ("--out", "--limit", "--filter", "--min-size",
                   "--timeout", "--envelope", "--raw", "--keep", "--decompiler",
                   "--script-arg",
                   # 29 动词扩容新增(全部对齐 ghidra-batch.py 的 add_argument)
                   "--text", "--comment-kind", "--name", "--var", "--var-type",
                   "--sig", "--address", "--data-type", "--fields", "--length",
                   "--action", "--category"),'''
assert old_g in s, "BACKEND_FLAGS cli-ghidra not found"
s = s.replace(old_g, new_g, 1)

# --- 3. BACKEND_FLAGS["cli-ida"]: 补 --script-arg (驱动确有) ---
old_i = '''                   "--decl", "--rename", "--bytes", "--patch"),'''
new_i = '''                   "--decl", "--rename", "--bytes", "--patch", "--script-arg"),'''
assert old_i in s
s = s.replace(old_i, new_i, 1)

# --- 4. BACKEND_FLAGS["cli-jadx"]: 驱动还认 --script-arg / --name / --no-src 等 ---
old_j = '''                   "--signature", "--var", "--reg", "--ssa",
                   "--timeout", "--envelope", "--raw"),'''
new_j = '''                   "--signature", "--var", "--reg", "--ssa", "--name",
                   "--script-arg", "--no-src", "--no-res", "--show-bad-code",
                   "--escape-unicode", "--no-imports", "--add-debug-lines",
                   "--mappings", "--mappings-mode", "--output-format",
                   "--timeout", "--envelope", "--raw"),'''
assert old_j in s
s = s.replace(old_j, new_j, 1)

# --- 5. PASSTHROUGH_FLAGS 还缺 jadx 的那些, 一并补 ---
old_t2 = '''    "--category": "str",
}'''
new_t2 = '''    "--category": "str",
    # cli-jadx 剩余 jadx 原生开关
    "--no-res": "flag",
    "--show-bad-code": "flag",
    "--escape-unicode": "flag",
    "--no-imports": "flag",
    "--add-debug-lines": "flag",
    "--mappings": "str",
    "--mappings-mode": "str",
    "--output-format": "str",
    # 多后端共用
    "--name": "str",
}'''
assert old_t2 in s
s = s.replace(old_t2, new_t2, 1)

if crlf:
    s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK crlf=%s bytes=%d" % (crlf, len(s)))
