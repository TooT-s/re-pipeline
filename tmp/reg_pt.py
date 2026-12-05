# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\cli_backends.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
# 在 PASSTHROUGH_FLAGS 里补 --il(str) / --all(bool) / --ssa 已有?
add = '''    # 2026-12-04: 6 个新 BN 动词的开关。--il/--ssa/--all 是布尔或枚举型，
    # 必须在这里登记，否则 flags_for() 取交集时会被丢掉（审计 F-04 同因）。
    "--il": "str",
    "--all": "bool",
    "--ssa": "bool",
    "--var": "str",
    "--action": "str",
    "--name": "str",
    "--address": "str",
    "--text": "str",
'''
anchor = '''    "--out": "str",
    "--limit": "int",'''
a = anchor.replace("\n", nl)
if a not in s:
    print("!! MISS anchor"); sys.exit(1)
# 只在 Pocket 后插一次: 找 PASSTHROUGH_FLAGS = 之后的第一个 "--out"
i = s.find("PASSTHROUGH_FLAGS")
j = s.find(a, i)
if j < 0:
    print("!! MISS in block"); sys.exit(1)
s = s[:j] + add.replace("\n", nl) + s[j:]
try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK passthrough added")
