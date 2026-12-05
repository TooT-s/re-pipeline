# -*- coding: utf-8 -*-
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\cli_backends.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")
old = '''    为什么不用正则: 审计 F-02 指出 `^VERBS\\s*=\\s*\\(([^)]*)\\)` 会被'''
new = '''    为什么不用正则: 审计 F-02 指出 `^VERBS\\\\s*=\\\\s*\\\\(([^)]*)\\\\)` 会被'''
assert old in s
s = s.replace(old, new, 1)
if crlf: s = s.replace("\n", "\r\n")
import warnings
with warnings.catch_warnings():
    warnings.simplefilter("error")
    try:
        ast.parse(s); print("clean")
    except SyntaxError as e:
        print("SyntaxError", e); raise SystemExit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
