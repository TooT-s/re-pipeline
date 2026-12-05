# -*- coding: utf-8 -*-
"""把 driver-only flag 补进 schema, 达成双向 1:1 一致。"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\cli_backends.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

# PASSTHROUGH_FLAGS 补 3 个
old = '''    # 多后端共用
    "--name": "str",
}'''
new = '''    # 多后端共用
    "--name": "str",
    # driver-only 补录(反向核对发现)
    "--kuna": "str",
    "--opt": "flag",
}'''
assert old in s
s = s.replace(old, new, 1)

# BACKEND_FLAGS 各处补
s = s.replace('''                   "--timeout", "--envelope", "--raw", "--jeb", "--java"),''',
              '''                   "--timeout", "--envelope", "--raw", "--jeb", "--java",
                   "--script-arg"),''', 1)
s = s.replace('''                   "--addr", "--to", "--from-addr", "--kind", "--dmode"),''',
              '''                   "--addr", "--to", "--from-addr", "--kind", "--dmode",
                   "--kuna", "--opt"),''', 1)
s = s.replace('''    "cli-angr":   ("--out", "--limit", "--filter", "--min-size",
                   "--timeout", "--envelope", "--raw", "--sort"),''',
              '''    "cli-angr":   ("--out", "--limit", "--filter", "--min-size",
                   "--timeout", "--envelope", "--raw", "--sort", "--script-arg"),''', 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
