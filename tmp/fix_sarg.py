# -*- coding: utf-8 -*-
"""聚合器: --script-arg 既在 allowed 表(=通用循环发一次)又被 needs_script 段再发一次 -> 重复。
   让通用循环跳过 script_arg, 只由 needs_script 段统一处理(它支持 list)。"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\cli_backends.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

old = '''    for flag, kind in allowed:
        key = flag.lstrip("-").replace("-", "_")
        if key not in args or args[key] is None or args[key] == "":
            continue'''
new = '''    for flag, kind in allowed:
        key = flag.lstrip("-").replace("-", "_")
        # `--script-arg` 由下面的 needs_script 段统一发(那里支持 list 形态),
        # 通用循环必须跳过它, 否则会发两次(实测 `script x.exe p.py --script-arg a --script-arg a`)。
        if flag == "--script-arg":
            continue
        if key not in args or args[key] is None or args[key] == "":
            continue'''
assert old in s
s = s.replace(old, new, 1)

# needs_script 段兼容标量字符串(现在只吃 list)
old2 = '''    if spec.get("needs_script"):
        for kv in (args.get("script_arg") or []):
            argv.extend(["--script-arg", str(kv)])'''
new2 = '''    if spec.get("needs_script"):
        sa = args.get("script_arg")
        if sa is None or sa == "":
            sas = []
        elif isinstance(sa, (list, tuple)):
            sas = list(sa)
        else:
            sas = [sa]
        for kv in sas:
            argv.extend(["--script-arg", str(kv)])'''
assert old2 in s
s = s.replace(old2, new2, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
