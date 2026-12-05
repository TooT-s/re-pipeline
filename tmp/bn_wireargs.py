# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
old = '''        backend_args = {"limit": args.limit or 0, "filter": args.filter,
                        "min_len": args.min_len, "min_size": args.min_size,
                        "out": args.out}'''
new = '''        backend_args = {"limit": args.limit or 0, "filter": args.filter,
                        "min_len": args.min_len, "min_size": args.min_size,
                        "out": args.out,
                        # 6 个新动词的入参（2026-12-04）
                        "var": args.var, "ssa": args.ssa, "il": args.il,
                        "all": args.all, "action": args.action,
                        "name": args.name, "address": args.address,
                        "text": args.text}'''
o = old.replace("\n", nl); n = new.replace("\n", nl)
if o not in s:
    print("!! MISS"); sys.exit(1)
s = s.replace(o, n, 1)
try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK wired")
