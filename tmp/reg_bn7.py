# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\cli_backends.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
def rep(old, new, tag):
    global s
    o = old.replace("\n", nl); n = new.replace("\n", nl)
    if o not in s: print("!! MISS", tag); return False
    s = s.replace(o, n, 1); print("OK", tag); return True
ok = True
ok &= rep('''            "expr":          {"needs_binary": True},''',
'''            "expr":          {"needs_binary": True},
            "regval":        {"needs_binary": True, "needs_target": True},''',
"cli-bn +regval")
ok &= rep('"note": ("Binary Ninja headless; 35 verbs;', '"note": ("Binary Ninja headless; 36 verbs;', "note 35->36")
if ok:
    try: ast.parse(s)
    except SyntaxError as e: print("!! SYNTAX", e); sys.exit(1)
    io.open(P, "w", encoding="utf-8", newline="").write(s); print("written")
sys.exit(0 if ok else 1)
