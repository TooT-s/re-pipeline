# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\cli_backends.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
def rep(old, new, tag):
    global s
    o = old.replace("\n", nl); n = new.replace("\n", nl)
    if o not in s:
        print("!! MISS", tag); return False
    s = s.replace(o, n, 1); print("OK", tag); return True

ok = True
ok &= rep('''            "project":       {"needs_binary": True},''',
'''            "project":       {"needs_binary": True},
            # ── 2026-12-04 全 API 面清点（dump 416+241+193 个方法后取差集）──
            "defuse":        {"needs_binary": True, "needs_target": True},
            "refs-from":     {"needs_binary": True},
            "tags":          {"needs_binary": True},
            "metadata":      {"needs_binary": True},
            "cfg":           {"needs_binary": True, "needs_target": True},
            "expr":          {"needs_binary": True},''',
"cli-bn verbs +6")

ok &= rep('''        "note": ("Binary Ninja headless; 29 verbs; ~4 ms/function marginal after a 12.6 s load; "''',
'''        "note": ("Binary Ninja headless; 35 verbs; ~4 ms/function marginal after a 12.6 s load; "''',
"cli-bn note 29->35")

# flags: 新增 8 个
ok &= rep('''    "cli-bn":     ("--out", "--limit", "--filter", "--min-len", "--min-size",''',
'''    "cli-bn":     ("--out", "--limit", "--filter", "--min-len", "--min-size",
                   "--var", "--ssa", "--il", "--all", "--action", "--name",
                   "--address", "--text",''',
"cli-bn flags +8")

if ok:
    try: ast.parse(s)
    except SyntaxError as e:
        print("!! SYNTAX", e); sys.exit(1)
    io.open(P, "w", encoding="utf-8", newline="").write(s)
    print("written")
sys.exit(0 if ok else 1)
