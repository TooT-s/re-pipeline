# -*- coding: utf-8 -*-
import ast, io, sys
P = "ops/ghidra-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
def rep(o, n, tag):
    global s
    assert o in s and s.count(o) == 1, "MISS/AMBIG: " + tag
    s = s.replace(o, n, 1); print("  ok", tag)

rep('description="headless Ghidra 驱动(6 动词 + 脚本逃生舱 + 产物自证)")',
    'description="headless Ghidra 驱动(%d 动词 + 脚本逃生舱 + 产物自证)" % len(VERBS))',
    "description")
io.open(P, "w", encoding="utf-8", newline="").write(s)
ast.parse(s); print("AST OK")
