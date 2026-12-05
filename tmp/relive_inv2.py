# -*- coding: utf-8 -*-
import sys, os, io, ast
OPS = r"C:\Users\20484\Documents\Default Project\ops"
sys.path.insert(0, OPS)
import cli_backends as C

print("%-12s %-7s %-8s %s" % ("backend", "driver", "registry", "verdict"))
tot = 0
for n, be in sorted(C.CLI_BACKENDS.items()):
    reg = list(be.get("verbs") or []); tot += len(reg)
    p = os.path.join(OPS, os.path.basename(str(be.get("driver"))))
    dv = None
    try:
        for node in ast.parse(io.open(p, encoding="utf-8", errors="replace").read()).body:
            if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "VERBS":
                dv = [e.value for e in node.value.elts]; break
    except Exception as e:
        print("%-12s ERR %s" % (n, e)); continue
    same = dv is not None and set(dv) == set(reg)
    print("%-12s %-7d %-8d %s" % (n, len(dv or []), len(reg),
          "OK" if same else "MISMATCH %s" % (set(dv or []) ^ set(reg))))
print("合计 =", tot)
