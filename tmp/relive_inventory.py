# -*- coding: utf-8 -*-
import sys, os, io, json, socket
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import cli_backends as C

print("=== L1 CLI 编排（cli_backends 注册表实测）===")
tot = 0
for name in sorted(C.CLI_BACKENDS):
    be = C.CLI_BACKENDS[name]
    v = be.get("verbs") or []
    tot += len(v)
    print("%-13s %2d verbs  driver=%-22s timeout=%s" % (name, len(v), os.path.basename(str(be.get("driver",""))), be.get("timeout")))
print("合计 verbs =", tot, " 后端数 =", len(C.CLI_BACKENDS))
print()
print("=== 驱动 VERBS 真值（ast）===")
import ast
for n, be in sorted(C.CLI_BACKENDS.items()):
    p = be.get("driver")
    try:
        src = io.open(p, "r", encoding="utf-8", errors="replace").read()
        for node in ast.parse(src).body:
            if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "VERBS":
                dv = [e.value for e in node.value.elts]
                reg = list(be.get("verbs") or [])
                print("%-13s driver=%2d registry=%2d %s" % (n, len(dv), len(reg), "OK" if set(dv)==set(reg) else "MISMATCH %s" % (set(dv)^set(reg))))
                break
    except Exception as e:
        print("%-13s ERR %s" % (n, e))

print()
print("=== L2 restack 后端 ===")
import stack_mcp as S
print("BACKENDS 总数 =", len(S.BACKENDS))
for k, v in sorted(S.BACKENDS.items()):
    print("  %-11s %-6s %s" % (k, v.get("kind","?"), v.get("note","")[:70]))
