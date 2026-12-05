# -*- coding: utf-8 -*-
import json, sys
BP = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
if BP not in sys.path:
    sys.path.insert(0, BP)
import binaryninja as bn

bv = bn.load(r"C:\Windows\System32\notepad.exe", update_analysis=False)
out = {}
func = None
for f in bv.functions:
    if "memset" in f.name.lower() and f.mlil is not None:
        func = f; break
out["func"] = func.name
out["bb_n"] = len(list(func.basic_blocks))
out["mlil_n"] = len(list(func.mlil.instructions)) if func.mlil else 0

for name, gt in [("normal", bn.enums.FunctionGraphType.NormalFunctionGraph),
                 ("mlil", bn.enums.FunctionGraphType.MediumLevelILFunctionGraph)]:
    try:
        g = func.create_graph(gt, None)
        out[name] = {
            "type": type(g).__name__,
            "has_nodes": hasattr(g, "nodes"),
            "nodes": len(list(g.nodes)) if hasattr(g, "nodes") else None,
            "keys": [k for k in dir(g) if not k.startswith("_")][:25],
        }
        if hasattr(g, "nodes"):
            ns = list(g.nodes)
            if ns:
                n0 = ns[0]
                out[name]["node0"] = {
                    "cls": type(n0).__name__,
                    "start": str(getattr(n0, "start", None)),
                    "keys": [k for k in dir(n0) if not k.startswith("_")][:25],
                }
    except Exception as ex:
        out[name] = "ERR " + str(ex)[:200]

# 另一个入口: 从 MLIL 指令手工构图（BB 级）
try:
    bbs = list(func.basic_blocks)
    edges = 0
    for b in bbs:
        try:
            edges += len(list(b.outgoing_edges))
        except Exception:
            pass
    out["bb_edges"] = edges
    if bbs:
        b0 = bbs[0]
        out["bb0"] = {"cls": type(b0).__name__,
                      "start": hex(b0.start),
                      "keys": [k for k in dir(b0) if not k.startswith("_")][:30]}
        try:
            out["bb0_out"] = len(list(b0.outgoing_edges))
        except Exception as ex:
            out["bb0_out"] = "ERR " + str(ex)[:80]
except Exception as ex:
    out["bb_err"] = str(ex)[:200]

print(json.dumps(out, indent=1))
