# -*- coding: utf-8 -*-
import json, sys
BP = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
if BP not in sys.path:
    sys.path.insert(0, BP)
import binaryninja as bn

bv = bn.load(r"C:\Windows\System32\notepad.exe")
out = {}
func = None
for f in bv.functions:
    if f.name.lower().endswith("memset"):
        func = f; break
out["func"] = func.name if func else None
if func:
    out["start"] = hex(func.start)
    out["bb_n"] = len(list(func.basic_blocks))
    out["mlil_n"] = len(list(func.mlil.instructions)) if func.mlil else 0
    for name, gt in [("normal", bn.enums.FunctionGraphType.NormalFunctionGraph),
                     ("mlil", bn.enums.FunctionGraphType.MediumLevelILFunctionGraph)]:
        try:
            g = func.create_graph(gt, None)
            rec = {"cls": type(g).__name__, "str": str(gt)}
            ns = list(g.nodes) if hasattr(g, "nodes") else []
            rec["nodes"] = len(ns)
            if ns:
                n0 = ns[0]
                rec["node0_cls"] = type(n0).__name__
                rec["node0_start"] = str(getattr(n0, "start", None))
                rec["node0_out"] = len(list(getattr(n0, "outgoing_edges", [])))
            out[name] = rec
        except Exception as ex:
            out[name] = "ERR " + type(ex).__name__ + ": " + str(ex)[:200]
    # BB 级
    bbs = list(func.basic_blocks)
    edges = 0
    for b in bbs:
        try: edges += len(list(b.outgoing_edges))
        except Exception: pass
    out["bb_edges"] = edges
    if bbs:
        out["bb0_out"] = len(list(bbs[0].outgoing_edges))
        out["bb0_str"] = str(bbs[0])
print(json.dumps(out, indent=1))
