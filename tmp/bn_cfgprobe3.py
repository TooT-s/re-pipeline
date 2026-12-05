# -*- coding: utf-8 -*-
import json, sys
BP = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
if BP not in sys.path:
    sys.path.insert(0, BP)
import binaryninja as bn
bv = bn.load(r"C:\Windows\System32\notepad.exe")
out = {}
# 找 BB 最多的函数
best = None
bn_ = 0
for f in bv.functions:
    try:
        n = len(list(f.basic_blocks))
    except Exception:
        continue
    if n > bn_:
        bn_ = n; best = f
out["biggest"] = {"name": best.name if best else None,
                  "bb": bn_, "start": hex(best.start) if best else None}
if best:
    for name, gt in [("normal", bn.enums.FunctionGraphType.NormalFunctionGraph),
                     ("mlil", bn.enums.FunctionGraphType.MediumLevelILFunctionGraph)]:
        try:
            g = best.create_graph(gt, None)
            ns = list(g.nodes)
            rec = {"nodes": len(ns), "edges": 0}
            for n in ns:
                try: rec["edges"] += len(list(n.outgoing_edges))
                except Exception: pass
            if ns:
                rec["node0"] = str(ns[0])
                rec["node0_cls"] = type(ns[0]).__name__
            out[name] = rec
        except Exception as ex:
            out[name] = "ERR " + type(ex).__name__ + ": " + str(ex)[:160]
print(json.dumps(out, indent=1))
