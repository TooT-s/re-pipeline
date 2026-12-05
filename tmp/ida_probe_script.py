# -*- coding: utf-8 -*-
import json, sys
res = {}
try:
    import ida_domain
    res["ida_domain"] = "OK " + str(getattr(ida_domain, "__version__", "?"))
    res["top"] = [a for a in dir(ida_domain) if not a.startswith("_")][:40]
    res["has_Database"] = hasattr(ida_domain, "Database")
    # 主要子模块
    subs = {}
    for s in ("functions","names","types","strings","xrefs","instructions",
              "operands","comments","segments","entries","imports","bytes",
              "heads","microcode","pseudocode","flowchart","database"):
        try:
            m = getattr(ida_domain, s)
            subs[s] = sorted(a for a in dir(m) if not a.startswith("_"))[:14]
        except Exception as e:
            subs[s] = "ERR " + str(e)[:40]
    res["subs"] = subs
except Exception as e:
    res["ida_domain"] = "ERR " + type(e).__name__ + ": " + str(e)[:120]

# 对照: 经典 api
try:
    import idautils, idc, ida_name, ida_bytes
    res["classic"] = "OK"
    res["demangled_probe"] = None
    import ida_funcs
    for ea in list(idautils.Functions())[:3]:
        nm = ida_name.get_name(ea)
        res.setdefault("names", []).append([hex(ea), nm[:60]])
except Exception as e:
    res["classic"] = "ERR " + str(e)[:100]

open(r"C:\\Users\\20484\\Documents\\Default Project\\tmp\\ida_probe_out.json", "w", encoding="utf-8").write(json.dumps(res, indent=1, ensure_ascii=False))
