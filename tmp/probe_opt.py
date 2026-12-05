
import json
out = {"found": {}}
def scan(mod, tag):
    names = [n for n in dir(mod)
             if any(k.lower() in n.lower()
                    for k in ("Optimizer", "perfcounter", "perf_", "LogCrawler",
                              "MasterOptimizer", "optlog"))]
    if names:
        out["found"][tag] = names[:40]

for modname in ("ida_hexrays", "ida_ida", "ida_idp", "ida_funcs", "ida_auto"):
    try:
        m = __import__(modname)
        scan(m, modname)
    except Exception as e:
        out.setdefault("errors", []).append("%s: %s" % (modname, e))

# hexrays 版本与是否暴露 MicrocodeFilter / 优化器接口
try:
    import ida_hexrays
    out["hexrays_version"] = ida_hexrays.get_hexrays_version()
except Exception as e:
    out["hexrays_version"] = "ERR %s" % e

print(json.dumps(out, ensure_ascii=False))
