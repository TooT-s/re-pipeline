
import json
payload = {"found": {}, "modules_ok": [], "modules_err": []}

KEYS = ("Optimizer", "perfcounter", "perf_", "LogCrawler", "MasterOptimizer",
        "optlog", "microcode_filter", "MicrocodeFilter", "mba_ranges",
        "set_mba_maturity", "get_mba_maturity", "hexrays")

def scan(mod, tag):
    names = [n for n in dir(mod)
             if any(k.lower() in n.lower() for k in KEYS)]
    if names:
        payload["found"][tag] = sorted(names)[:60]

for modname in ("ida_hexrays", "ida_ida", "ida_idp", "ida_funcs", "ida_auto",
                "ida_kernwin", "ida_lines"):
    try:
        m = __import__(modname)
        payload["modules_ok"].append(modname)
        scan(m, modname)
    except Exception as e:
        payload["modules_err"].append("%s: %s" % (modname, e))

try:
    import ida_hexrays
    payload["hexrays_version"] = ida_hexrays.get_hexrays_version()
    # 优化器日志是否可读：这些是 hexrays.hpp 里的接口名
    for api in ("get_mba", "create_mba", "mba_t", "hexrays_failure_t",
                "decompile_func", "set_hexrays_allow_native_optimizers"):
        payload["has_" + api] = hasattr(ida_hexrays, api)
except Exception as e:
    payload["hexrays_version"] = "ERR %s" % e

print(json.dumps(payload, ensure_ascii=False))
