# -*- coding: utf-8 -*-
"""探 IDA 的优化器日志/性能计数器在 9.5 里到底有没有可编程入口。

MasterOptimizerLogCrawler 在 IDA 的 hexrays.hpp 里，但 Python 绑定通常不导出。
这里直接问 IDA：模块里有哪些名字含 Optimizer / perf 的符号。

关键：ida-batch 的 script 动词要求脚本自己设置 `payload` 变量
（`ops/ida-batch.py` 里取的是 `payload`，不设就只有 note）。
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
import cli_backends as C  # noqa: E402

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "probe_opt_body.py")

BODY = r'''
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
'''


def main():
    with open(SCRIPT, "w", encoding="utf-8") as fh:
        fh.write(BODY)
    r = C.cli_call("cli-ida", "script",
                   {"binary": SO, "target": SCRIPT, "timeout": 900})
    print("ok", r.get("ok"), "exit", r.get("exit"))
    j = r.get("json") or {}
    print(json.dumps(j, ensure_ascii=False, indent=1)[:2600])
    if not r.get("ok"):
        print("tail:", (r.get("stderr_tail") or "")[:800])


if __name__ == "__main__":
    main()
