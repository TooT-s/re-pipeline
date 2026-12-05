# -*- coding: utf-8 -*-
"""两件事一起探：
  A) IDA Hexrays_Hooks 能否当「优化器日志」用（未完成项 4）
  B) 本机有没有 keystone（用于手搓 CFF 阳性对照，未完成项 2）
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
BODY = r'''
import json
payload = {}
try:
    import ida_hexrays
    h = ida_hexrays.Hexrays_Hooks()
    payload["hook_methods"] = [n for n in dir(h) if n.startswith("hxe_")]
    payload["maturity_consts"] = {}
    for n in dir(ida_hexrays):
        if n.startswith("MMAT_") or n in ("MERR_OK", "MERR_BLOCK",
                                          "MERR_INTERR", "MERR_REGMAP",
                                          "MERR_LOOP"):
            try:
                payload["maturity_consts"][n] = int(getattr(ida_hexrays, n))
            except Exception:
                pass
    # microcode_filter_t 的方法（可否替换 MBA 指令流）
    try:
        f = ida_hexrays.microcode_filter_t()
        payload["filter_methods"] = [n for n in dir(f) if not n.startswith("_")]
    except Exception as e:
        payload["filter_methods"] = "ERR %s" % e
    try:
        r = ida_hexrays.mba_ranges_t()
        payload["ranges_methods"] = [n for n in dir(r) if not n.startswith("_")]
    except Exception as e:
        payload["ranges_methods"] = "ERR %s" % e
except Exception as e:
    payload["hexrays_err"] = str(e)

try:
    import keystone
    payload["keystone"] = getattr(keystone, "__version__", "present")
except Exception as e:
    payload["keystone"] = "MISSING: %s" % e
print(json.dumps(payload, ensure_ascii=False))
'''


def main():
    import subprocess
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "probe_hooks_body.py")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(BODY)
    import cli_backends as C
    r = C.cli_call("cli-ida", "script", {"binary": SO, "target": p, "timeout": 900})
    print("ok", r.get("ok"), "exit", r.get("exit"))
    j = r.get("json") or {}
    print(json.dumps(j, ensure_ascii=False, indent=1)[:2200])
    if not r.get("ok"):
        print("tail", (r.get("stderr_tail") or "")[:600])

    # keystone 在系统 python 里查（cli-ida 用的是 idat 自带解释器）
    q = subprocess.run(
        [sys.executable, "-c",
         "import json;"
         "r={};\n"
         "try:\n import keystone; r['keystone']=keystone.__version__\n"
         "except Exception as e: r['keystone']='MISSING: '+str(e)\n"
         "try:\n import capstone; r['capstone']=capstone.__version__\n"
         "except Exception as e: r['capstone']='MISSING'\n"
         "print(json.dumps(r))"],
        capture_output=True, text=True)
    print("host:", q.stdout.strip() or q.stderr.strip()[:300])


if __name__ == "__main__":
    main()
