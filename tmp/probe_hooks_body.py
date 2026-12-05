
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
