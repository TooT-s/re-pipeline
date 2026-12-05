import json, sys

def run(bv):
    from binaryninja import BinaryView  # noqa
    f = None
    for fn in bv.functions:
        if fn.name == "memset":
            f = fn
            break
    out = {}
    if f is None:
        return {"error": "memset not found"}
    sl = f.stack_layout
    out["type"] = type(sl).__name__
    out["repr"] = repr(sl)[:400]
    out["len"] = len(sl) if hasattr(sl, "__len__") else None
    # try attributes
    for attr in ("stack_adjustment", "stack_layout", "incoming_variances",
                 "vars", "parameter_vars", "local_variables"):
        try:
            v = getattr(f, attr)
            out["attr_" + attr] = repr(v)[:300]
        except Exception as e:
            out["attr_" + attr] = "ERR " + type(e).__name__
    # enumerate stack vars via mlil
    try:
        names = []
        for v in f.mlil.vars:
            try:
                names.append({"name": v.name, "type": str(v.type),
                              "storage": getattr(v, "storage", None)})
            except Exception:
                names.append({"name": "?"})
        out["mlil_vars"] = names[:20]
        out["mlil_vars_count"] = len(names)
    except Exception as e:
        out["mlil_vars"] = "ERR %s" % type(e).__name__
    # each element of stack_layout
    try:
        elems = []
        for el in list(sl)[:10]:
            elems.append({"repr": repr(el)[:200], "cls": type(el).__name__})
        out["elems"] = elems
    except Exception as e:
        out["elems"] = "ERR %s" % type(e).__name__
    return out

sys.stderr.write(json.dumps(run(bv), ensure_ascii=True, indent=1))
