import json

# 脚本逃生舱契约:设置 payload 字典。
f = None
for fn in bv.functions:
    if fn.name == "memset":
        f = fn
        break

if f is None:
    payload = {"error": "memset not found"}
else:
    sl = f.stack_layout
    out = {"type": type(sl).__name__,
           "repr": repr(sl)[:400],
           "len": len(sl) if hasattr(sl, "__len__") else None}

    elems = []
    try:
        for el in list(sl)[:10]:
            elems.append({"cls": type(el).__name__, "repr": repr(el)[:200]})
    except Exception as e:
        elems = [{"err": type(e).__name__}]
    out["elems"] = elems

    # 用 mlil 变量拿真实栈布局
    try:
        mv = []
        for v in f.mlil.vars:
            mv.append({"name": str(v.name), "type": str(v.type),
                       "storage": getattr(v, "storage", None)})
        out["mlil_vars"] = mv[:25]
        out["mlil_vars_count"] = len(mv)
    except Exception as e:
        out["mlil_vars"] = "ERR " + type(e).__name__

    # 栈槽:current_function 的 stack_adjustment 与参数
    try:
        out["params"] = [{"name": str(p.name), "type": str(p.type)}
                         for p in f.parameter_vars]
    except Exception as e:
        out["params"] = "ERR " + type(e).__name__

    payload = out
