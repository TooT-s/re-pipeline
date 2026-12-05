import binaryninja as b

methods = [m for m in dir(bv) if "symbol" in m.lower()]
out = {"bv_symbol_methods": methods}

# 逐个试签名
for m in methods:
    try:
        f = getattr(bv, m)
        doc = (getattr(f, "__doc__", "") or "").strip().replace("\n", " ")
        out["doc_" + m] = doc[:160]
    except Exception as e:
        out["doc_" + m] = "ERR " + type(e).__name__

# 在函数地址上验证
fn = None
for f in bv.functions:
    if f.name == "memset":
        fn = f
        break
if fn is not None:
    ea = fn.start
    out["fn_ea"] = hex(ea)
    for m in ("get_symbol_at", "get_symbols_of_type", "get_symbols"):
        if hasattr(bv, m):
            try:
                if m == "get_symbols_of_type":
                    r = getattr(bv, m)(b.SymbolType.FunctionSymbol)
                    r = [s for s in r if s.address == ea]
                elif m == "get_symbols":
                    r = [s for s in getattr(bv, m)() if s.address == ea]
                else:
                    r = [getattr(bv, m)(ea)]
                out["call_" + m] = [str(s.name) for s in r if s is not None][:6]
            except Exception as e:
                out["call_" + m] = "ERR %s: %s" % (type(e).__name__, e)
    # 直接查 bv.symbols
    try:
        out["bv_symbols_type"] = type(bv.symbols).__name__
        out["bv_symbols_len"] = len(bv.symbols)
        at = bv.symbols.get(ea)
        out["bv_symbols_get"] = str(at) if at else None
    except Exception as e:
        out["bv_symbols_err"] = "%s: %s" % (type(e).__name__, e)

# Profile / Project 可用性
try:
    out["Project_create_project"] = str(b.Project.create_project.__doc__ or "")[:200]
except Exception as e:
    out["Project_create_project"] = "ERR " + type(e).__name__

payload = out
