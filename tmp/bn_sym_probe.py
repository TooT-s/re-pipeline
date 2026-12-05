out = {}
# 1) 符号查询 API 到底叫什么
cands = ["get_symbols_at", "get_symbol_at", "get_symbols", "get_symbols_of_type",
         "get_symbol_by_name", "get_symbols_in_range", "symbols"]
for c in cands:
    out["bv_has_" + c] = hasattr(bv, c)

# 2) 真正的签名（若存在）
for c in ("get_symbols_at", "get_symbols_in_range"):
    if hasattr(bv, c):
        try:
            f = getattr(bv, c)
            out["sig_" + c] = str(getattr(f, "__doc__", ""))[:300]
        except Exception as e:
            out["sig_" + c] = "ERR " + type(e).__name__

# 3) 注释枚举
out["address_comments_type"] = type(getattr(bv, "address_comments", None)).__name__
try:
    ac = bv.address_comments
    items = list(ac.items())[:5] if hasattr(ac, "items") else str(ac)[:200]
    out["address_comments_sample"] = str(items)[:400]
    out["address_comments_len"] = len(ac) if hasattr(ac, "__len__") else None
except Exception as e:
    out["address_comments_err"] = type(e).__name__

# 4) 找到有符号的地址做样本
sample_ea = None
try:
    syms = list(bv.get_symbols())[:5]
    out["first_symbols"] = [{"ea": hex(s.address), "name": str(s.name),
                             "type": str(s.type)} for s in syms]
    if syms:
        sample_ea = syms[0].address
except Exception as e:
    out["first_symbols"] = "ERR %s" % type(e).__name__

# 5) 拿 sample_ea 试各种取符号的方式
if sample_ea is not None:
    out["sample_ea"] = hex(sample_ea)
    for c in ("get_symbols_at", "get_symbols_in_range"):
        if hasattr(bv, c):
            try:
                r = getattr(bv, c)(sample_ea, 1)
                out["call_" + c] = [str(s.name) for s in r][:5]
            except Exception as e:
                out["call_" + c] = "ERR %s: %s" % (type(e).__name__, e)
    try:
        f = bv.get_function_at(sample_ea)
        out["func_at_sample"] = f.name if f else None
        if f:
            out["func_symbol"] = str(f.symbol.name) if f.symbol else None
    except Exception as e:
        out["func_at_sample"] = "ERR %s" % type(e).__name__

# 6) Project 组件
try:
    import binaryninja as b
    out["has_project_module"] = hasattr(b, "Project")
    if hasattr(b, "Project"):
        out["Project_attrs"] = [a for a in dir(b.Project) if not a.startswith("_")][:20]
except Exception as e:
    out["project_err"] = type(e).__name__

payload = out
