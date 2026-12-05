import io

P = "ops/bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()

# ═══ 1) comment: 支持 op=list 枚举全部注释 ───────────────────────────────
old = '''        items = _items(args)
        rows = []
        for it in items:
            ea = _addr(bv, it.get("ea") or it.get("target") or target)
            op = (it.get("op") or "get").lower()'''
new = '''        items = _items(args)
        rows = []
        for it in items:
            op = (it.get("op") or "get").lower()
            # list 不需要地址：bv.address_comments 是 dict{ea: text}，
            # 直接枚举即可（实测 notepad.exe 上 len=0，合法空集）。
            # 早期版本漏了这个分支，导致 `comment --filter '{"op":"list"}'`
            # 落到 _addr(bv, "") 报 "地址不可解析"。
            if op == "list":
                lim = _limit(args) or 500
                flt = args.get("filter") or ""
                if flt.strip().startswith("{"):
                    flt = ""
                found = []
                try:
                    for a, txt in list(bv.address_comments.items()):
                        if flt and flt not in str(txt):
                            continue
                        found.append({"ea": a, "addr_hex": "0x%x" % a,
                                      "comment": str(txt)})
                        if len(found) >= lim:
                            break
                except Exception as exc:
                    rows.append({"op": "list",
                                 "error": "%s: %s" % (type(exc).__name__, exc)})
                    continue
                rows.append({"op": "list", "comments": found,
                             "count": len(found)})
                continue
            ea = _addr(bv, it.get("ea") or it.get("target") or target)'''
assert old in s, "comment head not found"
s = s.replace(old, new, 1)

# ═══ 2) symbol: get_symbols_at 不存在 ───────────────────────────────────
# 实测 BinaryView 的符号 API:
#   get_symbol_at(ea)                -> 单个 Symbol
#   get_symbols(start, length)       -> 区间 Symbol 列表
#   get_symbols_of_type(type, ...)   -> 按类型
#   symbols                          -> SymbolMapping(3723 项)
# 没有 get_symbols_at —— 早期代码全用错，写入后回读必然报
# AttributeError: 'BinaryView' object has no attribute 'get_symbols_at'
old = '''                        bv.define_user_symbol(bn.Symbol(stype, ea, name))
                        syms = list(bv.get_symbols_at(ea))
                        rec["symbols_after"] = [str(s.name) for s in syms]
                        rec["read_back_ok"] = any(str(s.name) == name for s in syms)
                elif op == "undefine":
                    before = [str(s.name) for s in bv.get_symbols_at(ea)]
                    for s in list(bv.get_symbols_at(ea)):
                        bv.undefine_user_symbol(s)
                    rec["before"] = before
                    rec["after"] = [str(s.name) for s in bv.get_symbols_at(ea)]'''
new = '''                        bv.define_user_symbol(bn.Symbol(stype, ea, name))
                        syms = _syms_at(bv, ea)
                        rec["symbols_after"] = [str(s.name) for s in syms]
                        rec["read_back_ok"] = any(str(s.name) == name for s in syms)
                elif op == "undefine":
                    syms = _syms_at(bv, ea)
                    rec["before"] = [str(s.name) for s in syms]
                    for s in syms:
                        try:
                            bv.undefine_user_symbol(s)
                        except Exception:
                            bv.undefine_auto_symbol(s)
                    rec["after"] = [str(s.name) for s in _syms_at(bv, ea)]'''
assert old in s, "symbol readback not found"
s = s.replace(old, new, 1)

# ═══ 3) 新增 _syms_at helper（放在 _items 之后）═══════════════════════════
anchor = '''def _items(args):'''
helper = '''def _syms_at(bv, ea):
    """取某地址上的全部符号。

    实测坑:BinaryView **没有** `get_symbols_at`(早期写成那样,
    `symbol define` 一写入就 `AttributeError: 'BinaryView' object has no
    attribute 'get_symbols_at'`)。BN 6.0 只有:
        get_symbol_at(ea)              -> Symbol | None
        get_symbols(start, length)     -> list[Symbol]  (区间)
        get_symbols_of_type(t, s, l)   -> list[Symbol]
        symbols                        -> SymbolMapping
    这里用区间查询取该地址上的全部符号(含 auto + user)。
    """
    out = []
    try:
        one = bv.get_symbol_at(ea)
        if one is not None:
            out.append(one)
    except Exception:
        pass
    try:
        for s in bv.get_symbols(ea, 1):
            if s is not None and s not in out:
                out.append(s)
    except Exception:
        pass
    return out


def _items(args):'''
assert anchor in s, "_items anchor not found"
s = s.replace(anchor, helper, 1)

io.open(P, "w", encoding="utf-8", newline="").write(s)
print("ok lines:", s.count("\n") + 1)
