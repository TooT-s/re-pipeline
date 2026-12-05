import io, sys

P = "ops/bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
ins = io.open("tmp/bn_new_verbs.txt", encoding="utf-8", newline="").read()

anchor = '    if mode == "report":\n'
assert anchor in s, "anchor not found"
assert ins not in s, "already inserted"
s = s.replace(anchor, ins + anchor, 1)

# 补 _items / _addr 两个辅助函数（插在 _resolve 之前）
helpers = '''def _items(args):
    """把 items(列表) / item(单条) / --filter 兜底成操作列表。

    统一入口的理由：这 6 个 verb 每个都支持"一条"和"一批"，
    若各写一遍 JSON 解析，参数形状会漂移。
    """
    raw = args.get("items")
    if raw is None:
        raw = args.get("item")
    if raw is None:
        f = args.get("filter")
        if f and f.strip().startswith("{"):
            raw = f
        elif f:
            return [{"target": f}]
        else:
            return [{"op": "list"}]
    if isinstance(raw, (list, tuple)):
        return [dict(x) if isinstance(x, dict) else {"target": x} for x in raw]
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, str):
        try:
            import json as _json
            v = _json.loads(raw)
            if isinstance(v, list):
                return [dict(x) if isinstance(x, dict) else {"target": x} for x in v]
            if isinstance(v, dict):
                return [v]
        except Exception:
            pass
        return [{"target": raw}]
    return [{"op": "list"}]


def _addr(bv, v):
    """把 "0x1234" / 十进制 / 符号名 / 函数名 解析成地址；失败返回 None。"""
    if v is None:
        return None
    if isinstance(v, int):
        return v
    t = str(v).strip()
    if not t:
        return None
    try:
        return int(t, 16) if t.lower().startswith("0x") else int(t)
    except ValueError:
        pass
    fn = _resolve(bv, t)
    if fn is not None:
        return fn.start
    try:
        syms = bv.get_symbols_by_name(t)
        if syms:
            return syms[0].address
    except Exception:
        pass
    return None


'''
marker = "def _resolve(bv, target):"
assert marker in s
s = s.replace(marker, helpers + marker, 1)

io.open(P, "w", encoding="utf-8", newline="").write(s)
print("lines:", s.count("\n") + 1)
