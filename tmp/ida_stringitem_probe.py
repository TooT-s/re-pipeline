import json
import os

out = os.environ.get("IDA_OUT")
res = {}
try:
    import idautils
    st = idautils.Strings()
    st.setup(strtypes=[0, 1, 2], minlen=4)
    rows = []
    for i, s in enumerate(st):
        if i >= 3:
            break
        attrs = {}
        for name in ("ea", "length", "strtype", "type", "len", "width",
                     "is_2_byte", "is_32_bit", "is_1_byte"):
            try:
                attrs[name] = getattr(s, name)
            except Exception as exc:
                attrs[name] = "ERR:" + type(exc).__name__
        rows.append({"dir_public": [d for d in dir(s) if not d.startswith("_")],
                     "attrs": {k: str(v) for k, v in attrs.items()},
                     "str": str(s)[:40]})
    res["stringitem"] = rows
except Exception as exc:
    res["stringitem_error"] = type(exc).__name__ + ": " + str(exc)

try:
    import ida_nalt
    res["nalt_has_get_strtype"] = hasattr(ida_nalt, "get_str_type")
except Exception as exc:
    res["nalt_error"] = str(exc)

res["ida_version"] = getattr(__import__("idaapi"), "get_kernel_version", lambda: "?")()
payload = res
