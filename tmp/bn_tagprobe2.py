# -*- coding: utf-8 -*-
import json, sys, inspect
BP = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
if BP not in sys.path:
    sys.path.insert(0, BP)
import binaryninja as bn
bv = bn.load(r"C:\Windows\System32\notepad.exe")
out = {}
out["add_tag_doc"] = (bn.BinaryView.add_tag.__doc__ or "")[:600]
out["add_user_tag"] = "add_user_tag" in dir(bv)
out["get_tags_doc"] = (bn.BinaryView.get_tags.__doc__ or "")[:300]
# Tag class
try:
    T = bn.Tag
    out["Tag_init"] = str(inspect.signature(T.__init__))
    out["Tag_doc"] = (T.__doc__ or "")[:500]
except Exception as ex:
    out["Tag_err"] = str(ex)[:150]
# 试构造 Tag 对象
EA = 0x140001000
for name, fn in [
    ("Tag(auto,type,data)", lambda: bn.Tag(True, "Note", "x")),
    ("Tag(type,data)", lambda: bn.Tag("Note", "x")),
    ("bv.add_auto_tag", lambda: bv.add_auto_tag(EA, "Note", "a") if hasattr(bv, "add_auto_tag") else "NO"),
    ("bv.add_user_tag", lambda: bv.add_user_tag(EA, "Note", "u") if hasattr(bv, "add_user_tag") else "NO"),
]:
    try:
        r = fn()
        out[name] = "ok " + str(r)[:80]
    except Exception as ex:
        out[name] = "ERR " + type(ex).__name__ + ": " + str(ex)[:160]
out["after_all_n"] = len(list(bv.get_tags()))
out["after_at_n"] = len(list(bv.get_tags_at(EA)))
# 试都不带字符串 type
for kw in [dict(), ]:
    pass
try:
    bv.add_tag(EA, "Note", "z", False)
    out["user_false"] = len(list(bv.get_tags()))
except Exception as ex:
    out["user_false"] = "ERR " + str(ex)[:120]
print(json.dumps(out, indent=1))
