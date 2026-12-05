# -*- coding: utf-8 -*-
"""找 TN 真正的 tag 创建 API: 全模块 + 各类扫 '*tag*'。"""
import json, sys
BP = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
if BP not in sys.path:
    sys.path.insert(0, BP)
import binaryninja as bn

bv = bn.load(r"C:\Windows\System32\notepad.exe")
out = {}

# 1) 模块级
out["module_tag"] = [m for m in dir(bn) if "tag" in m.lower()]

# 2) 各类上带 tag 的成员
for cname in ["BinaryView", "Function", "Tag", "TagType", "BasicBlock"]:
    o = getattr(bn, cname, None)
    if o is None:
        out[cname] = "ABSENT"
        continue
    try:
        out[cname] = [m for m in dir(o) if "tag" in m.lower()]
    except Exception as ex:
        out[cname] = "ERR " + str(ex)[:80]

# 3) binaryview 模块里的 *Tag* 类
try:
    import binaryninja.binaryview as bvm
    out["binaryview_mod"] = [m for m in dir(bvm) if "Tag" in m]
except Exception as ex:
    out["binaryview_mod"] = "ERR " + str(ex)[:80]

# 4) 试 Function.add_tag
EA = 0x140001000
f = bv.get_function_at(EA)
if f is None:
    f = next(iter(bv.functions))
out["func"] = f.name
try:
    f.add_tag("Note", "ftag")
    out["func_add_tag"] = "ok"
except Exception as ex:
    out["func_add_tag"] = "ERR " + type(ex).__name__ + ": " + str(ex)[:160]
try:
    out["func_tags"] = [(str(t.type), str(t.data)) for t in f.get_tags()][:5]
    out["func_tags_n"] = len(list(f.get_tags()))
except Exception as ex:
    out["func_tags"] = "ERR " + str(ex)[:120]
out["bv_tags_after_func_add"] = len(list(bv.get_tags()))

# 5) get_tags(auto=...) 三态
for a in (None, True, False):
    try:
        out["get_tags_%s" % a] = len(list(bv.get_tags(a)))
    except Exception as ex:
        out["get_tags_%s" % a] = "ERR " + str(ex)[:80]

print(json.dumps(out, indent=1, ensure_ascii=False))
