# -*- coding: utf-8 -*-
"""BN 的 tag 有**两套命名空间**: BinaryView 上的 data tag 与 Function 上的
function tag, bv.get_tags() 只返回 data tag。逐个验证真实的读回路径。"""
import json, sys
BP = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
if BP not in sys.path:
    sys.path.insert(0, BP)
import binaryninja as bn

bv = bn.load(r"C:\Windows\System32\notepad.exe")
out = {}
EA = 0x140001000
f = bv.get_function_at(EA) or next(iter(bv.functions))
out["func"] = f.name[:40]
out["func_start"] = hex(f.start)

# 已注册的 tag 类型
try:
    tt = bv.tag_types
    out["tag_types"] = sorted(str(t) for t in tt)[:20] if tt else []
    out["tag_types_n"] = len(tt) if tt else 0
except Exception as ex:
    out["tag_types"] = "ERR " + str(ex)[:100]

# 用真实存在的类型名加 data tag
types_to_try = (out.get("tag_types") or [])[:3] + ["Note", "Crashes"]
for tn in types_to_try:
    try:
        bv.add_tag(f.start, tn, "d_" + str(tn)[:8], True)
    except Exception as ex:
        out["add_" + str(tn)] = "ERR " + str(ex)[:80]

# data tag 的所有读回路径
for lab, fn in [
    ("get_tags", lambda: len(list(bv.get_tags()))),
    ("get_tags_at", lambda: len(list(bv.get_tags_at(f.start)))),
    ("tags_for_data", lambda: len(list(bv.tags_for_data(f.start)))),
    ("tags_for_address", lambda: len(list(bv.tags_for_address(f.start)))),
    ("tags_all_scopes", lambda: len(list(bv.tags_all_scopes()))),
    ("tags", lambda: len(list(bv.tags))),
    ("get_tags_in_range", lambda: len(list(bv.get_tags_in_range(f.start, f.start + 64)))),
]:
    try:
        out[lab] = fn()
    except Exception as ex:
        out[lab] = "ERR " + str(ex)[:90]

# function tag
try:
    f.add_tag("Note", "ftag1")
    out["f_add_ok"] = True
except Exception as ex:
    out["f_add_ok"] = "ERR " + str(ex)[:100]
for lab, fn in [
    ("f_tags", lambda: len(list(f.tags))),
    ("f_get_function_tags", lambda: len(list(f.get_function_tags()))),
    ("f_get_tags_at", lambda: len(list(f.get_tags_at(f.start)))),
    ("bv_tags_for_function", lambda: len(list(bv.tags_for_function(f)))),
]:
    try:
        out[lab] = fn()
    except Exception as ex:
        out[lab] = "ERR " + str(ex)[:90]

# 内容抽样
try:
    for a, t in list(bv.get_tags())[:5]:
        out.setdefault("data_tag_samples", []).append(
            [hex(a), str(t.type), str(t.data)])
except Exception:
    pass
try:
    for t in list(f.tags)[:5]:
        out.setdefault("func_tag_samples", []).append(
            [str(t.type), str(t.data)])
except Exception:
    pass
print(json.dumps(out, indent=1, ensure_ascii=False))
