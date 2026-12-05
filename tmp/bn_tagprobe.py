# -*- coding: utf-8 -*-
import json, sys
BP = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
if BP not in sys.path:
    sys.path.insert(0, BP)
import binaryninja as bn
bv = bn.load(r"C:\Windows\System32\notepad.exe")
out = {}
EA = 0x140001000
# 1) add_tag 签名 (addr, tag_type_name, data, user=True)
for tt in ["Note", "User", "Bookmark", "user"]:
    try:
        bv.add_tag(EA, tt, "m%d" % len(out), True)
        out["add_" + tt] = "ok"
    except Exception as ex:
        out["add_" + tt] = "ERR " + type(ex).__name__ + ": " + str(ex)[:120]
try:
    tags = list(bv.get_tags())
    out["all_tags"] = [(hex(a), str(t.type), str(t.data)) for a, t in tags[:10]]
    out["all_n"] = len(tags)
except Exception as ex:
    out["all_err"] = str(ex)[:150]
try:
    at = list(bv.get_tags_at(EA))
    out["at_n"] = len(at)
    out["at"] = [(str(t.type), str(t.data)) for t in at[:10]]
except Exception as ex:
    out["at_err"] = str(ex)[:150]
# Tag 类型有哪些可用?
try:
    out["tag_types_avail"] = [str(x) for x in bn.enums.TagType][:20]
except Exception as ex:
    out["TagType_err"] = str(ex)[:100]
# create_tag
try:
    t = bv.create_tag(bn.enums.TagType.User, "created1")
    bv.add_tag(EA, t)
    out["create_tag"] = "ok"
    out["at_n2"] = len(list(bv.get_tags_at(EA)))
except Exception as ex:
    out["create_tag"] = "ERR " + type(ex).__name__ + ": " + str(ex)[:150]
print(json.dumps(out, indent=1))
