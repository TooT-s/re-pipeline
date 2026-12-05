# -*- coding: utf-8 -*-
"""查 find_text_between / find_binary_sequence 的真实签名与返回。"""
import io
import json
import os
import shutil
import tempfile
import inspect

import idapro
idapro.enable_console_messages(False)
import ida_domain

SRC = r"C:\Users\20484\Documents\Default Project\bn_extract\plugins\windbg-installer.exe"
d = tempfile.mkdtemp(prefix="pf-")
DST = os.path.join(d, "s.exe")
shutil.copy2(SRC, DST)

R = {}
with ida_domain.Database.open(DST) as db:
    B = db.bytes
    for name in ("find_text_between", "find_binary_sequence", "find_bytes_between",
                 "find_immediate_between"):
        try:
            R[name + "_sig"] = str(inspect.signature(getattr(B, name)))
        except Exception as e:
            R[name + "_sig"] = "ERR " + str(e)[:80]

    # 逐个试调用形状
    attempts = [
        ("find_text_between(str)", lambda: B.find_text_between("This program")),
        ("find_text_between(str,start,end)", lambda: B.find_text_between(
            "This program", db.minimum_ea, db.maximum_ea)),
        ("find_binary_sequence(hexstr)", lambda: B.find_binary_sequence("48895c24")),
        ("find_binary_sequence(bytes)", lambda: B.find_binary_sequence(b"\x48\x89\x5c\x24")),
    ]
    for label, fn in attempts:
        try:
            v = fn()
            R[label] = "%s | repr=%r" % (type(v).__name__, v if not hasattr(v, "__iter__") else list(v)[:5])
        except Exception as e:
            R[label] = "ERR %s: %s" % (type(e).__name__, str(e)[:110])

    # strings 里有没有 "This program"
    hits = [s for s in db.strings.get_all() if "This program" in str(getattr(s, "contents", ""))]
    R["strings_hits"] = [str(getattr(s, "address", None)) for s in hits][:5]

io.open(r"tmp\p_find.json", "w", encoding="utf-8").write(
    json.dumps(R, indent=1, ensure_ascii=False, default=str))
print(json.dumps(R, indent=1, ensure_ascii=False, default=str))
