# -*- coding: utf-8 -*-
import json, sys
BP = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
if BP not in sys.path:
    sys.path.insert(0, BP)
import binaryninja as bn
bv = bn.load(r"C:\Windows\System32\notepad.exe")
f = bv.get_function_at(0x140013154)
b = list(f.basic_blocks)[0]
out = {}
for lab, fn in [
    ("disassembly_text", lambda: str(b.disassembly_text)[:200]),
    ("disassembly_text_type", lambda: type(b.disassembly_text).__name__),
    ("disassembly_text_len", lambda: len(b.disassembly_text)),
    ("get_disassembly", lambda: str(f.get_disassembly(b.start))[:300] if hasattr(f, "get_disassembly") else "NO"),
    ("bv_get_disassembly", lambda: bv.get_disassembly(b.start)[:300]),
    ("bv_get_disassembly_text_tokens", lambda: str(bv.get_disassembly_text(b.start, 10))[:300]),
    ("mlil_basic_blocks", lambda: str(len(list(f.mlil.basic_blocks)))[:50]),
    ("b_str", lambda: str(b)),
    ("b_len", lambda: str(len(b))),
]:
    try:
        out[lab] = fn()
    except Exception as ex:
        out[lab] = "ERR " + type(ex).__name__ + ": " + str(ex)[:150]
print(json.dumps(out, indent=1))
