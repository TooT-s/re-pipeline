# -*- coding: utf-8 -*-
import json, io, inspect
import idapro
idapro.enable_console_messages(False)
BIN = r"C:\Users\20484\Documents\Default Project\bn_extract\plugins\windbg-installer.exe"
import ida_domain
R = {}
try:
    with ida_domain.Database.open(BIN) as db:
        F = db.functions
        # get_all 返回什么
        allr = F.get_all()
        R["get_all_type"] = type(allr).__name__
        lst = list(allr)[:3]
        R["get_all_first3"] = [str(x)[:80] for x in lst]
        R["get_all_attrs"] = [a for a in dir(lst[0]) if not a.startswith("_")][:25] if lst else []
        # get_at
        got = F.get_at(0x140001000)
        R["get_at_type"] = type(got).__name__
        R["get_at_repr"] = str(got)[:150]
        if got is not None:
            R["got_attrs"] = [a for a in dir(got) if not a.startswith("_")][:30]
            for a in ("start_ea","end_ea","start","end","name","size","ea"):
                try: R["got_" + a] = str(getattr(got, a))[:60]
                except Exception: pass
        # get_name
        try: R["get_name_1000"] = F.get_name(0x140001000)
        except Exception as e: R["get_name_err"] = str(e)[:80]
        # get_pseudocode
        try:
            pc = F.get_pseudocode(0x140001000)
            R["pseudocode_type"] = type(pc).__name__
            txt = pc.text if hasattr(pc, "text") else str(pc)
            R["pseudocode_len"] = len(txt)
            R["pseudocode_head"] = txt[:180]
        except Exception as e: R["pseudocode_err"] = type(e).__name__ + ": " + str(e)[:120]
except Exception as e:
    R["err"] = type(e).__name__ + ": " + str(e)[:300]
io.open(r"tmp\ida_fn_api2.json","w",encoding="utf-8").write(
    json.dumps(R, indent=1, ensure_ascii=False, default=str))
print(json.dumps(R, indent=1, ensure_ascii=False, default=str)[:2600])
