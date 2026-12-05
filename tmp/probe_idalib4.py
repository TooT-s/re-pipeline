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
        R["Functions_methods"] = sorted(a for a in dir(F) if not a.startswith("_"))
        # Function 类的方法
        from ida_domain.functions import Function
        R["Function_methods"] = sorted(a for a in dir(Function) if not a.startswith("_"))
        R["Function_sig"] = {}
        for mn in R["Function_methods"]:
            mo = getattr(Function, mn)
            if callable(mo):
                try: R["Function_sig"][mn] = str(inspect.signature(mo))[:130]
                except Exception: R["Function_sig"][mn] = "()"
        # 取一个函数
        rs = list(F.get_all())[:2]
        R["get_all_sample"] = [str(x) for x in rs]
        try:
            f0 = F.get_at(0x140001000)
            R["get_at_type"] = type(f0).__name__
            R["get_at_repr"] = str(f0)[:100]
            f = f0[0] if isinstance(f0, tuple) else f0
            R["f_start"] = hex(f.start_ea) if hasattr(f, "start_ea") else None
            R["f_name"] = f.name if hasattr(f, "name") else None
            R["f_size"] = f.size if hasattr(f, "size") else None
            R["f_attrs"] = [a for a in dir(f) if not a.startswith("_")][:20]
        except Exception as e:
            R["get_at_err"] = type(e).__name__ + ": " + str(e)[:150]
except Exception as e:
    R["err"] = type(e).__name__ + ": " + str(e)[:300]
io.open(r"tmp\ida_fn_api.json","w",encoding="utf-8").write(
    json.dumps(R, indent=1, ensure_ascii=False, default=str))
print("Functions:", R.get("Functions_methods"))
print("Function:", R.get("Function_methods"))
print("get_all:", R.get("get_all_sample"))
print("get_at:", R.get("get_at_type"), R.get("get_at_repr"))
print("f:", R.get("f_start"), R.get("f_name"), R.get("f_size"))
print("err:", R.get("get_at_err") or R.get("err"))
