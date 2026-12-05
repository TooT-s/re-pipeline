# -*- coding: utf-8 -*-
"""看 Database.open 到底怎么用 + 为什么 db_is_open 是 None。"""
import json, io, inspect
import idapro
idapro.enable_console_messages(False)
BIN = r"C:\Users\20484\Documents\Default Project\bn_extract\plugins\windbg-installer.exe"
import ida_domain
R = {}
R["Database_ctor_sig"] = str(inspect.signature(ida_domain.Database.__init__))
R["Database_open_sig"] = str(inspect.signature(ida_domain.Database.open))
R["open_database_sig"] = str(inspect.signature(idapro.open_database))
R["is_open_isprop"] = isinstance(
    getattr(ida_domain.Database, "is_open", None), property)
R["Database_attrs"] = [a for a in dir(ida_domain.Database) if not a.startswith("_")]

# 按 context manager 用
try:
    with ida_domain.Database.open(BIN) as db:
        R["ctx_ok"] = True
        R["ctx_is_open"] = db.is_open
        R["ctx_format"] = str(db.format)
        fns = list(db.functions.get_all())
        R["ctx_fn_n"] = len(fns)
        f0 = fns[0]
        R["ctx_fn0"] = str(f0)[:120]
        R["ctx_fn0_attrs"] = [a for a in dir(f0) if not a.startswith("_")][:25]
        R["ctx_start_ip"] = hex(db.start_ip) if db.start_ip else None
        R["ctx_sha256"] = str(db.sha256)[:20]
except Exception as e:
    R["ctx_err"] = type(e).__name__ + ": " + str(e)[:250]

io.open(r"tmp\ida_domain_api2.json","w",encoding="utf-8").write(
    json.dumps(R, indent=1, ensure_ascii=False, default=str))
print(json.dumps({k: v for k, v in R.items()
                  if k not in ("Database_attrs", "ctx_fn0_attrs")},
                 indent=1, ensure_ascii=False, default=str)[:2500])
