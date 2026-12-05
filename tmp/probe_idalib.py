# -*- coding: utf-8 -*-
import json, sys, io
R = {}
try:
    import idapro
    R["idapro"] = idapro.__file__
    R["idapro_attrs"] = [a for a in dir(idapro) if not a.startswith("_")]
    # open a database
    import os
    BIN = r"C:\Users\20484\Documents\Default Project\bn_extract\plugins\windbg-installer.exe"
    R["open_rc"] = idapro.open_database(BIN, True)
    R["ida_domain_import"] = None
    try:
        import ida_domain
        R["ida_domain_import"] = "OK"
        R["top"] = sorted(a for a in dir(ida_domain) if not a.startswith("_"))
        from ida_domain import Database
        R["Database_members"] = sorted(
            a for a in dir(Database) if not a.startswith("_"))
    except Exception as e:
        R["ida_domain_import"] = "ERR " + type(e).__name__ + ": " + str(e)[:200]
except Exception as e:
    R["fatal"] = type(e).__name__ + ": " + str(e)[:300]
print(json.dumps(R, indent=1, ensure_ascii=False)[:4000])
