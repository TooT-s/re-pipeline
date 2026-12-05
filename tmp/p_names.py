# -*- coding: utf-8 -*-
import io, json, os, shutil, tempfile
import idapro
idapro.enable_console_messages(False)
import ida_domain
SRC = r"C:\Users\20484\Documents\Default Project\bn_extract\plugins\windbg-installer.exe"
d = tempfile.mkdtemp(prefix="pn-")
DST = os.path.join(d, "sample.exe")
shutil.copy2(SRC, DST)
R = {}
with ida_domain.Database.open(DST) as db:
    for ea in (0x140001000, 0x140001dc0):
        for meth in ("get_at",):
            try:
                R["%s_%x" % (meth, ea)] = getattr(db.names, meth)(ea)
            except Exception as e:
                R["%s_%x" % (meth, ea)] = "ERR " + str(e)[:60]
    # 全表里有没有这个地址
    hits = [(a, n) for a, n in db.names.get_all() if a in (0x140001000, 0x140001dc0)]
    R["get_all_hits"] = [[hex(a), n] for a, n in hits]
    R["count"] = db.names.get_count()
    # func 存在吗
    try:
        f = db.functions.get_at(0x140001000)
        R["func"] = str(f.name) if f is not None else None
    except Exception as e:
        R["func"] = "ERR " + str(e)[:60]
    # 另一种: 通过 func 拿 name
    try:
        R["funcs_get_name"] = db.functions.get_name(db.functions.get_at(0x140001000))
    except Exception as e:
        R["funcs_get_name"] = "ERR " + str(e)[:60]
io.open(r"tmp\p_names.json","w",encoding="utf-8").write(json.dumps(R,indent=1,ensure_ascii=False,default=str))
print(json.dumps(R,indent=1,ensure_ascii=False,default=str))
