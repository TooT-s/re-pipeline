# -*- coding: utf-8 -*-
import io, json, os, shutil, tempfile
import idapro
idapro.enable_console_messages(False)
import ida_domain
SRC = r"C:\Users\20484\Documents\Default Project\bn_extract\plugins\windbg-installer.exe"
d = tempfile.mkdtemp(prefix="pp-"); DST = os.path.join(d,"s.exe"); shutil.copy2(SRC,DST)
R={}
with ida_domain.Database.open(DST) as db:
    EA=0x140001000
    R["before"] = db.bytes.get_bytes_at(EA,4).hex()
    for meth, args in (("patch_bytes_at",(EA, b"\x90\x90")),):
        try:
            v = getattr(db.bytes, meth)(*args)
            R[meth+"_ret"] = "%r (%s)" % (v, type(v).__name__)
        except Exception as e:
            R[meth+"_ret"] = "ERR " + type(e).__name__ + ": " + str(e)[:80]
    R["after_patch"] = db.bytes.get_bytes_at(EA,4).hex()
    R["original"] = db.bytes.get_original_bytes_at(EA,4).hex() if hasattr(db.bytes,"get_original_bytes_at") else None
    # set_bytes_at 对照
    try:
        v = db.bytes.set_bytes_at(EA, b"\xcc\xcc")
        R["set_bytes_at_ret"] = "%r (%s)" % (v, type(v).__name__)
    except Exception as e:
        R["set_bytes_at_ret"] = "ERR " + str(e)[:80]
    R["after_set"] = db.bytes.get_bytes_at(EA,4).hex()
    # 单字节版
    try:
        v = db.bytes.patch_byte_at(EA, 0x90)
        R["patch_byte_at_ret"] = "%r (%s)" % (v, type(v).__name__)
    except Exception as e:
        R["patch_byte_at_ret"] = "ERR " + str(e)[:80]
io.open(r"tmp\p_patch.json","w",encoding="utf-8").write(json.dumps(R,indent=1,ensure_ascii=False,default=str))
print(json.dumps(R,indent=1,ensure_ascii=False,default=str))
