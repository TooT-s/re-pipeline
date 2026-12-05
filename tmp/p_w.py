# -*- coding: utf-8 -*-
import io, json, os, shutil, tempfile, inspect
import idapro
idapro.enable_console_messages(False)
import ida_domain
SRC = r"C:\Users\20484\Documents\Default Project\bn_extract\plugins\windbg-installer.exe"
d = tempfile.mkdtemp(prefix="pw-"); DST = os.path.join(d, "s.exe"); shutil.copy2(SRC, DST)
R = {}
with ida_domain.Database.open(DST) as db:
    B = db.bytes
    R["Bytes_methods"] = sorted(a for a in dir(B) if not a.startswith("_"))
    R["Comments_methods"] = sorted(a for a in dir(db.comments) if not a.startswith("_"))
    R["Functions_methods_w"] = sorted(a for a in dir(db.functions) if not a.startswith("_"))
    # comment 回读形状
    db.comments.set_at(0x140001000, "probe comment")
    ci = db.comments.get_at(0x140001000)
    R["comment_info_type"] = type(ci).__name__
    R["comment_info_attrs"] = [a for a in dir(ci) if not a.startswith("_")]
    R["comment_info_text"] = getattr(ci, "comment", None)
    # 写字节的正确方法
    for name in ("patch_bytes", "write_bytes", "set_bytes", "put_bytes", "patch"):
        R["has_" + name] = hasattr(B, name)
    # functions.remove 签名
    try:
        R["remove_sig"] = str(inspect.signature(db.functions.remove))
    except Exception as e:
        R["remove_sig"] = "ERR " + str(e)[:60]
    try:
        R["create_sig"] = str(inspect.signature(db.functions.create))
    except Exception as e:
        R["create_sig"] = "ERR " + str(e)[:60]
    # create 返回什么
    f = db.functions.get_at(0x140001000)
    R["func_t_type"] = type(f).__name__
    # 试一试 remove 要什么
    try:
        db.functions.remove(f)
        R["remove_ok"] = True
    except Exception as e:
        R["remove_ok"] = "%s: %s" % (type(e).__name__, str(e)[:90])
io.open(r"tmp\p_w.json","w",encoding="utf-8").write(json.dumps(R,indent=1,ensure_ascii=False,default=str))
print(json.dumps(R,indent=1,ensure_ascii=False,default=str))
