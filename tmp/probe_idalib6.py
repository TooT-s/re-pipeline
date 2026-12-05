# -*- coding: utf-8 -*-
"""验证 ida_domain 各子模块的真实返回形状 —— 写驱动前必须知道。"""
import json, io, inspect
import idapro
idapro.enable_console_messages(False)
BIN = r"C:\Users\20484\Documents\Default Project\bn_extract\plugins\windbg-installer.exe"
import ida_domain
R = {}
def T(x):
    return type(x).__name__

try:
    with ida_domain.Database.open(BIN) as db:
        EA = 0x140001000
        # 1) info 面
        for a in ("format","bitness","start_ip","minimum_ea","maximum_ea",
                  "filesize","sha256","md5","crc32","compiler_information"):
            try:
                v = getattr(db, a)
                R["info_" + a] = str(v)[:60]
            except Exception as e:
                R["info_" + a] = "ERR " + str(e)[:40]
        # 2) names
        try:
            R["names_get_at_ea"] = db.names.get_at(EA)
            R["names_count"] = db.names.get_count()
            s3 = list(db.names.get_all())[:2]
            R["names_get_all_sample"] = [[hex(x[0]), x[1]] for x in s3]
        except Exception as e:
            R["names_err"] = type(e).__name__ + ": " + str(e)[:90]
        # 3) instructions
        try:
            ins = db.instructions.get_at(EA)
            R["ins_type"] = T(ins)
            R["ins_text"] = db.instructions.text(ins)
            R["ins_mnem"] = db.instructions.get_mnemonic(ins)
            R["ins_dis"] = db.instructions.get_disassembly(ins)
            R["ins_is_jump"] = db.instructions.is_jump(ins)
            R["ins_is_call"] = db.instructions.is_call_instruction(ins)
            R["ins_is_ret"] = db.instructions.is_return(ins)
            ops = db.instructions.get_operands(ins)
            R["ins_ops_n"] = len(ops)
            R["ins_ops_types"] = [T(o) for o in ops]
        except Exception as e:
            R["ins_err"] = type(e).__name__ + ": " + str(e)[:120]
        # 4) strings
        try:
            ss = list(db.strings.get_all())[:2]
            R["strings_n"] = len(list(db.strings.get_all()))
            R["strings_sample"] = [str(x)[:60] for x in ss]
            R["strings_type"] = T(ss[0]) if ss else None
            if ss:
                R["strings_attrs"] = [a for a in dir(ss[0]) if not a.startswith("_")][:12]
        except Exception as e:
            R["strings_err"] = type(e).__name__ + ": " + str(e)[:100]
        # 5) xrefs
        try:
            xt = list(db.xrefs.to_ea(EA))
            R["xrefs_to_n"] = len(xt)
            R["xrefs_to_sample"] = [str(x)[:70] for x in xt[:2]]
            R["xrefs_to_type"] = T(xt[0]) if xt else None
            R["xrefs_to_attrs"] = [a for a in dir(xt[0]) if not a.startswith("_")][:12] if xt else []
        except Exception as e:
            R["xrefs_err"] = type(e).__name__ + ": " + str(e)[:100]
        # 6) comments
        try:
            R["comments_n"] = len(list(db.comments.get_all()))
        except Exception as e:
            R["comments_err"] = type(e).__name__ + ": " + str(e)[:80]
        # 7) types
        try:
            ty = list(db.types.get_all())[:2]
            R["types_n"] = len(list(db.types.get_all()))
            R["types_sample"] = [str(x)[:50] for x in ty]
        except Exception as e:
            R["types_err"] = type(e).__name__ + ": " + str(e)[:90]
        # 8) entries / imports / segments
        for nm, obj in (("entries", db.entries), ("imports", db.imports),
                        ("segments", db.segments), ("heads", db.heads),
                        ("bytes", db.bytes)):
            try:
                if nm in ("entries","segments"):
                    R[nm + "_n"] = obj.get_count() if hasattr(obj,"get_count") else len(list(obj.get_all()))
                    R[nm + "_sample"] = [str(x)[:60] for x in list(obj.get_all())[:2]]
                elif nm == "imports":
                    R["imports_n"] = obj.get_import_count()
                    R["imports_sample"] = obj.get_import_names()[:3]
                elif nm == "heads":
                    R["heads_n"] = len(list(obj.get_all()))
                elif nm == "bytes":
                    R["bytes_get"] = obj.get_bytes_at(EA, 16).hex() if obj.get_bytes_at(EA,16) else None
                    R["bytes_dis"] = obj.get_disassembly_at(EA)
            except Exception as e:
                R[nm + "_err"] = type(e).__name__ + ": " + str(e)[:90]
        # 9) flowchart
        try:
            f = db.functions.get_at(EA)
            fc = db.functions.get_flowchart(f)
            R["flowchart_type"] = T(fc)
            R["flowchart_attrs"] = [a for a in dir(fc) if not a.startswith("_")][:12]
        except Exception as e:
            R["flowchart_err"] = type(e).__name__ + ": " + str(e)[:90]
except Exception as e:
    R["FATAL"] = type(e).__name__ + ": " + str(e)[:300]

io.open(r"tmp\ida_shapes.json","w",encoding="utf-8").write(
    json.dumps(R, indent=1, ensure_ascii=False, default=str))
for k, v in R.items():
    print("%-24s %s" % (k, str(v)[:110]))
