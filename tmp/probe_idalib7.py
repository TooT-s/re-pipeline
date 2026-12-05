# -*- coding: utf-8 -*-
import json, io, inspect
import idapro
idapro.enable_console_messages(False)
BIN = r"C:\Users\20484\Documents\Default Project\tmp\stage\sample.exe"
import ida_domain
R = {}
def T(x): return type(x).__name__
try:
    with ida_domain.Database.open(BIN) as db:
        EA = 0x140001000
        f = db.functions.get_at(EA)
        fc = db.functions.get_flowchart(f)
        R["fc_dir"] = [a for a in dir(fc) if not a.startswith("_")]
        from ida_domain import flowchart as _fc
        R["flowchart_mod"] = [a for a in dir(_fc) if not a.startswith("_")][:16]
        if hasattr(_fc, "BasicBlock"):
            R["BasicBlock_dir"] = sorted(a for a in dir(_fc.BasicBlock) if not a.startswith("_"))
        try:
            R["fc_iter"] = [str(x)[:50] for x in list(fc)[:2]]
        except Exception as e:
            R["fc_iter_err"] = str(e)[:60]
        ins = db.instructions.get_at(EA)
        ops = db.instructions.get_operands(ins)
        od = []
        for o in ops:
            d = {"cls": T(o)}
            for a in ("get_value","is_address","is_read","is_write","get_access_type","get_name"):
                try:
                    v = getattr(o, a)
                    d[a] = str(v()) if callable(v) else str(v)
                except Exception:
                    d[a] = "ERR"
            od.append(d)
        R["operand_detail"] = od
        s0 = list(db.strings.get_all())[0]
        R["string_item"] = {a: str(getattr(s0, a))[:40] for a in
                            ("address","contents","encoding","length","type")}
        R["imp_modules"] = list(db.imports.get_module_names())[:3]
        R["imp_names"] = list(db.imports.get_import_names())[:3]
        segs = list(db.segments.get_all())
        if segs:
            R["seg_attrs"] = [a for a in dir(segs[0]) if not a.startswith("_")][:14]
        R["types_attrs"] = [a for a in dir(db.types) if not a.startswith("_")][:22]
        try:
            pc = db.functions.get_pseudocode(f)
            R["pc_attrs"] = [a for a in dir(pc) if not a.startswith("_")][:14]
            R["pc_text_len"] = len(pc.text) if hasattr(pc, "text") else None
        except Exception as e:
            R["pc_err"] = str(e)[:60]
        try:
            mc = db.functions.get_microcode(f)
            R["mc_type"] = T(mc)
            R["mc_attrs"] = [a for a in dir(mc) if not a.startswith("_")][:12]
        except Exception as e:
            R["mc_err"] = str(e)[:60]
        R["entry_attrs"] = [a for a in dir(list(db.entries.get_all())[0]) if not a.startswith("_")]
        R["sig_comments_set_at"] = str(inspect.signature(db.comments.set_at))
        R["sig_names_set_name"] = str(inspect.signature(db.names.set_name))
        R["sig_types_apply_at"] = str(inspect.signature(db.types.apply_at))
        R["has_patch"] = hasattr(db.bytes, "patch_bytes")
        if R["has_patch"]:
            R["sig_patch"] = str(inspect.signature(db.bytes.patch_bytes))
except Exception as e:
    R["FATAL"] = type(e).__name__ + ": " + str(e)[:250]
io.open(r"tmp\ida_shapes2.json","w",encoding="utf-8").write(
    json.dumps(R, indent=1, ensure_ascii=False, default=str))
print(json.dumps(R, indent=1, ensure_ascii=False, default=str)[:3200])
