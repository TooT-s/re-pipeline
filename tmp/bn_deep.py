# -*- coding: utf-8 -*-
"""对 BN 34 项缺口逐个探 API。只报 (capability, exists, detail)。"""
import importlib.util, sys, json, traceback
spec = importlib.util.spec_from_file_location("bnbatch", r"C:/Users/20484/Documents/Default Project/ops/bn-batch.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
out=[]
def probe(name, fn):
    try:
        v = fn()
        out.append({"cap": name, "ok": True, "detail": repr(v)[:300]})
    except Exception as e:
        out.append({"cap": name, "ok": False, "detail": ("%s: %s" % (type(e).__name__, e))[:300]})

noise = m._silence_native_stdout()
try:
    bn, hint = m.load_bn(verbose=False)
    bv = bn.load(r"C:/Windows/System32/notepad.exe")
    f = None
    for x in bv.functions:
        if x.name and 'memset' in x.name: f = x; break
    if f is None: f = list(bv.functions)[0]

    # ---- sections / segments ----
    probe("section_list", lambda: [{"name":n,"start":s.start,"end":s.end,"len":s.length,
        "type":str(getattr(s,'type','')),"align":getattr(s,'align',None),
        "entry_size":getattr(s,'entry_size',None),
        "semantic":str(getattr(s,'semantic_class',''))} for n,s in list(bv.sections.items())[:3]])
    probe("segment_list", lambda: [{"start":s.start,"end":s.end,
        "r":s.readable,"w":s.writable,"x":s.executable,
        "data_offset":s.data_offset,"data_length":s.data_length} for s in bv.segments[:3]])
    probe("section_add_user_section", lambda: str(bv.add_user_section))
    probe("get_section_by_name", lambda: [ (n, bv.get_section_by_name(n) is not None) for n in list(bv.sections.keys())[:2] ])
    probe("get_sections_at", lambda: str(bv.get_sections_at(0x140001000)))
    probe("get_segment_at", lambda: str(bv.get_segment_at(0x140001000)))

    # ---- relocations ----
    probe("relocation_ranges", lambda: [{"start":r.start,"end":r.end,"type":getattr(r,'type',None)} for r in list(bv.relocation_ranges)[:3]])
    probe("relocations_at", lambda: [str(x) for x in bv.relocations_at(0x140001000)])
    probe("relocation_count", lambda: len(list(bv.relocation_ranges)))

    # ---- comments ----
    probe("comment_get_at", lambda: repr(bv.get_comment_at(f.start)))
    probe("comment_set_at", lambda: (bv.set_comment_at(f.start, "__probe__"), repr(bv.get_comment_at(f.start)))[1])
    probe("comment_del_at", lambda: (bv.set_comment_at(f.start, ""), repr(bv.get_comment_at(f.start)))[1])
    probe("address_comments_type", lambda: "%s n=%d" % (type(bv.address_comments).__name__, len(bv.address_comments)))
    probe("func_comments", lambda: (repr(f.comments), len(f.comments)))

    # ---- memory ----
    probe("memory_read", lambda: bv.read(f.start, 16).hex())
    probe("memory_read_invalid", lambda: bv.read(0x10, 16))

    # ---- calling convention ----
    probe("bn_calling_conventions", lambda: [str(x) for x in bn.calling_conventions][:6])
    probe("bv_default_cc", lambda: str(bv.default_calling_convention))
    probe("func_calling_convention", lambda: str(f.calling_convention))
    probe("arch_calling_conventions", lambda: [str(x) for x in f.arch.calling_conventions][:6] if hasattr(f.arch,'calling_conventions') else "arch has no calling_conventions")

    # ---- complexity ----
    probe("func_cyclomatic", lambda: f.cyclomatic_complexity)
    probe("func_blocks", lambda: len(list(f.basic_blocks)))
    probe("func_mlil_blocks", lambda: len(list(f.mlil.basic_blocks)) if f.mlil else 0)
    probe("func_edge_count", lambda: sum(len(b.outgoing_edges) for b in f.mlil.basic_blocks) if f.mlil else 0)
    probe("func_hlil_instructions", lambda: len(list(f.hlil.instructions)) if f.hlil else 0)

    # ---- stack layout ----
    probe("stack_layout", lambda: [{"name":v.name,"storage":v.storage,"type":str(v.type),
        "w":v.type.width if hasattr(v.type,'width') else None} for v in f.stack_layout][:4])

    # ---- prototype set ----
    probe("func_parameter_count", lambda: len(f.parameter_vars))
    probe("func_set_user_type", lambda: str(getattr(f,'set_user_type',None)))
    probe("func_function_type", lambda: str(f.function_type))
    probe("bv_define_user_function", lambda: str(getattr(bv,'define_user_function',None)))

    # ---- symbol ops ----
    probe("symbol_rename", lambda: (bv.define_user_symbol(__import__('binaryninja').core.Symbol(
        __import__('binaryninja').SymbolType.FunctionSymbol, f.start, "__probe_rename__")),
        f.name)[1])
    probe("symbol_undefine", lambda: (bv.undefine_user_symbol(f.symbol) if hasattr(bv,'undefine_user_symbol') else "no undefine_user_symbol"))
    probe("symbol_add", lambda: str(getattr(bv,'define_auto_symbol',None)))
    probe("symbols_attrs", lambda: [a for a in dir(bv) if 'symbol' in a.lower()])

    # ---- type ops ----
    probe("type_parse_define", lambda: (bv.define_user_type("__probe_t__", bn.types.Type.parse(
        bn.types.Type, "struct __probe_t__ { int a; }") if hasattr(bv,'define_user_type') else None), "n/a")[1])
    probe("type_undefine", lambda: str(getattr(bv,'undefine_user_type',None)))
    probe("type_rename", lambda: [a for a in dir(bv) if 'type' in a.lower()][:15])
    probe("bn_types_StructBuilder", lambda: str(bn.types.StructureBuilder))
    probe("bn_types_EnumBuilder", lambda: str(bn.types.EnumerationBuilder))
    probe("type_get", lambda: str(bv.get_type_by_name("_RTL_CRITICAL_SECTION"))[:120])

    # ---- data variable ops ----
    probe("data_var_define", lambda: str(getattr(bv,'define_user_data_var',None)))
    probe("data_var_undefine", lambda: str(getattr(bv,'undefine_data_var',None)))

    # ---- variable ops (SSA/MLIL) ----
    probe("mlil_var_rename", lambda: [a for a in dir(f) if 'var' in a.lower()][:10])
    probe("func_var_rename_attr", lambda: str(getattr(f,'var_rename',None)))

    # ---- project files ----
    probe("bn_project", lambda: str(bn.project))
    probe("bn_new_project", lambda: str(getattr(bn,'new_project',None)))
    probe("bv_save", lambda: (bv.save(""), "saved")[1] if hasattr(bv,'save') else "no bv.save")

    bv.file.close()
    m._restore_native_stdout(noise)
    sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=0))
except Exception:
    m._restore_native_stdout(noise)
    sys.stderr.write("FATAL\n" + traceback.format_exc())
