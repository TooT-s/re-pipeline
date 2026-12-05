# -*- coding: utf-8 -*-
import importlib.util, sys, json, traceback
spec = importlib.util.spec_from_file_location("bnbatch", r"C:/Users/20484/Documents/Default Project/ops/bn-batch.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
out=[]
def probe(name, fn):
    try: out.append({"cap":name,"ok":True,"detail":repr(fn())[:400]})
    except Exception as e: out.append({"cap":name,"ok":False,"detail":("%s: %s"%(type(e).__name__,e))[:300]})
noise=m._silence_native_stdout()
try:
    bn,hint=m.load_bn(verbose=False)
    bv=bn.load(r"C:/Windows/System32/notepad.exe")
    import binaryninja as B
    f=None
    for x in bv.functions:
        if x.name and 'memset' in x.name: f=x; break
    if f is None: f=list(bv.functions)[0]

    # reloc 正确形状
    probe("reloc_range[0]", lambda: [a for a in dir(list(bv.relocation_ranges)[0]) if not a.startswith('_')])
    probe("reloc_range[0].repr", lambda: repr(list(bv.relocation_ranges)[0]))
    probe("relocations_at[0]", lambda: repr(list(bv.relocation_ranges)[0]))

    # 变量重命名: 走 Function 的 register/stack var 或 MLIL var
    probe("func_var_attrs", lambda: [a for a in dir(f) if 'var' in a.lower() and 'core' not in a])
    probe("func_mlil_ssa_vars", lambda: [str(v) for v in list(f.mlil.vars)[:5]] if hasattr(f.mlil,'vars') else "no mlil.vars")
    probe("func_hlil_instruction_vars", lambda: [str(v) for v in list(list(f.hlil.instructions)[0].vars)[:5]] if f.hlil and list(f.hlil.instructions) else "n/a")
    v0=None
    try: v0=list(f.mlil.vars)[0] if hasattr(f.mlil,'vars') and list(f.mlil.vars) else None
    except Exception as e: out.append({"cap":"mlil_var0","ok":False,"detail":repr(e)})
    if v0:
        probe("mlil_var.set_name", lambda: (setattr(v0,'name','__pv__'), str(v0.name))[1])
        probe("mlil_var.var_type", lambda: str(v0.var_type))
        probe("func.create_user_var", lambda: str(f.create_user_var) if hasattr(f,'create_user_var') else "no create_user_var")

    # type parse 正确入口
    probe("B.Type.parse_type_string", lambda: str(B.Type.parse_type_string("struct __x { int a; }")))
    probe("B.Type.parse_type_string_tuple", lambda: len(B.Type.parse_type_string("int")))
    probe("bv.define_user_type", lambda: (bv.define_user_type("__probe_s__", B.Type.parse_type_string("struct __probe_s { int a; }")[0]), "defined")[1])
    probe("bv.get_type_by_name_after", lambda: str(bv.get_type_by_name("__probe_s__")))
    probe("bv.undefine_user_type", lambda: (bv.undefine_user_type("__probe_s__"), "undefined")[1])
    probe("B.Structure", lambda: str(B.Structure))
    probe("B.StructureBuilder", lambda: [a for a in dir(B.StructureBuilder) if not a.startswith('_')][:12])
    probe("B.EnumerationBuilder", lambda: [a for a in dir(B.EnumerationBuilder) if not a.startswith('_')][:10])

    # symbol rename 正确路径
    probe("B.Symbol", lambda: hasattr(B,'Symbol'))
    probe("B.SymbolType", lambda: [x for x in dir(B.SymbolType) if not x.startswith('_')][:8] if hasattr(B,'SymbolType') else "none")
    probe("bv.get_symbol_at", lambda: repr(bv.get_symbol_at(f.start)))
    probe("symbol.set_name", lambda: (setattr(bv.get_symbol_at(f.start),'name','__psym__'), bv.get_symbol_at(f.start).name)[1])
    probe("bv.define_user_symbol", lambda: (bv.define_user_symbol(bv.get_symbol_at(f.start)), "ok")[1])
    probe("bv.rename", lambda: str(getattr(bv,'rename',None)))

    # 复杂度: 自己算 (边-点+2)
    probe("complexity_manual", lambda: len(list(f.mlil.basic_blocks)) - sum(len(b.outgoing_edges) for b in f.mlil.basic_blocks) + 2 if f.mlil else None)

    # 原型设置
    probe("func.set_user_type sig", lambda: f.set_user_type)
    probe("B.Type.parse sig", lambda: str(B.Type.parse_type_string("int __stdcall f(int a, char* b)")))

    # 项目
    probe("B.Project", lambda: str(B.Project))
    probe("B.Project.create?", lambda: [a for a in dir(B.Project) if 'create' in a.lower() or 'open' in a.lower()])
    probe("bv.file.filename", lambda: bv.file.filename)

    bv.file.close()
    m._restore_native_stdout(noise)
    sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=0))
except Exception:
    m._restore_native_stdout(noise); sys.stderr.write("FATAL\n"+traceback.format_exc())
