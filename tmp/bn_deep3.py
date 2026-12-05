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

    probe("B.parse_type_string", lambda: str(B.parse_type_string("struct __x { int a; }")))
    probe("B.parse_type_string.tuple", lambda: len(B.parse_type_string("int")))
    probe("bv.define_user_type OK", lambda: (bv.define_user_type("__probe_s__", B.parse_type_string("struct __probe_s { int a; }")[0]), "defined")[1])
    probe("get_type_by_name after", lambda: str(bv.get_type_by_name("__probe_s__")))
    probe("B.StructureBuilder build", lambda: (lambda sb: (sb.add_member_at_offset("a", B.Type.int(4), 0), str(sb.contents if hasattr(sb,'contents') else sb)))(B.StructureBuilder()))
    probe("B.Type.int", lambda: str(B.Type.int(4)))
    probe("B.Type.pointer", lambda: str(B.Type.pointer(B.Type.int(4), bv.arch)))
    probe("B.Type.array", lambda: str(B.Type.array(B.Type.int(1), 4)))
    probe("func.set_user_type test", lambda: (f.set_user_type(B.parse_type_string("int32_t __stdcall memset(void*, int32_t, size_t)")[0]), str(f.type))[1])
    probe("func.type after", lambda: str(f.type)[:100])
    probe("func.name setter", lambda: (setattr(f,'name','__pfn__'), f.name)[1])
    probe("func.symbol.name setter", lambda: (setattr(f.symbol,'name','__psym2__'), f.symbol.name)[1])
    probe("B.Symbol ctor", lambda: str(B.Symbol(B.SymbolType.FunctionSymbol, f.start, "__psym3__")))
    probe("bv.define_user_symbol new", lambda: (bv.define_user_symbol(B.Symbol(B.SymbolType.FunctionSymbol, f.start, "__psym3__")), bv.get_symbol_at(f.start).name)[1])
    # variable type set
    v0=list(f.mlil.vars)[0]
    probe("var.type setter", lambda: (setattr(v0,'type',B.Type.int(4)), str(v0.type))[1])
    probe("var attrs", lambda: [a for a in dir(v0) if not a.startswith('_')])
    probe("func.create_user_var sig", lambda: str(f.create_user_var))
    probe("func.create_user_stack_var", lambda: str(getattr(f,'create_user_stack_var',None)))
    # calling convention
    probe("func.calling_convention set", lambda: (setattr(f,'calling_convention','sysv'), str(f.calling_convention))[1])
    probe("arch cc list", lambda: [str(c) for c in bv.arch.calling_conventions])
    probe("cc attrs", lambda: [a for a in dir(list(bv.arch.calling_conventions)[0]) if not a.startswith('_')][:10])
    bv.file.close(); m._restore_native_stdout(noise)
    sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=0))
except Exception:
    m._restore_native_stdout(noise); sys.stderr.write("FATAL\n"+traceback.format_exc())
