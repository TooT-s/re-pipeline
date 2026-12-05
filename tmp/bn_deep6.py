# -*- coding: utf-8 -*-
import importlib.util, sys, json, traceback
spec = importlib.util.spec_from_file_location("bnbatch", r"C:/Users/20484/Documents/Default Project/ops/bn-batch.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
out=[]
def probe(name, fn):
    try: out.append({"cap":name,"ok":True,"detail":repr(fn())[:300]})
    except Exception as e: out.append({"cap":name,"ok":False,"detail":("%s: %s"%(type(e).__name__,e))[:220]})
noise=m._silence_native_stdout()
try:
    bn,hint=m.load_bn(verbose=False)
    bv=bn.load(r"C:/Windows/System32/notepad.exe")
    import binaryninja as B
    f=[x for x in bv.functions if x.name and 'memset' in x.name][0]

    probe("undefine_user_symbol exists", lambda: hasattr(bv,'undefine_user_symbol'))
    probe("undefine_user_symbol call", lambda: (bv.undefine_user_symbol(f.symbol), bv.get_symbol_at(f.start).name)[1])
    probe("restore name", lambda: (setattr(f,'name','memset'), f.name)[1])

    # enum / union / struct via parse
    probe("parse enum", lambda: str(bv.parse_type_string("enum __e1 { A = 1, B = 2 }")[0]))
    probe("parse union", lambda: str(bv.parse_type_string("union __u1 { int a; char b[4]; }")[0]))
    probe("parse struct", lambda: str(bv.parse_type_string("struct __s1 { int a; char b[4]; }")[0]))
    probe("define enum", lambda: (bv.define_user_type("__e1", bv.parse_type_string("enum __e1 { A = 1, B = 2 }")[0]), str(bv.get_type_by_name("__e1")))[1])
    probe("struct members", lambda: [(mem.name, str(mem.type), mem.offset) for mem in bv.get_type_by_name("__s1").members] if hasattr(bv.get_type_by_name("__s1"),'members') else (bv.define_user_type("__s1", bv.parse_type_string("struct __s1 { int a; char b[4]; }")[0]), [(mem.name,str(mem.type),mem.offset) for mem in bv.get_type_by_name("__s1").members])[1])

    # 变量重命名持久性
    v0=list(f.mlil.vars)[0]
    old=v0.name
    probe("var rename", lambda: (setattr(v0,'name','__varpv__'), str(v0.name))[1])
    probe("var rename visible in mlil", lambda: '__varpv__' in str(f.mlil))
    probe("var restore", lambda: (setattr(v0,'name',old), old)[1])

    # project
    probe("bn.project type", lambda: type(bn.project).__name__)
    probe("Project attrs", lambda: [a for a in dir(B.Project) if not a.startswith('_')][:20])

    # 保存
    probe("bv.save noarg", lambda: str(bv.save))
    # section 修改
    probe("add_user_section params", lambda: str(bv.add_user_section.__doc__)[:200] if bv.add_user_section.__doc__ else "no doc")
    bv.file.close(); m._restore_native_stdout(noise)
    sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=0))
except Exception:
    m._restore_native_stdout(noise); sys.stderr.write("FATAL\n"+traceback.format_exc())
