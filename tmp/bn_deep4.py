# -*- coding: utf-8 -*-
import importlib.util, sys, json, traceback
spec = importlib.util.spec_from_file_location("bnbatch", r"C:/Users/20484/Documents/Default Project/ops/bn-batch.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
out=[]
def probe(name, fn):
    try: out.append({"cap":name,"ok":True,"detail":repr(fn())[:350]})
    except Exception as e: out.append({"cap":name,"ok":False,"detail":("%s: %s"%(type(e).__name__,e))[:250]})
noise=m._silence_native_stdout()
try:
    bn,hint=m.load_bn(verbose=False)
    bv=bn.load(r"C:/Windows/System32/notepad.exe")
    import binaryninja as B
    f=None
    for x in bv.functions:
        if x.name and 'memset' in x.name: f=x; break
    if f is None: f=list(bv.functions)[0]
    probe("where is parse_type_string", lambda: [n for n in dir(B) if 'parse' in n.lower()])
    probe("bv.parse_type_string", lambda: str(bv.parse_type_string("struct __x { int a; }")))
    probe("bv.parse tuple", lambda: len(bv.parse_type_string("int")))
    probe("define_user_type via bv.parse", lambda: (bv.define_user_type("__probe_s__", bv.parse_type_string("struct __probe_s { int a; }")[0]), str(bv.get_type_by_name("__probe_s__")))[1])
    probe("undefine", lambda: (bv.undefine_user_type("__probe_s__"), str(bv.get_type_by_name("__probe_s__")))[1])
    probe("f.name setter2", lambda: (setattr(f,'name','memset'), f.name)[1])
    probe("bv.get_type_by_name sdk", lambda: str(bv.get_type_by_name("_PEB"))[:80])
    # cc as object
    probe("B.CallingConvention", lambda: [n for n in dir(B) if 'CallingConvention' in n])
    probe("f.cc actual type", lambda: (type(f.calling_convention).__name__, str(f.calling_convention))[1])
    probe("cc by name", lambda: str(bv.arch.get_calling_convention_by_name("sysv")) if hasattr(bv.arch,'get_calling_convention_by_name') else "n/a")
    probe("set cc obj", lambda: (setattr(f,'calling_convention', bv.arch.get_calling_convention_by_name("sysv")), str(f.calling_convention))[1] if hasattr(bv.arch,'get_calling_convention_by_name') else "n/a")
    # sections create/delete/modify
    probe("bv.add_user_section sig", lambda: str(bv.add_user_section))
    probe("bv.remove_user_section sig", lambda: str(bv.remove_user_section))
    probe("section attrs", lambda: [a for a in dir(list(bv.sections.values())[0]) if not a.startswith('_')][:14])
    # data var define
    probe("define_user_data_var sig", lambda: str(bv.define_user_data_var))
    probe("undefine_data_var sig", lambda: str(bv.undefine_data_var))
    probe("data_var sample", lambda: [(hex(a), str(v.name), str(v.type)) for a,v in list(bv.data_vars.items())[:3]])
    probe("get_data_var_at", lambda: str(bv.get_data_var_at(list(bv.data_vars.keys())[0])) if bv.data_vars else "none")
    # project file
    probe("B.Project.create_project sig", lambda: str(B.Project.create_project))
    probe("B.Project.open_project sig", lambda: str(B.Project.open_project))
    probe("Project.create_file sig", lambda: str(B.Project.create_file))
    bv.file.close(); m._restore_native_stdout(noise)
    sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=0))
except Exception:
    m._restore_native_stdout(noise); sys.stderr.write("FATAL\n"+traceback.format_exc())
