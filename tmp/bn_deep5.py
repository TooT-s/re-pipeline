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

    probe("bv.begin_structure?", lambda: [a for a in dir(bv) if 'structure' in a.lower() or 'begin_' in a.lower()][:12])
    probe("bv.begin_structure sig", lambda: str(bv.begin_structure) if hasattr(bv,'begin_structure') else "none")
    probe("begin_structure('__st1')", lambda: (lambda sb: (sb.append(bv.parse_type_string('int a')[0], 'a'), str(sb)))(bv.begin_structure('__st1')))
    probe("end_structure", lambda: (lambda sb: bv.end_structure(sb))(bv.begin_structure('__st2')) if hasattr(bv,'end_structure') else "no end_structure")
    probe("define_user_type from builder", lambda: str(bv.get_type_by_name('__st1')))
    probe("get_type_by_name __st2", lambda: str(bv.get_type_by_name('__st2')))

    # enum builder
    probe("begin_enum?", lambda: [a for a in dir(bv) if 'enum' in a.lower()][:8])
    # cc setter
    probe("cc objects", lambda: [str(c) for c in bv.arch.calling_conventions])
    probe("cc objs are", lambda: type(list(bv.arch.calling_conventions)[0]).__name__)
    probe("arch.get_cc_by_name", lambda: bv.arch.get_calling_convention_by_name('sysv') if hasattr(bv.arch,'get_calling_convention_by_name') else "none")
    probe("f.cc setattr obj", lambda: (lambda cc: (setattr(f,'calling_convention',cc), str(f.calling_convention))[1])(list(bv.arch.calling_conventions)[0]))
    # type rename
    probe("type rename path", lambda: (bv.define_user_type('__ren_new', bv.get_type_by_name('_PEB')), bv.undefine_user_type('__ren_new'), 'ok')[2])
    bv.file.close(); m._restore_native_stdout(noise)
    sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=0))
except Exception:
    m._restore_native_stdout(noise); sys.stderr.write("FATAL\n"+traceback.format_exc())
