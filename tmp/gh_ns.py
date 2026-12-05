# -*- coding: utf-8 -*-
"""验证 namespaces 修复 + func-edit 用一个真正空闲的地址。"""
import os, sys, time, uuid, io, traceback, importlib.util
HERE = r"C:\Users\20484\Documents\Default Project\ops"
sys.path.insert(0, HERE); os.environ["PYTHONUTF8"]="1"
LOG = r"C:\Users\20484\Documents\Default Project\tmp\gh_ns.txt"
BIN = r"C:\Windows\System32\notepad.exe"
PROJ = r"C:\Users\20484\Documents\Default Project\tmp\gh_proj3"
spec = importlib.util.spec_from_file_location("ghb", os.path.join(HERE,"ghidra-batch.py"))
ghb = importlib.util.module_from_spec(spec); sys.modules["ghb"]=ghb; spec.loader.exec_module(ghb)
ghb.ensure_ghidra_env()
import pyghidra; pyghidra.start()
fh=io.open(LOG,"w",encoding="utf-8")
def w(m): fh.write(m+"\n"); fh.flush()
os.makedirs(PROJ, exist_ok=True)
t0=time.time()
proj = pyghidra.open_project(PROJ, "n_"+uuid.uuid4().hex[:8], create=True)
from ghidra.app.script import GhidraScriptUtil
GhidraScriptUtil.acquireBundleHostReference()
ld=pyghidra.program_loader(); ld.source(os.path.abspath(BIN)); ld.project(proj)
res=ld.load(); prog=res.getPrimaryDomainObject(); pyghidra.analyze(prog)
w("LOAD %.1fs"%(time.time()-t0))
# 找一个空闲地址: 在 .text 末尾之后
mem=prog.getMemory()
blocks=list(mem.getBlocks())
txt=[b for b in blocks if b.getName()==".text"][0]
cand = txt.getEnd().add(0x100)
w("free candidate: 0x%x" % cand.getOffset())
for mode,tgt,args in [
  ("namespaces","",{"limit":10}),
  ("func-edit","",{"action":"create","address":"0x%x"%cand.getOffset(),"length":64,"name":"__nf__"}),
  ("func-at","0x%x"%cand.getOffset(),{}),
]:
    try:
        p=ghb.build_payload(mode,tgt,prog,args)
        w("%-10s %s %s"%(mode,"ERR" if p.get("error") else "OK ",
            str(p.get("error") or {k:v for k,v in p.items() if k in ('total','count','name','ea','size','read_back_ok')})[:150]))
    except Exception:
        w("%-10s EXC %s"%(mode,traceback.format_exc().strip().splitlines()[-1][:130]))
fh.close()
try: res.close()
except Exception: pass
try: proj.close()
except Exception: pass
