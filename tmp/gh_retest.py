# -*- coding: utf-8 -*-
"""只重测之前失败的 3 个 + 之前被改名污染的 bookmark。"""
import os, sys, time, uuid, io, traceback, importlib.util
HERE = r"C:\Users\20484\Documents\Default Project\ops"
sys.path.insert(0, HERE)
os.environ["PYTHONUTF8"] = "1"
LOG = r"C:\Users\20484\Documents\Default Project\tmp\gh_retest.txt"
BIN = r"C:\Windows\System32\notepad.exe"
PROJ = r"C:\Users\20484\Documents\Default Project\tmp\gh_proj2"

spec = importlib.util.spec_from_file_location("ghb", os.path.join(HERE, "ghidra-batch.py"))
ghb = importlib.util.module_from_spec(spec); sys.modules["ghb"] = ghb
spec.loader.exec_module(ghb)
ghb.ensure_ghidra_env()
import pyghidra; pyghidra.start()

fh = io.open(LOG, "w", encoding="utf-8")
def w(m): fh.write(m+"\n"); fh.flush()

os.makedirs(PROJ, exist_ok=True)
t0=time.time()
proj = pyghidra.open_project(PROJ, "q_"+uuid.uuid4().hex[:8], create=True)
from ghidra.app.script import GhidraScriptUtil
GhidraScriptUtil.acquireBundleHostReference()
ld = pyghidra.program_loader(); ld.source(os.path.abspath(BIN)); ld.project(proj)
res = ld.load(); prog = res.getPrimaryDomainObject(); pyghidra.analyze(prog)
w("LOAD %.1fs"%(time.time()-t0))

fm = prog.getFunctionManager()
tgt=None
for f in fm.getFunctions(True):
    if f.getEntryPoint().getOffset() > 0x140001000: tgt=f.getName(); break

CASES=[
 ("namespaces","",{"limit":5}),
 ("func-edit","",{"action":"create","address":"0x140016000","length":"0x40","name":"__n1__"}),
 ("func-edit","",{"action":"create","address":"0x140016000","length":"64","name":"__n2__"}),
 ("bookmark",tgt,{"text":"__bm__","category":"__c__"}),
 ("rename",tgt,{"name":"__r1__"}),
 ("comment","__r1__",{"text":"__cm__","comment_kind":"eol"}),
 ("prototype","__r1__",{"sig":"int __p1(int a, char * b)"}),
 ("type-edit","",{"action":"define","name":"__S1__","fields":"f1:4,f2:8","data_type":"struct"}),
 ("data-edit","",{"address":"0x140003200","data_type":"/undefined8","action":"define"}),
 ("mem-read","0x140016000",{"length":16}),
]
for mode,tgt2,args in CASES:
    t1=time.time()
    try:
        p=ghb.build_payload(mode,tgt2,prog,args)
        err=p.get("error")
        w("%-11s %s %5.2fs %s"%(mode,"ERR" if err else "OK ",time.time()-t1,
            ("error="+str(err)[:110]) if err else str({k:v for k,v in p.items() if k in
            ('read_back_ok','name','ea','count','total','hex','after','type_after','saved','action')})[:130]))
    except Exception:
        w("%-11s EXC %5.2fs %s"%(mode,time.time()-t1,traceback.format_exc().strip().splitlines()[-1][:140]))
fh.close()
try: res.close()
except Exception: pass
try: proj.close()
except Exception: pass
