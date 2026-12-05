# -*- coding: utf-8 -*-
"""探针: SymbolType 的实际 toString + 命名空间符号到底长什么样。"""
import os, sys, time, uuid, io, importlib.util
HERE = r"C:\Users\20484\Documents\Default Project\ops"
sys.path.insert(0, HERE); os.environ["PYTHONUTF8"]="1"
LOG = r"C:\Users\20484\Documents\Default Project\tmp\gh_typ.txt"
BIN = r"C:\Windows\System32\notepad.exe"
PROJ = r"C:\Users\20484\Documents\Default Project\tmp\gh_proj4"
import importlib.util as iu
spec = iu.spec_from_file_location("ghb", os.path.join(HERE,"ghidra-batch.py"))
ghb = iu.module_from_spec(spec); sys.modules["ghb"]=ghb; spec.loader.exec_module(ghb)
ghb.ensure_ghidra_env()
import pyghidra; pyghidra.start()
fh=io.open(LOG,"w",encoding="utf-8")
def w(m): fh.write(m+"\n"); fh.flush()
os.makedirs(PROJ, exist_ok=True)
proj = pyghidra.open_project(PROJ, "t_"+uuid.uuid4().hex[:8], create=True)
from ghidra.app.script import GhidraScriptUtil
GhidraScriptUtil.acquireBundleHostReference()
ld=pyghidra.program_loader(); ld.source(os.path.abspath(BIN)); ld.project(proj)
res=ld.load(); prog=res.getPrimaryDomainObject(); pyghidra.analyze(prog)

from ghidra.program.model.symbol import SymbolType
w("SymbolType members:")
for a in dir(SymbolType):
    if a.isupper() and not a.startswith("_"):
        try: w("  %-12s -> %r  str=%r" % (a, getattr(SymbolType,a), str(getattr(SymbolType,a))))
        except Exception as e: w("  %-12s ERR %s"%(a,e))

st = prog.getSymbolTable()
w("\nclassNamespaces=%d" % len(list(st.getClassNamespaces())))
cnt = {}
ns_samples = []
for sym in st.getAllSymbols(True):
    try: ty = str(sym.getSymbolType())
    except Exception as e: ty = "ERR:%s"%e
    cnt[ty] = cnt.get(ty,0)+1
    if ty.lower() in ("namespace","class","library") and len(ns_samples)<8:
        ns_samples.append((ty, sym.getName(), sym.getID()))
w("\nSymbolType histogram (top 15):")
for k,v in sorted(cnt.items(), key=lambda x:-x[1])[:15]: w("  %-16s %d"%(k,v))
w("\nnamespace-ish samples:")
for r in ns_samples: w("  %s"%str(r))
fh.close()
try: res.close()
except Exception: pass
try: proj.close()
except Exception: pass
