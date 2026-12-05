# -*- coding: utf-8 -*-
"""探针: SymbolManager 上到底有哪些按类型取符号的方法。"""
import os, sys, io, uuid, importlib.util as iu
HERE = r"C:\Users\20484\Documents\Default Project\ops"
sys.path.insert(0, HERE)
LOG = r"C:\Users\20484\Documents\Default Project\tmp\gh_ns4.txt"
BIN = r"C:\Windows\System32\notepad.exe"
PROJ = r"C:\Users\20484\Documents\Default Project\tmp\gh_proj4"
os.makedirs(PROJ, exist_ok=True)
spec = iu.spec_from_file_location("ghb", os.path.join(HERE, "ghidra-batch.py"))
ghb = iu.module_from_spec(spec); sys.modules["ghb"] = ghb; spec.loader.exec_module(ghb)
ghb.ensure_ghidra_env()
import pyghidra; pyghidra.start()
fh = io.open(LOG, "w", encoding="utf-8")
def w(m):
    fh.write(m + "\n"); fh.flush()
proj = pyghidra.open_project(PROJ, "s_" + uuid.uuid4().hex[:8], create=True)
from ghidra.app.script import GhidraScriptUtil
GhidraScriptUtil.acquireBundleHostReference()
ld = pyghidra.program_loader(); ld.source(os.path.abspath(BIN)); ld.project(proj)
res = ld.load(); prog = res.getPrimaryDomainObject(); pyghidra.analyze(prog)
w("LOADED")
st = prog.getSymbolTable()
w("\n== SymbolManager methods (sym/symbol/namespace/class/library) ==")
for n in sorted(dir(st)):
    if n.startswith("_"): continue
    low = n.lower()
    if any(k in low for k in ("sym", "namespace", "class", "librar")):
        w("  %s" % n)

from ghidra.program.model.symbol import SymbolType
w("\n== try getSymbols variants ==")
for desc, fn in [
    ("getSymbols(SymbolType.CLASS)", lambda: st.getSymbols(SymbolType.CLASS)),
    ("getSymbols([SymbolType.CLASS])", lambda: st.getSymbols([SymbolType.CLASS])),
    ("getSymbolsOfType", lambda: st.getSymbolsOfType(SymbolType.CLASS)),
    ("getClassNamespaces", lambda: st.getClassNamespaces()),
    ("getNamespaceSymbols", lambda: st.getNamespaceSymbols()),
    ("getLibrarySymbols", lambda: st.getLibrarySymbols()),
]:
    try:
        r = fn(); lst = list(r) if r is not None else None
        w("  %-32s OK n=%s %s" % (desc, len(lst) if lst is not None else "None",
                                   [str(x) for x in lst[:4]] if lst else ""))
    except Exception as e:
        w("  %-32s ERR %s" % (desc, str(e)[:110]))

w("\n== getAllSymbols histogram via getSymbolType (wrapped) ==")
cnt = {}
err = 0
for sym in st.getAllSymbols(True):
    try:
        t = str(sym.getSymbolType()); cnt[t] = cnt.get(t, 0) + 1
    except Exception:
        err += 1
w("  err=%d hist=%s" % (err, sorted(cnt.items(), key=lambda x: -x[1])[:8]))
fh.close()
print("done")
