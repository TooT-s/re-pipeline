# -*- coding: utf-8 -*-
"""Ghidra 29 动词单进程实测: 只 open_project+load+analyze 一次, 逐个调 build_payload。"""
import os, sys, json, traceback, time, uuid, io
HERE = r"C:\Users\20484\Documents\Default Project\ops"
sys.path.insert(0, HERE)
os.environ["PYTHONUTF8"] = "1"
LOG = r"C:\Users\20484\Documents\Default Project\tmp\gh_onepass.txt"
BIN = r"C:\Windows\System32\notepad.exe"
PROJ = r"C:\Users\20484\Documents\Default Project\tmp\gh_oneproj"

# 用 importlib 载入破折号文件名的模块
import importlib.util
spec = importlib.util.spec_from_file_location("ghb", os.path.join(HERE, "ghidra-batch.py"))
ghb = importlib.util.module_from_spec(spec)
sys.modules["ghb"] = ghb
spec.loader.exec_module(ghb)

ghb.ensure_ghidra_env()
import pyghidra
pyghidra.start()

fh = io.open(LOG, "w", encoding="utf-8")
def w(m):
    fh.write(m + "\n"); fh.flush()

os.makedirs(PROJ, exist_ok=True)
t0 = time.time()
proj = pyghidra.open_project(PROJ, "p_" + uuid.uuid4().hex[:8], create=True)
from ghidra.app.script import GhidraScriptUtil
GhidraScriptUtil.acquireBundleHostReference()
loader = pyghidra.program_loader()
loader.source(os.path.abspath(BIN))
loader.project(proj)
res = loader.load()
prog = res.getPrimaryDomainObject()
pyghidra.analyze(prog)
w("LOAD+ANALYZE %.1fs funcs=%d" % (time.time() - t0, prog.getFunctionManager().getFunctionCount()))

# 找一个真实函数名做 target
fm = prog.getFunctionManager()
tgt = None
for f in fm.getFunctions(True):
    if f.getEntryPoint().getOffset() > 0x140001000:
        tgt = f.getName(); break

CASES = [
    ("funcs", "", {"limit": 10}), ("methods", "", {"limit": 10}),
    ("search", "", {"filter": "^FUN_", "limit": 5}),
    ("info", "", {}), ("imports", "", {}), ("exports", "", {}),
    ("segments", "", {}), ("strings", "", {"limit": 5}),
    ("data", "", {"limit": 5}), ("namespaces", "", {"limit": 5}),
    ("classes", "", {"limit": 5}),
    ("decompile", tgt, {}), ("disasm", tgt, {"limit": 10}),
    ("xrefs", tgt, {}), ("xrefs-from", tgt, {}), ("callees", tgt, {}),
    ("func-at", "0x140001008", {}),
    ("mem-read", "0x140001008", {"length": 16}),
    ("comment", tgt, {"text": "__t__", "comment_kind": "eol"}),
    ("rename", tgt, {"name": "__t_fn__"}),
    ("rename-var", "__t_fn__", {"var": "local_18", "name": "__tv__"}),
    ("set-type", "__t_fn__", {"var": "__tv__", "var_type": "/undefined8"}),
    ("prototype", "__t_fn__", {"sig": "int __t_p(int a, char * b)"}),
    ("data-edit", "", {"address": "0x140003100", "data_type": "/undefined8"}),
    ("type-edit", "", {"action": "define", "name": "__t_s__", "fields": "f1:4,f2:8", "data_type": "struct"}),
    ("func-edit", "", {"action": "create", "address": "0x140015000", "length": "0x40", "name": "__t_new__"}),
    ("bookmark", tgt, {"text": "__t_bm__", "category": "__t__"}),
    ("batch", "", {"filter": "^FUN_1400010", "limit": 3}),
]

ok = bad = 0
for mode, target, args in CASES:
    t1 = time.time()
    try:
        p = ghb.build_payload(mode, target, prog, args)
        keys = ",".join(list(p.keys())[:6])
        err = p.get("error")
        st = "ERR" if err else "OK "
        if err: bad += 1
        else: ok += 1
        w("%-12s %s %6.2fs keys=%s%s" % (mode, st, time.time() - t1, keys,
                                          ("  error=" + str(err)[:120]) if err else ""))
    except Exception:
        bad += 1
        tb = traceback.format_exc().strip().splitlines()
        w("%-12s EXC %6.2fs %s" % (mode, time.time() - t1, tb[-1][:150]))

w("\n=== %d ok / %d bad / %d total  (%.0fs) ===" % (ok, bad, len(CASES), time.time() - t0))
fh.close()
try: res.close()
except Exception: pass
try: proj.close()
except Exception: pass
