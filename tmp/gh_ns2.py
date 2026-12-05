# -*- coding: utf-8 -*-
"""验证 read_namespaces 修复: 单进程加载一次, 只测 namespaces/classes/exports。"""
import os, sys, io, uuid, importlib.util as iu
HERE = r"C:\Users\20484\Documents\Default Project\ops"
sys.path.insert(0, HERE)
LOG = r"C:\Users\20484\Documents\Default Project\tmp\gh_ns2.txt"
BIN = r"C:\Windows\System32\notepad.exe"
PROJ = r"C:\Users\20484\Documents\Default Project\tmp\gh_proj4"
spec = iu.spec_from_file_location("ghb", os.path.join(HERE, "ghidra-batch.py"))
ghb = iu.module_from_spec(spec); sys.modules["ghb"] = ghb; spec.loader.exec_module(ghb)
ghb.ensure_ghidra_env()
import pyghidra; pyghidra.start()
fh = io.open(LOG, "w", encoding="utf-8")
def w(m):
    fh.write(m + "\n"); fh.flush()
os.makedirs(PROJ, exist_ok=True)
proj = pyghidra.open_project(PROJ, "n_" + uuid.uuid4().hex[:8], create=True)
from ghidra.app.script import GhidraScriptUtil
GhidraScriptUtil.acquireBundleHostReference()
ld = pyghidra.program_loader(); ld.source(os.path.abspath(BIN)); ld.project(proj)
res = ld.load(); prog = res.getPrimaryDomainObject(); pyghidra.analyze(prog)
w("LOADED")
for mode in ("namespaces", "classes", "exports"):
    try:
        payload, env = ghb.build_payload(mode, "", prog, None)
        w("%-12s %s" % (mode, payload))
        w("             verdict=%s exit=%s asserts=%d" % (env.verdict, env.exit_code, len(env.assertions)))
    except Exception as exc:
        w("%-12s EXC %s" % (mode, exc))
fh.close()
