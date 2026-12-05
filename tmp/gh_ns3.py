# -*- coding: utf-8 -*-
"""验证 read_namespaces 修复 —— 走 open_and_run (真正的生产路径)。"""
import os, sys, io, uuid, argparse, importlib.util as iu
HERE = r"C:\Users\20484\Documents\Default Project\ops"
sys.path.insert(0, HERE)
LOG = r"C:\Users\20484\Documents\Default Project\tmp\gh_ns3.txt"
BIN = r"C:\Windows\System32\notepad.exe"
PROJ = r"C:\Users\20484\Documents\Default Project\tmp\gh_proj4"
os.makedirs(PROJ, exist_ok=True)
spec = iu.spec_from_file_location("ghb", os.path.join(HERE, "ghidra-batch.py"))
ghb = iu.module_from_spec(spec); sys.modules["ghb"] = ghb; spec.loader.exec_module(ghb)
ghb.ensure_ghidra_env()
import pyghidra
pyghidra.start()
fh = io.open(LOG, "w", encoding="utf-8")
def w(m):
    fh.write(m + "\n"); fh.flush()


class A(object):
    pass


base = dict(out=None, envelope=True, raw=False, keep=False, timeout=1800,
            limit=0, filter="", min_size=0, text=None, comment_kind="pre",
            name=None, var=None, var_type=None, sig=None, address=None,
            data_type=None, fields=None, length=0, action="", category="",
            script_arg=[], decompiler="stock")
for mode in ("namespaces", "classes", "exports"):
    args = A(); args.__dict__.update(base); args.mode = mode
    try:
        payload = ghb.open_and_run(os.path.abspath(BIN), mode, "", args, PROJ)
        w("%-12s keys=%s" % (mode, sorted(payload.keys())))
        w("             %s" % {k: payload.get(k) for k in
                               ("total", "count", "errors", "namespaces", "error") if k in payload})
        from recli import Evidence
        env = Evidence("ghidra", BIN, mode)
        ghb.evaluate(env, mode, payload)
        w("             verdict=%s asserts=%s" % (env.verdict, [(a.claim, a.observed) for a in env._assertions]))
    except Exception as exc:
        import traceback
        w("%-12s EXC %s\n%s" % (mode, exc, traceback.format_exc()[-800:]))
fh.close()
print("done")
