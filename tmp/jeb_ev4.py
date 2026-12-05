# -*- coding: utf-8 -*-
import subprocess, os, io, json
JEB = r"C:\Users\20484\Documents\Default Project\jeb"
JAR = JEB + r"\bin\app\jeb.jar"
JAVA = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\java.exe"
DRV = r"C:\Users\20484\Documents\Default Project\ops\jebdriver"
APK = r"C:\Users\20484\Documents\Default Project\17sui\target.apk"
SCRIPT = r"C:\Users\20484\Documents\Default Project\tmp\ev_type_probe.py"
OUT = r"C:\Users\20484\Documents\Default Project\tmp\ev_type_probe.json"

py = r'''
import json, sys, os
from com.pnfsoftware.jeb.core.units.code import DecompilationContext
from com.pnfsoftware.jeb.core.units.code import DecompilationOptions

ctx = scope["ctx"]
prj = ctx.getMainProject()
art = prj.getArtifacts().get(0)
units = list(art.getUnits())
cu = None
for u in units:
    try:
        c = u.getCodeUnit()
        if c is not None: cu = c; break
    except Exception: pass
dec = None
for m in ("getDecompiler","getDecompilerUnit"):
    try:
        d = getattr(cu, m)()
        if d is not None: dec = d; break
    except Exception: pass

dctx = DecompilationContext(DecompilationOptions.Builder.newInstance().flags(315).build())
dec.decompileAllMethods(dctx)
evs = dec.getGlobalDecompilationEvents() or []
res = {"n": len(evs), "samples": []}
for i in range(min(6, len(evs))):
    e = evs[i]
    rec = {}
    probes = [
        ("type_repr", lambda: repr(e.getType())),
        ("type_str",  lambda: str(e.getType())),
        ("type_tostring", lambda: e.getType().toString()),
        ("type_name", lambda: e.getType().name()),
        ("type_ordinal", lambda: e.getType().ordinal()),
        ("addr", lambda: e.getAddress()),
        ("fmt_TT", lambda: e.format(True, True)),
        ("fmt_FF", lambda: e.format(False, False)),
        ("data_repr", lambda: repr(e.getData())),
        ("data_cls", lambda: e.getData().__class__.__name__ if e.getData() is not None else None),
        ("tostring", lambda: str(e)),
    ]
    for label, fn in probes:
        try: rec[label] = str(fn())[:300]
        except Exception as ex: rec[label] = "ERR " + str(ex)[:160]
    res["samples"].append(rec)
open(os.environ["JEB_OUT"], "w").write(json.dumps(res, ensure_ascii=False, indent=1))
'''
io.open(SCRIPT, "w", encoding="utf-8").write(py)

env = dict(os.environ); env["JEB_OUT"] = OUT; env["JEB_BINARY"] = APK
env["PYTHONUTF8"] = "1"; env["PYTHONIOENCODING"] = "utf-8"
r = subprocess.run([JAVA, "-cp", JAR + os.pathsep + DRV, "JebRunner", SCRIPT, "", ""],
                   capture_output=True, timeout=1200, env=env, cwd=r"C:\Users\20484\Documents\Default Project\tmp")
print("rc", r.returncode)
print("stderr", r.stderr.decode("utf-8","replace")[-1500:])
if os.path.exists(OUT):
    print(io.open(OUT,encoding="utf-8").read()[:5000])
