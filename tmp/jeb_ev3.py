# -*- coding: utf-8 -*-
"""查 getType() 到底返回什么、怎么读枚举名与 getData() 载荷。"""
import subprocess, os, io, json
JEB = r"C:\Users\20484\Documents\Default Project\jeb"
JAR = JEB + r"\bin\app\jeb.jar"
JAVA = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\java.exe"
APK = r"C:\Users\20484\Documents\Default Project\17sui\target.apk"
OUT = r"C:\Users\20484\Documents\Default Project\tmp\ev_type_probe.json"

py = r'''
import json, sys
from com.pnfsoftware.jeb.core.units.code import DecompilationContext
from com.pnfsoftware.jeb.core.units.code import DecompilationOptions

ctx = scope["ctx"]
prj = ctx.getMainProject()
art = prj.getArtifacts().get(0)
units = list(art.getUnits())
cu = None
for u in units:
    try:
        if u.getCodeUnit() is not None: cu = u.getCodeUnit(); break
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
    for label, fn in [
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
    ]:
        try: rec[label] = str(fn())[:300]
        except Exception as ex: rec[label] = "ERR " + str(ex)[:160]
    res["samples"].append(rec)
open(sys.argv[1], "w").write(json.dumps(res, ensure_ascii=False, indent=1))
'''
io.open(r"C:\Users\20484\Documents\Default Project\tmp\ev_type_probe.py","w",encoding="utf-8").write(py)

cmd = [JAVA, "-cp", JAR + ";" + r"C:\Users\20484\Documents\Default Project\ops\jebdriver",
       "JebRunner", APK, r"C:\Users\20484\Documents\Default Project\tmp\ev_type_probe.py", OUT]
r = subprocess.run(cmd, capture_output=True, timeout=900)
print("rc", r.returncode)
err = r.stderr.decode("utf-8","replace")
print("stderr", err[-1200:])
if os.path.exists(OUT):
    print(io.open(OUT,encoding="utf-8").read()[:4000])
