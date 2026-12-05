# -*- coding: utf-8 -*-
"""用 driver 自己的 script 动词探 ida_domain —— 复用它处理 staging/env。"""
import json, subprocess, sys, io
NP = r"C:\Users\20484\Documents\Default Project\bn_extract\plugins\windbg-installer.exe"
PROBE = r"""# -*- coding: utf-8 -*-
import json
res = {}
try:
    import ida_domain
    res["import"] = "OK"
    res["top"] = [a for a in dir(ida_domain) if not a.startswith("_")]
    subs = {}
    for s in ("functions", "names", "types", "strings", "xrefs",
              "instructions", "operands", "comments", "segments", "entries",
              "imports", "bytes", "heads", "microcode", "pseudocode",
              "flowchart", "database", "base"):
        try:
            m = getattr(ida_domain, s)
            subs[s] = sorted(a for a in dir(m) if not a.startswith("_"))[:10]
        except Exception as e:
            subs[s] = "ERR"
    res["subs"] = subs
    # Database 实例
    try:
        import ida_domain.database as _db
        res["db_cls"] = [a for a in dir(_db.Database) if not a.startswith("_")][:30]
    except Exception as e:
        res["db_cls"] = "ERR " + str(e)[:60]
except Exception as e:
    res["import"] = "ERR " + type(e).__name__ + ": " + str(e)[:150]
print(json.dumps(res, indent=1, ensure_ascii=False))
"""
sp = r"tmp\probe_domain_body.py"
io.open(sp, "w", encoding="utf-8").write(PROBE)
r = subprocess.run([r"D:\python.exe", "ops/ida-batch.py", "script", NP, sp,
                    "--keep"], capture_output=True, text=True,
                   encoding="utf-8", errors="replace", timeout=1200)
print("rc=", r.returncode)
print(r.stdout[-2500:])
if r.returncode != 0:
    print("STDERR:", r.stderr[-800:])
