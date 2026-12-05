# -*- coding: utf-8 -*-
"""跑 JADX 13 个缺口动词，只打印判据关键字段（不打印全文）。"""
import json
import os
import subprocess
import sys

PY = r"D:/python.exe"
BATCH = r"ops/jadx-batch.py"
APK = r"C:/Users/20484/Documents/AndroidRE/bin/BlackDex64.apk"
OUT = r"C:/Users/20484/AppData/Local/Temp/jadxgap"
os.makedirs(OUT, exist_ok=True)

CASES = [
    ("manifest", [], {}),
    ("components", ["--kind", "provider", "--only-exported", "--limit", "3"], {}),
    ("components", ["--kind", "activity", "--limit", "3"], {}),
    ("resources", ["--limit", "10"], {}),
    ("resource", [], {"target": "AndroidManifest.xml"}),
    ("smali", [], {"target": "top.niunaijun.blackdex.view.base.WelcomeActivity"}),
    ("app-classes", ["--limit", "5"], {}),
    ("app-code", ["--limit", "1"], {}),
    ("main-activity", [], {}),
    ("rename-class", ["--new-name", "RzWelcome"],
     {"target": "top.niunaijun.blackdex.view.base.WelcomeActivity"}),
    ("rename-method", ["--new-name", "rzOnCreate", "--class-name",
                       "top.niunaijun.blackdex.view.base.WelcomeActivity"],
     {"target": "onCreate"}),
    ("rename-field", ["--new-name", "rzField2", "--class-name",
                      "top.niunaijun.blackdex.app.App"],
     {"target": "mContext"}),
    ("rename-package", ["--new-name", "rz.pkg"],
     {"target": "top.niunaijun.blackdex.view.base"}),
    ("rename-variable", ["--new-name", "rzArg", "--var", "savedInstanceState",
                         "--class-name",
                         "top.niunaijun.blackdex.view.base.WelcomeActivity"],
     {"target": "onCreate"}),
]

KEYS = {
    "manifest": ["name", "chars", "error"],
    "components": ["type", "component_total", "exported_total", "returned", "error"],
    "resources": ["resource_file_count", "arsc_subfile_count", "count", "error"],
    "resource": ["file", "type", "chars", "bytes", "note", "error"],
    "smali": ["class", "chars", "lines", "error"],
    "app-classes": ["package", "matched", "returned", "error"],
    "app-code": ["package", "matched", "returned", "error"],
    "main-activity": ["main_activity", "class", "error", "note"],
    "rename-class": ["kind", "before", "after", "applied", "rename_count", "error"],
    "rename-method": ["kind", "target", "before", "after", "applied", "error"],
    "rename-field": ["kind", "error", "available"],
    "rename-package": ["matched", "queued", "landed_in_new_package", "applied", "error"],
    "rename-variable": ["kind", "var", "reg", "ssa", "before", "after", "applied", "changed", "has_marker", "error"],
}

results = []
for i, (mode, flags, extra) in enumerate(CASES):
    out = os.path.join(OUT, "%02d_%s.json" % (i, mode))
    argv = [PY, BATCH, mode, APK]
    if extra.get("target"):
        argv.append(extra["target"])
    argv += flags + ["--out", out]
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    run = subprocess.run(argv, capture_output=True, text=True, env=env,
                         timeout=600, encoding="utf-8", errors="replace")
    row = {"mode": mode, "rc": run.returncode}
    if os.path.exists(out):
        try:
            with open(out, encoding="utf-8") as fh:
                d = json.load(fh)
            row.update({k: d.get(k) for k in KEYS.get(mode, [])})
        except Exception as exc:
            row["parse_error"] = str(exc)
    else:
        row["no_output"] = (run.stderr or "")[-300:]
    results.append(row)
    print("%-16s rc=%s %s" % (mode, run.returncode,
                              json.dumps(row, ensure_ascii=True)[:260]))

ok = sum(1 for r in results if "error" not in r and r["rc"] == 0)
print("\n== %d/%d 无 error 且 rc=0 ==" % (ok, len(results)))
