# -*- coding: utf-8 -*-
"""重跑最后 3 个改名测例（用真实字段名 / 真实变量名）。"""
import json
import os
import subprocess

PY = r"D:/python.exe"
BATCH = r"ops/jadx-batch.py"
APK = r"C:/Users/20484/Documents/AndroidRE/bin/BlackDex64.apk"
OUT = r"C:/Users/20484/AppData/Local/Temp/jadxgap2"
os.makedirs(OUT, exist_ok=True)

CASES = [
    ("rename-field", ["--class-name", "top.niunaijun.blackdex.app.App",
                      "--new-name", "rzContext"], "mContext"),
    ("rename-variable", ["--class-name", "top.niunaijun.blackdex.view.base.WelcomeActivity",
                         "--var", "savedInstanceState", "--new-name", "rzSaved"],
     "onCreate"),
    ("rename-variable", ["--class-name", "top.niunaijun.blackdex.view.base.WelcomeActivity",
                         "--new-name", "rzSaved2"], "onCreate"),
]

KEYS = ["kind", "var", "reg", "ssa", "before", "after", "applied", "changed",
        "has_marker", "available", "error", "note"]

for i, (mode, flags, target) in enumerate(CASES):
    out = os.path.join(OUT, "%02d_%s.json" % (i, mode))
    argv = [PY, BATCH, mode, APK, target] + flags + ["--out", out]
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    run = subprocess.run(argv, capture_output=True, text=True, env=env,
                         timeout=900, encoding="utf-8", errors="replace")
    row = {"mode": mode, "target": target, "rc": run.returncode}
    if os.path.exists(out):
        try:
            with open(out, encoding="utf-8") as fh:
                d = json.load(fh)
            row.update({k: d.get(k) for k in KEYS})
        except Exception as exc:
            row["parse_error"] = str(exc)
    else:
        row["no_out"] = (run.stderr or "")[-400:]
    print(json.dumps(row, ensure_ascii=True))
