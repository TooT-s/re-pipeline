# -*- coding: utf-8 -*-
"""全量回归 v2：判据是 rc==0 且 stdout 能解析成 JSON（不是看 --out 文件）。

v1 的三个误判原因：
  1. --out 语义各驱动不同：jadx/bn/ida 的多数动词不落文件，
     jeb decompile --out 落的是**源码**不是 JSON → 当成解析失败。
  2. bn decompile/xrefs 用 0x140001000（不是函数起点）→ target not found。
  3. bn imports 动词根本不存在（imports 是 ida 的动词）。
"""
import json
import os
import subprocess
import sys

PY = r"D:/python.exe"
APK = r"C:/Users/20484/Documents/AndroidRE/bin/BlackDex64.apk"
PE = r"C:/Windows/System32/notepad.exe"
FA = "5368713824"            # notepad.exe 里的真实函数起点 (0x140001260)
TMP = r"C:/Users/20484/AppData/Local/Temp/regress2"
os.makedirs(TMP, exist_ok=True)

# (backend, argv_tail, label)
CASES = [
    # ---- jadx (26 verbs) ----
    ("jadx", ["info", APK], "info"),
    ("jadx", ["strings", APK, "--limit", "20"], "strings"),
    ("jadx", ["search", APK, "Welcome"], "search"),
    ("jadx", ["manifests", APK], "SKIP-manifests"),
    ("jadx", ["manifest", APK], "manifest"),
    ("jadx", ["components", APK, "--kind", "service", "--limit", "2"], "components"),
    ("jadx", ["resources", APK, "--limit", "5"], "resources"),
    ("jadx", ["resource", APK, "AndroidManifest.xml"], "resource"),
    ("jadx", ["smali", APK, "top.niunaijun.blackdex.app.App"], "smali"),
    ("jadx", ["app-classes", APK, "--limit", "3"], "app-classes"),
    ("jadx", ["app-code", APK, "--limit", "1"], "app-code"),
    ("jadx", ["main-activity", APK], "main-activity"),
    ("jadx", ["xrefs", APK, "top.niunaijun.blackdex.view.base.WelcomeActivity"], "xrefs"),
    ("jadx", ["members", APK, "top.niunaijun.blackdex.app.App"], "members"),
    ("jadx", ["method", APK, "top.niunaijun.blackdex.app.App", "--name", "onCreate"], "method"),
    ("jadx", ["packages", APK], "packages"),
    ("jadx", ["rename-class", APK, "--class-name", "top.niunaijun.blackdex.view.base.WelcomeActivity", "--new-name", "RzW"], "rename-class"),
    ("jadx", ["rename-method", APK, "--class-name", "top.niunaijun.blackdex.app.App", "--new-name", "rzOnCreate"], "rename-method"),
    ("jadx", ["main-activity", APK], "main-activity-2"),
    # ---- jeb (30 verbs) ----
    ("jeb", ["info", APK], "info"),
    ("jeb", ["units", APK], "units"),
    ("jeb", ["classes", APK, "--limit", "5"], "classes"),
    ("jeb", ["manifest", APK], "manifest"),
    ("jeb", ["strings", APK, "--limit", "10"], "strings"),
    ("jeb", ["apk", APK], "apk"),
    ("jeb", ["hierarchy", APK, "com.termux.app.TermuxActivity"], "hierarchy"),
    ("jeb", ["fields", APK, "com.termux.app.TermuxActivity"], "fields"),
    ("jeb", ["types", APK, "com.termux.app.TermuxActivity"], "types"),
    ("jeb", ["packages", APK], "packages"),
    ("jeb", ["method-info", APK, "android.accounts.IAccountAuthenticator$Stub$Proxy"], "method-info"),
    ("jeb", ["overrides", APK, "com.termux.app.TermuxActivity"], "overrides"),
    ("jeb", ["comments", APK], "comments"),
    ("jeb", ["input", APK], "gap:input"),
    ("jeb", ["save", APK], "gap:save"),
    ("jeb", ["decompiler-events", APK], "gap:decompiler-events"),
    ("jeb", ["analysis", APK], "gap:analysis"),
    ("jeb", ["bulk-auto-rename", APK], "gap:bulk-auto-rename"),
    # ---- bn (29 verbs) ----
    ("bn", ["info", PE], "info"),
    ("bn", ["funcs", PE, "--limit", "5"], "funcs"),
    ("bn", ["decompile", PE, FA], "decompile"),
    ("bn", ["xrefs", PE, FA], "xrefs"),
    ("bn", ["strings", PE, "--limit", "10"], "strings"),
    ("bn", ["data", PE, "--limit", "3"], "data"),
    ("bn", ["types", PE, "--limit", "3"], "types"),
    ("bn", ["ssa", PE, FA], "ssa"),
    ("bn", ["mlil", PE, FA], "mlil"),
    ("bn", ["report", PE, FA], "report"),
    ("bn", ["callers", PE, FA], "callers"),
    ("bn", ["comment", PE, FA, "--script-arg", "text=__z__"], "comment"),
    ("bn", ["symbol", PE, FA], "symbol"),
    ("bn", ["type-edit", PE], "type-edit"),
    ("bn", ["variable", PE, FA], "variable"),
    ("bn", ["section", PE], "section"),
    ("bn", ["data-edit", PE], "data-edit"),
    ("bn", ["relocs", PE], "relocs"),
    ("bn", ["segments", PE], "segments"),
    ("bn", ["sections", PE], "sections"),
    ("bn", ["mem-read", PE, FA, "--limit", "16"], "mem-read"),
    ("bn", ["stack-layout", PE, FA], "stack-layout"),
    ("bn", ["complexity", PE, FA], "complexity"),
    ("bn", ["calling-conv", PE], "calling-conv"),
    ("bn", ["prototype", PE, FA], "prototype"),
    ("bn", ["project", PE], "project"),
    # ---- ida (16 verbs) ----
    ("ida", ["funcs", PE, "--limit", "5"], "funcs"),
    ("ida", ["decompile", PE, "0x140001260"], "decompile"),
    ("ida", ["xrefs", PE, "0x140001260"], "xrefs"),
    ("ida", ["strings", PE, "--limit", "10"], "strings"),
    ("ida", ["imports", PE], "imports"),
    ("ida", ["entries", PE], "entries"),
    ("ida", ["segments", PE], "segments"),
    ("ida", ["microcode", PE, "0x140001260"], "microcode"),
    ("ida", ["ctree", PE, "0x140001260"], "ctree"),
    ("ida", ["lvars", PE, "0x140001260"], "lvars"),
    ("ida", ["types", PE], "types"),
    ("ida", ["dbs", PE], "gap:dbs"),
    ("ida", ["save", PE], "gap:save"),
]

DRIVERS = {
    "jadx": "ops/jadx-batch.py",
    "jeb": "ops/jeb-batch.py",
    "bn": "ops/bn-batch.py",
    "ida": "ops/ida-batch.py",
}

env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
rows = []
for backend, tail, label in CASES:
    if label.startswith("SKIP"):
        continue
    argv = [PY, DRIVERS[backend]] + tail
    note = ""
    try:
        run = subprocess.run(argv, capture_output=True, text=True, env=env,
                             timeout=1800, encoding="utf-8", errors="replace")
        rc = run.returncode
        out = run.stdout or ""
    except subprocess.TimeoutExpired:
        rc, out = -1, ""
        note = "timeout"
    parsed, perr = None, None
    if out.strip():
        try:
            parsed = json.loads(out)
        except Exception as exc:
            perr = str(exc)[:60]
    else:
        perr = "empty stdout"
    # 判定：rc==0 且 stdout 是 JSON 且有 payload 内容
    ok = (rc == 0) and isinstance(parsed, dict) and bool(parsed)
    # jeb decompile 的 --out 之外的动词都打 JSON；jadx/bn/ida 同理
    rows.append({"backend": backend, "label": label, "rc": rc,
                 "json": perr is None and parsed is not None, "ok": ok,
                 "err": (parsed or {}).get("error") if isinstance(parsed, dict) else perr})
    print("%s %-5s %-22s rc=%-11s json=%-5s %s"
          % ("OK  " if ok else "FAIL", backend, label, rc,
             (perr is None and parsed is not None),
             str(rows[-1]["err"] or note)[:60]))

bad = [r for r in rows if not r["ok"]]
print("\n== %d/%d pass ==" % (len(rows) - len(bad), len(rows)))
for r in bad:
    print("  BAD %-5s %-22s rc=%-11s %s" % (r["backend"], r["label"], r["rc"], str(r["err"])[:70]))
sys.exit(1 if bad else 0)
