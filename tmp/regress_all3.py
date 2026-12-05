# -*- coding: utf-8 -*-
"""全量回归 v3：用**有效**样本 + 正确参数，判据 = rc==0 且 stdout 是 JSON。

v1/v2 的失败原因（都已确认，不是驱动问题）：
  1. BlackDex64.apk 与 termux.apk 已被 jeb save 的破坏性 bug 覆盖成 JDB2，
     zipfile 打不开 → jadx/jeb 全部 "manifest not found / 找不到类"。
  2. jadx/bn/ida 多数动词不落 --out 文件；jeb decompile --out 落的是源码。
  3. bn decompile/xrefs 必须给**函数起点**（0x140001260 = 5368713824），
     给 0x140001000 会 target not found。
  4. jeb save 现在强制要求 save_path（否则拒绝，这是修复后的正确行为）。
"""
import json
import os
import subprocess
import sys

PY = r"D:/python.exe"
APK = r"C:/Users/20484/Documents/AndroidRE/bin/drozer-agent-2.3.4.apk"   # 633111 B, 285 classes
PE = r"C:/Windows/System32/notepad.exe"
FA = "5368713824"            # notepad.exe 真实函数起点 0x140001260 (_tlgEnableCallback)
CLS = "com.mwr.dz.Agent"     # drozer 里方法最多的类（21 方法 / 13 字段）
TMP = r"C:/Users/20484/AppData/Local/Temp/regress3"
os.makedirs(TMP, exist_ok=True)
SAVE_DST = os.path.join(TMP, "proj.jdb2")
if os.path.exists(SAVE_DST):
    os.remove(SAVE_DST)

CASES = [
    # ---- jadx (26 verbs) ----
    ("jadx", ["version"], "version"),
    ("jadx", ["info", APK], "info"),
    ("jadx", ["semantics", APK], "semantics"),
    ("jadx", ["packages", APK], "packages"),
    ("jadx", ["manifest", APK], "manifest"),
    ("jadx", ["components", APK, "--kind", "activity", "--limit", "3"], "components"),
    ("jadx", ["components", APK, "--kind", "service", "--limit", "2"], "components-svc"),
    ("jadx", ["resources", APK, "--limit", "5"], "resources"),
    ("jadx", ["resource", APK, "AndroidManifest.xml"], "resource"),
    ("jadx", ["smali", APK, CLS], "smali"),
    ("jadx", ["app-classes", APK, "--limit", "3"], "app-classes"),
    ("jadx", ["app-code", APK, "--limit", "1"], "app-code"),
    ("jadx", ["main-activity", APK], "main-activity"),
    ("jadx", ["xrefs", APK, CLS], "xrefs"),
    ("jadx", ["xrefs", APK, CLS + "#getInstance"], "xrefs-method"),
    ("jadx", ["members", APK, CLS], "members"),
    ("jadx", ["method", APK, CLS, "--name", "getInstance"], "method"),
    ("jadx", ["rename-class", APK, "com.mwr.dz.BuildConfig",
              "--new-name", "RzBuildConfig"], "rename-class"),
    ("jadx", ["rename-method", APK, "getInstance",
              "--class-name", CLS, "--new-name", "rzGetInstance"], "rename-method"),
    ("jadx", ["rename-field", APK, "AGENT_ID",
              "--class-name", CLS, "--new-name", "RZ_AGENT_ID"], "rename-field"),
    ("jadx", ["rename-package", APK, "com.mwr.dz", "--new-name", "com.mwr.rzz"],
     "rename-package"),
    ("jadx", ["rename-variable", APK, "copyResourceToFile",
              "--class-name", CLS, "--new-name", "rzResId"], "rename-variable"),

    # ---- jeb (30 verbs) ----
    ("jeb", ["version"], "version"),
    ("jeb", ["info", APK], "info"),
    ("jeb", ["units", APK], "units"),
    ("jeb", ["classes", APK, "--limit", "5"], "classes"),
    ("jeb", ["manifest", APK], "manifest"),
    ("jeb", ["strings", APK, "--limit", "10"], "strings"),
    ("jeb", ["packages", APK], "packages"),
    ("jeb", ["hierarchy", APK, CLS], "hierarchy"),
    ("jeb", ["fields", APK, CLS], "fields"),
    ("jeb", ["types", APK, CLS], "types"),
    ("jeb", ["overrides", APK, CLS], "overrides"),
    ("jeb", ["disasm", APK, CLS], "disasm"),
    ("jeb", ["method-info", APK, CLS], "method-info"),
    ("jeb", ["comments", APK], "comments"),
    ("jeb", ["decompile", APK, CLS], "decompile"),
    ("jeb", ["xrefs", APK, CLS], "xrefs"),
    ("jeb", ["apk", APK], "apk"),
    # 缺口动词
    ("jeb", ["input", APK], "gap:input"),
    ("jeb", ["decompiler-events", APK], "gap:decompiler-events"),
    ("jeb", ["analysis", APK], "gap:analysis"),
    ("jeb", ["bulk-auto-rename", APK], "gap:bulk-auto-rename"),
    ("jeb", ["rename-pseudo-vars", APK, CLS], "gap:rename-pseudo-vars"),
    ("jeb", ["unpack", APK], "gap:unpack"),
    # save：必须给 save_path（修复后的强制要求）
    ("jeb", ["save", APK, "--script-arg", "save_path=" + SAVE_DST], "gap:save"),
    # 无 save_path 必须被拒绝（非 0 退出码 = 正确行为，期望 rc!=0）
    ("jeb", ["save", APK], "gap:save-refused", True),

    # ---- bn (29 verbs) ----
    ("bn", ["info", PE], "info"),
    ("bn", ["funcs", PE, "--limit", "5"], "funcs"),
    ("bn", ["decompile", PE, FA], "decompile"),
    ("bn", ["decompile", PE, "0x140001260"], "decompile-hex"),
    ("bn", ["xrefs", PE, FA], "xrefs"),
    ("bn", ["strings", PE, "--limit", "10"], "strings"),
    ("bn", ["data", PE, "--limit", "3"], "data"),
    ("bn", ["types", PE, "--limit", "3"], "types"),
    ("bn", ["ssa", PE, FA], "ssa"),
    ("bn", ["mlil", PE, FA], "mlil"),
    ("bn", ["report", PE, FA], "report"),
    ("bn", ["callers", PE, FA], "callers"),
    ("bn", ["callees", PE, FA], "callees"),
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
    ("bn", ["batch", PE, "--out", TMP], "batch"),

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
]

DRIVERS = {
    "jadx": "ops/jadx-batch.py",
    "jeb": "ops/jeb-batch.py",
    "bn": "ops/bn-batch.py",
    "ida": "ops/ida-batch.py",
}

env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")


def run_case(backend, tail):
    argv = [PY, DRIVERS[backend]] + tail
    try:
        run = subprocess.run(argv, capture_output=True, text=True, env=env,
                             timeout=2400, encoding="utf-8", errors="replace")
        return run.returncode, run.stdout or "", run.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"


rows = []
for case in CASES:
    backend, tail, label = case[0], case[1], case[2]
    expect_fail = len(case) > 3 and case[3]
    rc, out, errout = run_case(backend, tail)
    parsed, perr = None, None
    if out.strip():
        try:
            parsed = json.loads(out)
        except Exception as exc:
            perr = str(exc)[:60]
    else:
        perr = "empty stdout"

    if expect_fail:
        # 期望被拒绝：非 0 退出码 + stderr 有拒绝信息
        ok = rc != 0 and ("save_path" in errout or "拒绝" in errout)
        detail = "refused" if ok else ("rc=%s not refused" % rc)
    else:
        ok = rc == 0 and isinstance(parsed, dict) and bool(parsed)
        err = (parsed or {}).get("error") if isinstance(parsed, dict) else perr
        detail = str(err or perr or "")[:60]
        # 动词成功但 payload 内报 error 也是失败
        if ok and isinstance(parsed, dict) and parsed.get("error"):
            ok = False
            detail = "payload.error: " + str(parsed.get("error"))[:50]

    rows.append({"backend": backend, "label": label, "rc": rc, "ok": ok,
                 "detail": detail})
    print("%s %-5s %-24s rc=%-11s %s"
          % ("OK  " if ok else "FAIL", backend, label, rc, detail))

bad = [r for r in rows if not r["ok"]]
print("\n== %d/%d pass ==" % (len(rows) - len(bad), len(rows)))
for r in bad:
    print("  BAD %-5s %-24s rc=%-11s %s"
          % (r["backend"], r["label"], r["rc"], r["detail"]))
with open(os.path.join(TMP, "result.json"), "w", encoding="utf-8") as fh:
    json.dump(rows, fh, ensure_ascii=False, indent=2)
sys.exit(1 if bad else 0)
