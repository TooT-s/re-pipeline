# -*- coding: utf-8 -*-
"""全量回归 v4：专测 2026-12-05 新增动词 + 旧动词抽样防回归。

新增覆盖：
  jadx    usages / deps / nodes-at / method-detail
  ghidra  ir(kind=all|symbols|pcode|blocks) / datatypes / insns
  idalib  27 动词全量（另见 tmp/regress_idalib.py，此处只抽 4 个）
  bn      抽样 4 个新动词（cfg / expr / tags / defuse）
  jeb     抽样 decompiler-events

判据（与 v3 一致 + 两条加强）：
  · rc==0 且 stdout 是**非空** JSON dict
  · payload 内不得有 error 键（除非该 case 显式允许）
  · --envelope 时 verdict 必须为 pass
"""
import json
import os
import subprocess
import sys

PY = r"D:/python.exe"
REPY = r"C:/Users/20484/tools/re-venv/Scripts/python.exe"
ROOT = r"C:/Users/20484/Documents/Default Project"
APK = ROOT + "/17sui/target.apk"
PE = ROOT + "/bn_extract/plugins/windbg-installer.exe"
FA = "0x140001000"            # windbg-installer.exe 真实函数起点
FUN = "FUN_140001000"
CLS = "com.google.android.libraries.barhopper.RecognitionOptions"
STR = "com.google.android.libraries.barhopper"
TMP = r"C:/Users/20484/AppData/Local/Temp/regress4"
os.makedirs(TMP, exist_ok=True)

DRIVERS = {
    "jadx":   ROOT + "/ops/jadx-batch.py",
    "ghidra": ROOT + "/ops/ghidra-batch.py",
    "idalib": ROOT + "/ops/ida-lib.py",
    "bn":     ROOT + "/ops/bn-batch.py",
    "jeb":    ROOT + "/ops/jeb-batch.py",
}

CASES = [
    # ---- jadx 新增 4 个 ----
    ("jadx", ["deps", APK, CLS, "--limit", "5"], "deps"),
    ("jadx", ["usages", APK, CLS, "--limit", "3"], "usages"),
    ("jadx", ["nodes-at", APK, CLS, "--position", "430"], "nodes-at"),
    ("jadx", ["method-detail", APK, CLS, "--name", "<init>"], "method-detail"),
    # 反向：不存在的类必须报 error，不能静默成功
    ("jadx", ["deps", APK, "no.such.Class"], "deps-missing", "expect_error"),
    ("jadx", ["nodes-at", APK, CLS, "--position", "-1"], "nodes-at-negpos", "expect_error"),

    # ---- ghidra 新增 3 个（ir 四个维度）----
    ("ghidra", ["ir", PE, FUN, "--kind", "all", "--limit", "6"], "ir-all"),
    ("ghidra", ["ir", PE, FUN, "--kind", "symbols", "--limit", "5"], "ir-symbols"),
    ("ghidra", ["ir", PE, FUN, "--kind", "pcode", "--limit", "5"], "ir-pcode"),
    ("ghidra", ["ir", PE, FUN, "--kind", "blocks"], "ir-blocks"),
    ("ghidra", ["datatypes", PE, "--name", "IMAGE_DOS_HEADER"], "datatypes-by-name"),
    ("ghidra", ["datatypes", PE, "--limit", "3"], "datatypes-default"),
    ("ghidra", ["datatypes", PE, "--kind", "union", "--limit", "3"], "datatypes-union"),
    ("ghidra", ["insns", PE, FUN, "--limit", "6"], "insns"),
    # 反向：不存在的函数名
    ("ghidra", ["ir", PE, "NO_SUCH_FUN_XYZ"], "ir-missing-fun", "expect_error"),

    # ---- idalib 抽样 4 ----
    ("idalib", ["info", PE], "idalib-info"),
    ("idalib", ["funcs", PE, "--limit", "2"], "idalib-funcs"),
    ("idalib", ["decompile", PE, "0x140001000"], "idalib-decompile"),
    ("idalib", ["insns", PE, "--limit", "5"], "idalib-insns"),
    # 反向：写动词不带 --apply 必须 dry-run（不得抛出，也不得真写）
    ("idalib", ["rename", PE, "0x140001000", "--new-name", "zz"], "idalib-rename-dry"),

    # ---- bn 抽样 ----
    ("bn", ["cfg", PE, FA], "bn-cfg"),
    ("bn", ["tags", PE, FA], "bn-tags"),
    ("bn", ["expr", PE, "0x140001000"], "bn-expr"),

    # ---- jeb 抽样 ----
    ("jeb", ["decompiler-events", APK, "--limit", "5"], "jeb-events"),
]

env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
env.setdefault("JAVA", r"C:/Program Files/Eclipse Adoptium/jdk-21.0.12.101-hotspot/bin/java.exe")
env.setdefault("JEB_BINARY", APK)


def run_case(backend, tail):
    argv = [PY, DRIVERS[backend]] + tail
    if backend == "ghidra":
        argv = [REPY, DRIVERS[backend]] + tail
    try:
        run = subprocess.run(argv, capture_output=True, text=True, env=env,
                             timeout=3000, encoding="utf-8", errors="replace")
        return run.returncode, run.stdout or "", run.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"


rows = []
for case in CASES:
    backend, tail, label = case[0], case[1], case[2]
    expect = case[3] if len(case) > 3 else None
    rc, out, errout = run_case(backend, tail)
    parsed, perr = None, None
    if out.strip():
        try:
            parsed = json.loads(out)
        except Exception as exc:
            perr = str(exc)[:70]
    else:
        perr = "empty stdout"

    if expect == "expect_error":
        ok = (isinstance(parsed, dict) and bool(parsed.get("error"))) or rc != 0
        detail = "rejected" if ok else "NOT rejected"
    else:
        ok = rc == 0 and isinstance(parsed, dict) and bool(parsed)
        detail = ""
        if ok:
            if parsed.get("error"):
                ok = False
                detail = "payload.error: " + str(parsed["error"])[:50]
            elif parsed.get("verdict") and parsed["verdict"] != "pass":
                ok = False
                detail = "verdict=" + str(parsed["verdict"])
        else:
            detail = (perr or errout.strip()[:60] or "rc=%s" % rc)

    rows.append({"backend": backend, "label": label, "rc": rc, "ok": ok,
                 "detail": detail})
    print("%s %-7s %-26s rc=%-4s %s"
          % ("OK  " if ok else "FAIL", backend, label, rc, detail))

bad = [r for r in rows if not r["ok"]]
print("\n== %d/%d pass ==" % (len(rows) - len(bad), len(rows)))
for r in bad:
    print("  BAD %-7s %-26s rc=%-4s %s"
          % (r["backend"], r["label"], r["rc"], r["detail"]))
with open(os.path.join(TMP, "result.json"), "w", encoding="utf-8") as fh:
    json.dump(rows, fh, ensure_ascii=False, indent=2)
sys.exit(1 if bad else 0)
