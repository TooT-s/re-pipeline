# -*- coding: utf-8 -*-
"""Ghidra 全部 29 动词实测 —— 结果直接写文件（避免管道缓冲）。"""
import json, os, subprocess, sys, time
PY = r"C:\Users\20484\tools\re-venv\Scripts\python.exe"
DRV = r"C:\Users\20484\Documents\Default Project\ops\ghidra-batch.py"
BIN = r"C:\Windows\System32\notepad.exe"
LOG = r"C:\Users\20484\Documents\Default Project\tmp\gh_all_result.txt"

CASES = [
    ("funcs",       ["--limit", "20"]),
    ("methods",     ["--limit", "20"]),
    ("search",      ["--filter", "^FUN_", "--limit", "10"]),
    ("decompile",   ["FUN_140001008"]),
    ("disasm",      ["FUN_140001008", "--limit", "20"]),
    ("info",        []),
    ("xrefs",       ["FUN_140001008"]),
    ("xrefs-from",  ["FUN_140001008"]),
    ("callees",     ["FUN_140001008"]),
    ("func-at",     ["0x140001008"]),
    ("imports",     []),
    ("exports",     []),
    ("segments",    []),
    ("strings",     ["--limit", "10"]),
    ("data",        ["--limit", "10"]),
    ("namespaces",  ["--limit", "10"]),
    ("classes",     ["--limit", "10"]),
    ("mem-read",    ["0x140001008", "--length", "32"]),
    ("comment",     ["FUN_140001008", "--text", "__t_pre__", "--comment-kind", "eol"]),
    ("rename",      ["FUN_140001008", "--name", "__t_fn__"]),
    ("rename-var",  ["__t_fn__", "--var", "local_18", "--name", "__t_var__"]),
    ("set-type",    ["__t_fn__", "--var", "__t_var__", "--var-type", "/undefined8"]),
    ("prototype",   ["__t_fn__", "--sig", "int __t_proto(int a, char * b)"]),
    ("data-edit",   ["__t_fn__", "--address", "0x140003100", "--data-type", "/undefined8"]),
    ("type-edit",   ["--action", "define", "--name", "__t_struct__",
                     "--fields", "f1:4,f2:8", "--data-type", "struct"]),
    ("func-edit",   ["--action", "create", "--address", "0x140015000",
                     "--length", "0x40", "--name", "__t_newfn__"]),
    ("bookmark",    ["__t_fn__", "--text", "__t_bm__", "--category", "__t__"]),
    ("batch",       ["--filter", "^FUN_1400010", "--limit", "3"]),
]

fh = open(LOG, "w", encoding="utf-8")
def w(msg):
    fh.write(msg + "\n"); fh.flush(); print(msg); sys.stdout.flush()

results = []
for mode, extra in CASES:
    t0 = time.time()
    cmd = [PY, DRV, mode, BIN] + extra + ["--envelope"]
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", env=env, timeout=900)
        rc, out, err = p.returncode, (p.stdout or "").strip(), (p.stderr or "")
    except subprocess.TimeoutExpired:
        rc, out, err = -1, "", "TIMEOUT"
    dt = time.time() - t0
    try:
        e = json.loads(out)
        asserts = e.get("assertions") or []
        r = {"mode": mode, "rc": rc, "verdict": e.get("verdict"),
             "n": len(asserts),
             "fails": [a.get("claim") for a in asserts if a.get("verdict") == "fail"][:3]}
    except Exception:
        r = {"mode": mode, "rc": rc, "verdict": "PARSE_FAIL",
             "out": out[:200], "err": err[-200:]}
    r["sec"] = round(dt, 1)
    r["_raw"] = out[:400]
    results.append(r)
    w("%-12s rc=%-3s %-10s n=%-2s %5.1fs %s" % (
        mode, r["rc"], r["verdict"], r.get("n", "-"), dt,
        (r.get("fails") or r.get("err") or "")[:90]))

npass = sum(1 for r in results if r.get("verdict") == "pass")
w("\n=== %d/%d pass ===" % (npass, len(results)))
for r in results:
    if r.get("verdict") != "pass":
        w("  ! %s rc=%s verdict=%s fails=%s" % (r["mode"], r["rc"], r["verdict"],
                                                r.get("fails")))
        w("    raw: " + (r.get("_raw") or "")[:300])
fh.close()
