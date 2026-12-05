# -*- coding: utf-8 -*-
"""Ghidra 29 动词实测 —— 一次进程加载多个动词不现实(每进程 170s), 改为每动词独立调用但直接落盘。"""
import json, os, subprocess, sys, time
PY  = r"C:\Users\20484\tools\re-venv\Scripts\python.exe"
DRV = r"C:\Users\20484\Documents\Default Project\ops\ghidra-batch.py"
BIN = r"C:\Windows\System32\notepad.exe"
LOG = r"C:\Users\20484\Documents\Default Project\tmp\gh_result2.txt"

CASES = [
    ("funcs",       ["--limit", "10"]),
    ("methods",     ["--limit", "10"]),
    ("search",      ["--filter", "^FUN_", "--limit", "5"]),
    ("info",        []),
    ("imports",     []),
    ("exports",     []),
    ("segments",    []),
    ("strings",     ["--limit", "5"]),
    ("data",        ["--limit", "5"]),
    ("namespaces",  ["--limit", "5"]),
    ("classes",     ["--limit", "5"]),
    ("decompile",   ["FUN_140001008"]),
    ("disasm",      ["FUN_140001008", "--limit", "10"]),
    ("xrefs",       ["FUN_140001008"]),
    ("xrefs-from",  ["FUN_140001008"]),
    ("callees",     ["FUN_140001008"]),
    ("func-at",     ["0x140001008"]),
    ("mem-read",    ["0x140001008", "--length", "16"]),
    ("comment",     ["FUN_140001008", "--text", "__t__", "--comment-kind", "eol"]),
    ("rename",      ["FUN_140001008", "--name", "__t_fn__"]),
    ("bookmark",    ["FUN_140001008", "--text", "__t_bm__", "--category", "__t__"]),
    ("batch",       ["--filter", "^FUN_1400010", "--limit", "3"]),
]

fh = open(LOG, "w", encoding="utf-8")
res = []
for mode, extra in CASES:
    t0 = time.time()
    cmd = [PY, DRV, mode, BIN] + extra + ["--envelope"]
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", env=env, timeout=1200)
        rc, out, err = p.returncode, (p.stdout or "").strip(), (p.stderr or "")
    except subprocess.TimeoutExpired:
        rc, out, err = -1, "", "TIMEOUT"
    dt = time.time() - t0
    line = None
    try:
        e = json.loads(out)
        a = e.get("assertions") or []
        fails = [x.get("claim") for x in a if x.get("verdict") == "fail"][:2]
        line = "%-12s rc=%-3s %-9s n=%-2s %6.1fs %s" % (
            mode, rc, e.get("verdict"), len(a), dt, "; ".join(fails)[:100])
    except Exception:
        line = "%-12s rc=%-3s PARSE_FAIL %6.1fs err=%s" % (mode, rc, dt, err[-140:].replace("\n", " "))
    fh.write(line + "\n"); fh.flush()
    res.append((mode, rc))
fh.write("\ndone %d\n" % len(res))
fh.close()
