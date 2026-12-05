# -*- coding: utf-8 -*-
"""ops/ida-lib.py 全动词回归 —— 一次跑完 27 个动词并汇总 verdict。

用法: D:\python.exe tmp/regress_idalib.py
输出: 每个动词一行 verdict + 失败断言; 退出码非 0 表示有 fail。
"""
import io
import json
import os
import subprocess
import sys

PY = r"D:\python.exe"
DRV = r"ops\ida-lib.py"
SAMPLE = r"bn_extract\plugins\windbg-installer.exe"

# (verb, target, extra_args)
CASES = [
    ("info", "", []),
    ("funcs", "", ["--limit", "3"]),
    ("funcs", "0x140001000", []),
    ("funcs", "sub_140001000", []),
    ("disasm", "0x140001000", ["--count", "5"]),
    ("insns", "", ["--limit", "2"]),
    ("operands", "0x140001000", []),
    ("names", "", ["--limit", "3"]),
    ("names", "0x140001000", []),
    ("names", "nullsub_3", []),
    ("demangle", "0x140001000", []),
    ("strings", "", ["--limit", "3"]),
    ("types", "", ["--limit", "3"]),
    ("types", "_GUID", []),
    ("xrefs", "0x140001000", ["--limit", "3"]),
    ("xrefs", "0x140001000", ["--direction", "from"]),
    ("comments", "", ["--limit", "3"]),
    ("entries", "", []),
    ("imports", "", ["--limit", "3"]),
    ("segments", "", []),
    ("bytes", "0x140001000", ["--length", "16"]),
    ("bytes", "0x140001000", ["--text", "This program"]),
    ("heads", "", ["--limit", "3"]),
    ("flowchart", "0x140001000", ["--limit", "5"]),
    ("decompile", "0x140001000", []),
    ("microcode", "0x140001000", []),
    # 写动词
    ("rename", "0x140001000", ["--new-name", "regress_fn"]),
    ("set-comment", "0x140001000", ["--text", "regress comment"]),
    ("set-type", "0x140001000", ["--sig", "int __fastcall regress_fn(int a)"]),
    ("patch", "0x140001000", ["--bytes", "9090"]),
    ("patch", "0x140001000", ["--bytes", "9090", "--apply"]),
    ("create-func", "0x140001000", []),
    ("del-func", "0x140001000", []),
    ("del-func", "0x140001000", ["--apply"]),
    # 逃生舱
    ("script", r"tmp\user_probe.py", []),
]

env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
rows, nfail = [], 0
for verb, target, extra in CASES:
    argv = [PY, DRV, verb, SAMPLE]
    if target:
        argv.append(target)
    argv += extra + ["--envelope"]
    p = subprocess.run(argv, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env=env, timeout=900)
    label = "%s %s" % (verb, " ".join(extra)) if extra else verb
    try:
        d = json.loads(p.stdout)
    except Exception:
        rows.append((label, "PARSE_FAIL", "rc=%s" % p.returncode))
        nfail += 1
        continue
    bad = [a for a in d.get("assertions", []) if a["verdict"] != "pass"]
    v = d.get("verdict")
    if v == "fail":
        nfail += 1
    detail = "; ".join("%s:%s" % (a["verdict"], a["claim"]) for a in bad)[:90]
    rows.append((label, v, detail))

print("%-40s %-9s %s" % ("CASE", "VERDICT", "NON-PASS"))
print("-" * 92)
for label, v, detail in rows:
    print("%-40s %-9s %s" % (label[:40], v, detail))

npass = sum(1 for _, v, _ in rows if v == "pass")
npart = sum(1 for _, v, _ in rows if v == "partial")
print("-" * 92)
print("total=%d pass=%d partial=%d fail=%d" % (len(rows), npass, npart, nfail))
sys.exit(1 if nfail else 0)
