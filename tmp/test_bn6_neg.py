# -*- coding: utf-8 -*-
"""负向对照: 故意传错参数, 判据必须翻红(rc=1)。"""
import json, subprocess, sys, io

NP = r"C:\Windows\System32\notepad.exe"
CASES = [
    ("tags-noreg",     "tags",      [NP, "--action", "add",
                                      "--address", "0x140001008",
                                      "--text", "NoSuchType", "--name", "x"]),
    ("defuse-notgt",   "defuse",    [NP, "this_func_does_not_exist"]),
    ("cfg-notgt",      "cfg",       [NP, "this_func_does_not_exist"]),
    ("refs-noea",      "refs-from", [NP, "notanaddress"]),
    ("expr-bad",       "expr",      [NP, "!!not an expr!!"]),
]
rows = []
for name, mode, rest in CASES:
    cmd = [r"D:\python.exe", "ops/bn-batch.py", mode] + rest + ["--envelope"]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    rec = {"case": name, "rc": r.returncode}
    try:
        d = json.loads(r.stdout)
        rec["verdict"] = d.get("verdict")
        rec["err"] = (d.get("error") or "")[:100]
        rec["fails"] = [a.get("claim") for a in (d.get("assertions") or [])
                        if a.get("verdict") in ("fail", "unknown")][:3]
    except Exception:
        rec["raw"] = r.stdout[:120]
    rec["ok"] = (r.returncode != 0)
    rows.append(rec)
for r in rows:
    sys.stdout.write("%-14s rc=%-2s verdict=%-8s %s %s\n" % (
        r["case"], r["rc"], r.get("verdict"),
        "REJECTED-OK" if r["ok"] else "!!FALSE-PASS",
        (r.get("err") or "") + " " + str(r.get("fails") or "")))
