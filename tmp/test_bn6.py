# -*- coding: utf-8 -*-
"""6 个新 BN 动词的证据信封验证: 退出码 + verdict + 关键断言。"""
import json, subprocess, sys, io

NP = r"C:\Windows\System32\notepad.exe"
CASES = [
    ("defuse",     [NP, "memset", "--all"],                       0),
    ("refs-from",  [NP, "0x1400029dc"],                           0),
    ("tags",       [NP, "--action", "list"],                      0),
    ("tags",       [NP, "--action", "at", "--address", "0x140001008"], 0),
    ("tags",       [NP, "--action", "add", "--address", "0x140001008",
                    "--name", "hi"],                              0),
    ("metadata",   [NP, "--action", "store", "--name", "k", "--text", "v"], 0),
    ("metadata",   [NP, "--action", "query", "--name", "nope_xyz"], 0),
    ("cfg",        [NP, "0x140013154"],                           0),
    ("expr",       [NP, "0x140001000+0x10"],                      0),
]
rows = []
for mode, rest, want in CASES:
    cmd = [r"D:\python.exe", "ops/bn-batch.py", mode] + rest + ["--envelope"]
    r = subprocess.run(cmd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    rec = {"mode": mode, "args": rest[-2:] if len(rest) > 2 else rest,
           "rc": r.returncode, "want": want}
    try:
        d = json.loads(r.stdout)
        rec["verdict"] = d.get("verdict")
        rec["asserts"] = len(d.get("assertions") or [])
        rec["fail_claims"] = [a.get("claim") for a in (d.get("assertions") or [])
                              if a.get("verdict") == "fail"][:4]
        rec["modes"] = sorted(set(a.get("mode") for a in
                                  (d.get("assertions") or [])))
    except Exception:
        rec["parse_error"] = r.stdout[:160] + " | " + r.stderr[-160:]
    rec["pass"] = (r.returncode == want)
    rows.append(rec)

io.open(r"tmp\bn6_result.txt", "w", encoding="utf-8").write(
    json.dumps(rows, ensure_ascii=False, indent=1))
npass = sum(1 for r in rows if r.get("pass"))
sys.stdout.write("%d/%d exit-code pass\n" % (npass, len(rows)))
for r in rows:
    sys.stdout.write("%-11s rc=%s want=%s verdict=%-8s asserts=%-2s %s\n" % (
        r["mode"], r["rc"], r["want"], r.get("verdict"), r.get("asserts"),
        ("FAIL:" + ",".join(r["fail_claims"])) if r.get("fail_claims")
        else r.get("parse_error", "")))
