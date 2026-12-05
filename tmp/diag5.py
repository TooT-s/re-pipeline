import json, os, subprocess

PY = r"D:\python.exe"
BN = r"C:\Users\20484\Documents\Default Project\ops\bn-batch.py"
NP = r"C:\Windows\System32\notepad.exe"
ENV = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
ENV["MSYS2_ARG_CONV_EXCL"] = "*"

CASES = [
    ("comment",  "", ["--filter", '{"op":"list"}', "--limit", "3"]),
    ("symbol",   "", ["--filter", '{"op":"define","ea":"0x140001000","name":"__bnsym__"}']),
    ("complexity", "memset", []),
    ("prototype", "memset", []),
    ("project",  "", ["--filter", '{"op":"list"}']),
]

for verb, target, extra in CASES:
    cmd = [PY, BN, verb, NP] + ([target] if target else []) + extra + ["--envelope"]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env=ENV, timeout=600)
    print("=" * 70)
    print("%s %s  rc=%s" % (verb, target or "-", p.returncode))
    try:
        d = json.loads(p.stdout)
    except Exception:
        print("  PARSE-FAIL stdout=%r" % p.stdout[:300])
        print("  stderr=%r" % (p.stderr or "")[-400:])
        continue
    print("  verdict=%s" % d.get("verdict"))
    for a in (d.get("assertions") or []):
        print("   %s %-30s obs=%s" % (a.get("verdict"), str(a.get("claim"))[:30],
                                      str(a.get("observed"))[:70]))
    pl = d.get("payload") or {}
    print("  payload keys=%s" % list(pl.keys())[:12])
    for k in ("error", "fatal", "ops", "count", "cyclomatic"):
        if k in pl:
            print("  %s=%s" % (k, str(pl[k])[:260]))
    if p.returncode != 0 and not (pl.get("error") or pl.get("fatal")):
        print("  stderr=%r" % (p.stderr or "")[-500:])
