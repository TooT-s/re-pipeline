import json, os, subprocess

PY = r"D:\python.exe"
BN = r"C:\Users\20484\Documents\Default Project\ops\bn-batch.py"
NP = r"C:\Windows\System32\notepad.exe"
ENV = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
ENV["MSYS2_ARG_CONV_EXCL"] = "*"

CASES = [
    # (verb, target, extra, label)
    ("comment",  "", ["--filter", '{"op":"set","ea":"0x140001000","text":"__bncli__"}'], "comment set"),
    ("comment",  "", ["--filter", '{"op":"list"}', "--limit", "3"], "comment list"),
    ("symbol",   "", ["--filter", '{"op":"define","ea":"0x140001000","name":"__bnsym__"}'], "symbol define"),
    ("symbol",   "", ["--filter", '{"op":"list"}', "--limit", "3"], "symbol list"),
    ("type-edit","", ["--filter", '{"op":"define","name":"__bnstruct__","decl":"struct __bnstruct__ { int a; }"}'], "type define"),
    ("type-edit","", ["--filter", '{"op":"list"}', "--limit", "3"], "type list"),
    ("variable", "memset", ["--filter", '{"op":"list"}', "--limit", "2"], "variable list"),
    ("section",  "", ["--filter", '{"op":"list"}', "--limit", "3"], "section list"),
    ("section",  "", ["--filter", '{"op":"segments"}', "--limit", "3"], "section segments"),
    ("data-edit","", ["--filter", '{"op":"list"}', "--limit", "2"], "data-edit list"),
    ("relocs",   "", ["--limit", "3"], "relocs"),
    ("segments", "", ["--limit", "3"], "segments"),
    ("sections", "", ["--limit", "3"], "sections"),
    ("mem-read", "0x140001000", ["--limit", "16"], "mem-read"),
    ("stack-layout", "memset", [], "stack-layout"),
    ("complexity", "memset", [], "complexity"),
    ("calling-conv", "", ["--filter", '{"op":"list"}'], "calling-conv list"),
    ("prototype", "memset", [], "prototype"),
    ("project",  "", ["--filter", '{"op":"list"}'], "project list"),
]

summary = []
for verb, target, extra, label in CASES:
    cmd = [PY, BN, verb, NP]
    if target:
        cmd.append(target)
    cmd += extra + ["--envelope"]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env=ENV, timeout=600)
    try:
        d = json.loads(p.stdout)
    except Exception:
        summary.append((label, "PARSE-FAIL", p.returncode, "", ""))
        continue
    asrt = d.get("assertions") or []
    fails = [a for a in asrt if a.get("verdict") == "fail"]
    # 逐条打印
    print("=" * 70)
    print("%-20s rc=%s verdict=%s assertions=%d fail=%d"
          % (label, p.returncode, d.get("verdict"), len(asrt), len(fails)))
    for a in asrt:
        mark = "OK " if a.get("verdict") == "pass" else (
            "?? " if a.get("verdict") == "unknown" else "XX ")
        print("   %s %-34s obs=%s" % (mark, str(a.get("claim"))[:34],
                                      str(a.get("observed"))[:50]))
    summary.append((label, d.get("verdict"), p.returncode,
                    len(asrt), len(fails)))

print("\n" + "=" * 70)
print("SUMMARY")
bad = 0
for label, v, rc, n, f in summary:
    flag = "  " if v == "pass" else "!!"
    if v != "pass":
        bad += 1
    print("%s %-20s verdict=%-8s asserts=%-3s fails=%s" % (flag, label, v, n, f))
print("\nnon-pass: %d / %d" % (bad, len(summary)))
