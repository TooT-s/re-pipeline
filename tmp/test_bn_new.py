import json, os, subprocess, sys

PY = r"D:\python.exe"
BN = r"C:\Users\20484\Documents\Default Project\ops\bn-batch.py"
NP = r"C:\Windows\System32\notepad.exe"
ENV = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
ENV["MSYS2_ARG_CONV_EXCL"] = "*"

CASES = [
    # (verb, target, extra)
    ("comment",  "0x140001000", ["--filter", '{"op":"set","ea":"0x140001000","text":"__bncli__"}']),
    ("comment",  "0x140001000", ["--filter", '{"op":"get","ea":"0x140001000"}']),
    ("symbol",   "",            ["--filter", '{"op":"list"}', "--limit", "3"]),
    ("type-edit","",            ["--filter", '{"op":"list"}', "--limit", "3"]),
    ("variable", "memset",      ["--filter", '{"op":"list"}', "--limit", "2"]),
    ("section",  "",            ["--filter", '{"op":"list"}', "--limit", "3"]),
    ("section",  "",            ["--filter", '{"op":"segments"}', "--limit", "3"]),
    ("data-edit","",            ["--filter", '{"op":"list"}', "--limit", "2"]),
    ("mem-read", "0x140001000", ["--limit", "16"]),
    ("stack-layout", "memset",  []),
    ("complexity", "memset",    []),
    ("calling-conv", "",        ["--filter", '{"op":"list"}']),
    ("prototype", "memset",     []),
]

for verb, target, extra in CASES:
    cmd = [PY, BN, verb, NP] + ([target] if target else []) + extra
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env=ENV, timeout=300)
    label = "%s %s" % (verb, target or "-")
    try:
        d = json.loads(p.stdout)
    except Exception:
        print("%-26s PARSE-FAIL rc=%s out=%r err=%r"
              % (label, p.returncode, p.stdout[:150], (p.stderr or "")[-150:]))
        continue
    bad = d.get("fatal") or d.get("error")
    ok = d.get("all_ok")
    cnt = d.get("count")
    print("%-26s rc=%s fatal=%s all_ok=%s count=%s"
          % (label, p.returncode, (bad or "-")[:60], ok, cnt))
    if verb in ("comment", "symbol", "type-edit", "variable", "section",
                "data-edit", "calling-conv", "prototype"):
        for r in (d.get("ops") or [])[:2]:
            print("      op=%s ok=%s %s" % (r.get("op"),
                                            "error" not in r,
                                            json.dumps({k: v for k, v in r.items()
                                                        if k in ("read_back_ok", "count",
                                                                 "error", "type_name",
                                                                 "symbols_after", "comment")},
                                                       ensure_ascii=False)[:130]))
    else:
        for k in ("segments", "sections", "variables", "stack_layout", "hex"):
            if k in d:
                v = d[k]
                print("      %s=%s" % (k, str(v)[:120]))
