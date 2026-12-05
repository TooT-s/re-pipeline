# -*- coding: utf-8 -*-
import json, subprocess, sys, io
NP = r"C:\Windows\System32\notepad.exe"
rows = []

def run(label, rest):
    cmd = [r"D:\python.exe", "ops/bn-batch.py", "regval", NP] + rest
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    try:
        d = json.loads(r.stdout)
    except Exception:
        d = {"parse_error": r.stdout[:200] + " | " + r.stderr[-200:]}
    rows.append({"label": label, "rc": r.returncode, "d": d})
    return d

# 1) 单寄存器
d1 = run("single rsp", ["0x140001094", "--address", "0x1400010a2",
                        "--var", "rsp"])
# 2) after 语义
d2 = run("after rax", ["0x140001094", "--address", "0x1400010a2",
                       "--var", "rax", "--all"])
# 3) 无 --var: 全寄存器快照
d3 = run("snapshot", ["0x140001094", "--address", "0x1400010a2"])

for r in rows:
    d = r["d"]
    sys.stdout.write("\n=== %s (rc=%s) ===\n" % (r["label"], r["rc"]))
    if d.get("error"):
        sys.stdout.write("error: %s\n" % d["error"]); continue
    if d.get("value"):
        v = d["value"]
        sys.stdout.write("reg=%s when=%s repr=%s type=%s\n" % (
            d.get("register"), d.get("when"), v.get("repr"),
            v.get("type_name")))
    if d.get("registers"):
        n_res = sum(1 for x in d["registers"] if (x.get("value") or {}).get("repr"))
        sys.stdout.write("regs=%d resolved=%d\n" % (len(d["registers"]), n_res))
        for x in d["registers"][:4]:
            v = x.get("value") or {}
            sys.stdout.write("   %-4s %s (%s)\n" % (x["reg"], v.get("repr"),
                                                    v.get("type_name")))
        for x in d["stack_slots"][:3]:
            v = x.get("value") or {}
            sys.stdout.write("   stk[%s] %s\n" % (x["offset"], v.get("repr")))
io.open(r"tmp\regval_result.txt", "w", encoding="utf-8").write(
    json.dumps(rows, ensure_ascii=False, indent=1, default=str))
