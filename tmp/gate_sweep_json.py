# -*- coding: utf-8 -*-
"""gate 3：sweep/hunt 全量 JSON 逐字节比对（on_code 改动必须有此 gate）。

用法：
  python tmp/gate_sweep_json.py save <out.json>    # 在基线上跑一次存盘
  python tmp/gate_sweep_json.py diff <base.json>   # 在当前代码上跑并比对

覆盖两样本 x 三个 budget，字段含 hist / insn / run / hit_rows /
reloc_stats（internal/relative/extern/stubs）。
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
BASE = os.path.join(ROOT, "frax", "phase3", "decoded", "lib", "arm64-v8a")
PY = sys.executable
UCB = os.path.join(ROOT, "ops", "uc-batch.py")

CASES = [
    ("libSmartPlayer.so", ["--budget", "40", "sweep"]),
    ("libflutter.so", ["--budget", "40", "sweep"]),
    ("libSmartPlayer.so", ["--budget", "120", "sweep"]),
    ("libflutter.so", ["--budget", "120", "sweep"]),
    ("libSmartPlayer.so", ["hunt"]),
    ("libflutter.so", ["hunt"]),
]


def run_case(so, argv):
    p = os.path.join(BASE, so)
    cmd = [PY, UCB] + argv + [p]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       cwd=ROOT)
    if r.returncode != 0:
        return {"__error__": (r.stderr or "")[-300:], "__rc__": r.returncode}
    try:
        return json.loads(r.stdout)
    except Exception as ex:
        return {"__error__": "%s: %s" % (type(ex).__name__, ex),
                "__raw__": (r.stdout or "")[:300]}


def collect():
    out = {}
    for so, argv in CASES:
        key = "%s|%s" % (so, " ".join(argv))
        d = run_case(so, argv)
        # reloc_stats 里的 stubs 是 int 键，JSON 化后变字符串，统一排序便于比对
        rs = d.get("reloc_stats")
        if isinstance(rs, dict) and isinstance(rs.get("stubs"), dict):
            rs["stubs"] = dict(sorted(rs["stubs"].items()))
        out[key] = d
    return out


mode = sys.argv[1] if len(sys.argv) > 1 else "diff"
arg = sys.argv[2] if len(sys.argv) > 2 else None

if mode == "save":
    data = collect()
    with open(arg, "w", encoding="utf-8") as fp:
        json.dump(data, fp, ensure_ascii=False, sort_keys=True)
    print("saved %d cases -> %s" % (len(data), arg))
    sys.exit(0)

with open(arg, encoding="utf-8") as fp:
    base = json.load(fp)
cur = collect()

ok = True
for key in sorted(set(base) | set(cur)):
    b = base.get(key)
    c = cur.get(key)
    if b is None or c is None:
        print("%-46s MISSING" % key)
        ok = False
        continue
    if b == c:
        print("%-46s MATCH" % key)
        continue
    ok = False
    print("%-46s DIFF" % key)
    for f in sorted(set(b) | set(c)):
        if b.get(f) != c.get(f):
            sb = json.dumps(b.get(f), ensure_ascii=False, sort_keys=True)
            sc = json.dumps(c.get(f), ensure_ascii=False, sort_keys=True)
            print("     %-14s base=%s" % (f, sb[:150]))
            print("     %-14s cur =%s" % ("", sc[:150]))
print()
print("GATE 3 = %s" % ("PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)
