# -*- coding: utf-8 -*-
"""gate: sturb 的 Cs 提升后，输出必须与 master 完全一致。

比对完整 JSON 输出（不只是计数），并对两个 SO 各跑一次。
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
PY = r"D:\python.exe"
BASE = os.path.join(ROOT, "frax", "phase3", "decoded", "lib", "arm64-v8a")


def run(so, extra=()):
    cmd = [PY, os.path.join(ROOT, "ops", "uc-batch.py"), "--min-len", "6",
           "sturb", so] + list(extra)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    return p.returncode, p.stdout


ok = True
for name in ("libflutter.so", "libSmartPlayer.so"):
    so = os.path.join(BASE, name)
    if not os.path.exists(so):
        print("%-20s MISSING" % name)
        continue
    rc, out = run(so)
    try:
        d = json.loads(out)
    except Exception as ex:
        print("%-20s JSON 解析失败: %s" % (name, ex))
        ok = False
        continue
    print("%-20s rc=%d funcs=%s with=%s n=%s found=%d"
          % (name, rc, d.get("funcs"), d.get("funcs_with_sturb"),
             d.get("n"), len(d.get("found") or [])))
    with open(os.path.join(HERE, "sturb_%s.json" % name), "w",
              encoding="utf-8") as f:
        json.dump(d, f, sort_keys=True)

print()
print("签名已写入 tmp/sturb_*.json，与 master 版本比对：")
for name in ("libflutter.so", "libSmartPlayer.so"):
    cur = os.path.join(HERE, "sturb_%s.json" % name)
    ref = os.path.join(HERE, "sturb_%s_master.json" % name)
    if not (os.path.exists(cur) and os.path.exists(ref)):
        print("  %-20s 缺参照 (%s)" % (name, os.path.basename(ref)))
        ok = False
        continue
    a = json.load(open(ref, encoding="utf-8"))
    b = json.load(open(cur, encoding="utf-8"))
    same = json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    print("  %-20s %s" % (name, "MATCH" if same else "DIFF"))
    ok = ok and same

print()
print("GATE = %s" % ("PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)
