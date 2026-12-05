# -*- coding: utf-8 -*-
"""比对两份执行签名，给出 gate 判定。"""
import json
import sys

old = json.load(open(sys.argv[1], encoding="utf-8"))
new = json.load(open(sys.argv[2], encoding="utf-8"))

print("old module = %s" % old.get("module"))
print("new module = %s" % new.get("module"))
print()

ok = True
total = 0
for so in sorted(set(old["so"]) | set(new["so"])):
    a = old["so"].get(so) or []
    b = new["so"].get(so) or []
    if len(a) != len(b):
        print("%-20s 函数数不同 old=%d new=%d" % (so, len(a), len(b)))
        ok = False
        continue
    bad = []
    for i, (x, y) in enumerate(zip(a, b)):
        total += 1
        if x != y:
            bad.append((i, x, y))
    print("%-20s %d/%d 一致%s" % (so, len(a) - len(bad), len(a),
                                  "" if not bad else "  <-- FAIL"))
    for i, x, y in bad[:8]:
        print("   [#%d ea=0x%x] old=%s" % (i, x[0], x[1:]))
        print("                new=%s" % (y[1:],))
    ok = ok and not bad

print()
print("GATE 2 = %s  (%d 个函数签名)" % ("PASS" if ok else "FAIL", total))
sys.exit(0 if ok else 1)
