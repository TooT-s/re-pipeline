# -*- coding: utf-8 -*-
import sys, io, json
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import importlib
import recli, cli_backends as C
importlib.reload(recli); importlib.reload(C)

print("=== ① _compare ge 边界 (含反驳指出的自由文本) ===")
CASES = [
    (1, ">=1", True), (1, 1, True), (0, "0", True), (-1, ">=0", False),
    (1, ">0", True), (1, ">=abc", False), (None, ">=1", False), ("", ">=1", False),
    # 反驳审计 agent-23 的实测反例:
    (812, ">=1 rules loaded", True),
    (0,  ">=1 rules loaded", False),
    (5,  ">= 3 items", True),
    (2,  ">=3 items", False),
]
bad = 0
for obs, exp, want in CASES:
    got = recli._compare(obs, exp, "ge")
    ok = got == want
    bad += 0 if ok else 1
    print("  %-5r %-18r -> %-5s want %-5s %s" % (obs, exp, got, want, "OK" if ok else "** FAIL **"))
print("  ge 用例 %d/%d 通过" % (len(CASES)-bad, len(CASES)))

print()
print("=== ② selfcheck 全量九后端 ===")
sc = C.selfcheck()
allc = True
for n, e in sorted(sc.items()):
    c = e.get("consistent")
    allc = allc and c is True
    mi = e.get("missing_in_driver"); ex = e.get("extra_in_driver")
    print("  %-13s consistent=%-5s miss=%s extra=%s flags_miss=%s" % (n, c, mi, ex, e["flags_missing_in_driver"]))
print("  九后端全一致:", allc)

print()
print("=== ③ 零证据不得报一致（合成回归）===")
src = "VERBS = ('a', 'b')\n"
print("  正常解析:", C._driver_verbs(src))
print("  无 VERBS:", C._driver_verbs("x = 1\n"))
print("  动态构造:", C._driver_verbs("VERBS = list('ab')\n"))
