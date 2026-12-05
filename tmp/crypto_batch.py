# -*- coding: utf-8 -*-
"""对一批 .so 跑 crypto_const_scan，汇总「哪个库有哪套密码学实现」。

只输出汇总表，明细进 JSON，避免刷屏。
"""
import io
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import crypto_const_scan as CCS  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

MAX_INS = int(os.environ.get("CRYPT_MAX_INS", "300"))

targets = [l.strip() for l in io.open(sys.argv[1], encoding="utf-8")
           if l.strip() and not l.startswith("#")]

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True

rows = []
out = []
for p in targets:
    if not os.path.isfile(p):
        rows.append((os.path.basename(p), "MISSING", 0, ""))
        continue
    try:
        r = CCS.scan_one(p, MAX_INS, md)
    except Exception as ex:
        rows.append((os.path.basename(p), "ERR", 0, str(ex)[:40]))
        continue
    out.append(r)
    if r.get("skip") or r.get("error"):
        rows.append((os.path.basename(p), "SKIP", 0, (r.get("skip") or r.get("error"))[:40]))
        continue
    hits = r.get("hits") or []
    kinds = sorted(set(h["const"] for h in hits))
    rows.append((os.path.basename(p), ",".join(kinds) or "-", len(hits),
                 "%d sym / %d eh" % (r.get("sym", 0), r.get("eh", 0))))

w = max(len(x[0]) for x in rows) + 2
print("%-*s %-42s %5s  %s" % (w, "library", "crypto constants referenced", "hits", "funcs"))
print("-" * (w + 70))
for a, b, c, d in rows:
    print("%-*s %-42s %5d  %s" % (w, a, b, c, d))

io.open(r"tmp\crypto_const_all.json", "w", encoding="utf-8").write(
    json.dumps(out, ensure_ascii=False, indent=1))
print("\n[done] detail -> tmp\\crypto_const_all.json (%d libs)" % len(out))
