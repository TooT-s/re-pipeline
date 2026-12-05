# -*- coding: utf-8 -*-
"""列出 .dynsym 里所有 licenseManager / KeyManager / SLS 相关符号及地址，便于 IDA 精确定位。"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
PATS = ("licenseManager", "KeyManager", "saaSSLS", "SLS", "LogProducer",
        "log_producer", "Sts", "AuthInfo")


def main():
    e = Elf(SO)
    rows = []
    for nm, va in e.syms.items():
        if any(p in nm for p in PATS):
            rows.append({"addr": va, "name": nm})
    rows.sort(key=lambda r: r["addr"])
    out = {"n": len(rows), "rows": rows}
    p = os.path.join(HERE, "dm_syms.json")
    import io
    io.open(p, "w", encoding="utf-8", newline="\n").write(
        json.dumps(out, ensure_ascii=False, indent=1))
    print(json.dumps({"n": len(rows), "file": p}, ensure_ascii=False))
    for r in rows[:60]:
        print("  %#010x %s" % (r["addr"], r["name"]))


if __name__ == "__main__":
    main()
