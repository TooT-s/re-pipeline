# -*- coding: utf-8 -*-
"""跑完后 dump 整块栈，用正则把被拆散/被覆盖的 endpoint 拼回来。

上一版按"地址升序连读"得到 `cn-\x00angzhou.log.aliyu` —— 中间少了个 h，
说明 `cn-h` 与 `angzhou` 是分两次写到不同地址的，且有一次写被别的写覆盖。
正则扫整块栈能直接给出所有候选区间，不依赖写入时序或连续性。
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import (Elf, emulate, STACK_BASE, STACK_SIZE,  # noqa: E402
                          SCRATCH)

SYMS = {
    "getDefaultWrapper":
        "_ZN14licenseManager17getDefaultWrapperEPNSt6__ndk112basic_stringIcNS0"
        "_11char_traitsIcEENS0_9allocatorIcEEEE",
    "init": "_ZN14licenseManager4initEv",
    "printBusinessInfo": "_ZN14licenseManager17printBusinessInfoEi",
    "checkPlugin":
        "_ZN14licenseManager11checkPluginERKNSt6__ndk112basic_stringIcNS0_11char_"
        "traitsIcEENS0_9allocatorIcEEEE",
}

PATS = [
    re.compile(rb"[a-z0-9][a-z0-9.\-]{2,60}\.aliy[a-z0-9.\-]{0,30}"),
    re.compile(rb"cn-[a-z]{2,12}"),
    re.compile(rb"log\.aliyu[a-z.]*"),
    re.compile(rb"aliyuncs\.com"),
    re.compile(rb"[a-z0-9\-]{2,40}\.(?:cn-hangzhou|ap-southeast-1)[a-z0-9.\-]*"),
]


def main():
    path = sys.argv[1]
    which = sys.argv[2] if len(sys.argv) > 2 else "getDefaultWrapper"
    insn = int(sys.argv[3]) if len(sys.argv) > 3 else 800000
    nm = SYMS.get(which, which)
    e = Elf(path)
    a = e.syms.get(nm)
    if not a:
        print(json.dumps({"sym": which, "skip": "missing"}))
        return
    dumps = ["%d:%d" % (STACK_BASE, STACK_SIZE),
             "%d:%d" % (SCRATCH, 0x80000)]
    r = emulate(e, a, [], insn, dumps=dumps, max_writes=2000)
    out = {"sym": which, "addr": hex(a), "run": r.get("run"),
           "insn": r.get("insn"), "wild": r.get("wild_pages"),
           "hits": [], "strings": (r.get("strings") or [])[:20]}
    for d in (r.get("dumps") or []):
        if "hex" not in d:
            out["hits"].append({"err": d})
            continue
        raw = bytes(bytearray.fromhex(d["hex"]))
        base = int(d["addr"], 16)
        for p in PATS:
            for m in p.finditer(raw):
                lo = max(0, m.start() - 24)
                hi = min(len(raw), m.end() + 24)
                ctx = "".join(chr(c) if 32 <= c < 127 else "."
                              for c in raw[lo:hi])
                out["hits"].append({"at": hex(base + m.start()),
                                    "hit": m.group().decode("latin-1"),
                                    "ctx": ctx})
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
