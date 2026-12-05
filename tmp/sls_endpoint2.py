# -*- coding: utf-8 -*-
"""用 emulate(max_writes=200000) 抓 licenseManager 的全部写入，还原 SLS endpoint。

前一版 tmp/sls_allwrites.py 自建 Uc，绕过了 build_uc 的 autopage 保护，
三次全是 FAIL:Invalid memory write + writes=1。正确做法是走 emulate()，
只把 max_writes 调大。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf, emulate  # noqa: E402

NEEDLES = [b"aliy", b"angzhou", b"cn-h", b"logstores", b"putlogs",
           b"aio_sls", b"log-c-lite", b"sdk"]

SYMS = [
    ("getDefaultWrapper",
     "_ZN14licenseManager17getDefaultWrapperEPNSt6__ndk112basic_stringIcNS0"
     "_11char_traitsIcEENS0_9allocatorIcEEEE"),
    ("init", "_ZN14licenseManager4initEv"),
    ("printBusinessInfo", "_ZN14licenseManager17printBusinessInfoEi"),
]


def assemble(writes):
    """把写记录按地址拼成一张稀疏图，返回 (base, bytearray)。

    记录结构是 {"a": "0x...", "n": size, "hex": "..."}（键名是 a，不是 addr）。
    注意：不同区域（栈 0x7E..., scratch 0x12..., heap 0x3...）跨度极大，
    直接拼一张图会撑爆内存，所以按 64KB 页归桶后分别拼。
    """
    if not writes:
        return 0, bytearray()
    page = 1 << 16
    buckets = {}
    for w in writes:
        a = int(w["a"], 16)
        if not w.get("hex"):
            continue
        try:
            b = bytes(bytearray.fromhex(w["hex"]))
        except Exception:
            continue
        buckets.setdefault(a // page, []).append((a, b))
    base = min(a for items in buckets.values() for a, _ in items)
    span = max(a for items in buckets.values() for a, _ in items) + 256 - base
    if span > 32 * 1024 * 1024:
        span = 32 * 1024 * 1024
    blob = bytearray(span)
    for a, b in sorted((x for items in buckets.values() for x in items)):
        off = a - base
        if off < 0 or off + len(b) > span:
            continue
        blob[off:off + len(b)] = b
    return base, blob


def main():
    path = sys.argv[1]
    max_insn = int(sys.argv[2]) if len(sys.argv) > 2 else 400000
    e = Elf(path)
    out = []
    for label, nm in SYMS:
        a = e.syms.get(nm)
        if not a:
            out.append({"sym": label, "skip": "missing"})
            continue
        r = emulate(e, a, [], max_insn, max_writes=300000)
        base, blob = assemble(r.get("writes") or [])
        hits = []
        low = bytes(blob).lower()
        for n in NEEDLES:
            i = low.find(n)
            if i < 0:
                continue
            lo = max(0, i - 80)
            hi = min(len(blob), i + 160)
            txt = "".join(chr(c) if 32 <= c < 127 else "."
                          for c in blob[lo:hi])
            hits.append({"needle": n.decode(), "at": hex(base + i),
                         "ctx": txt})
        out.append({"sym": label, "addr": hex(a), "run": r.get("run"),
                    "insn": r.get("insn"),
                    "write_count": r.get("write_count"),
                    "wild_pages": r.get("wild_pages"),
                    "writes_saved": len(r.get("writes") or []),
                    "span": hex(len(blob)), "hits": hits,
                    "strings": (r.get("strings") or [])[:14]})
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
