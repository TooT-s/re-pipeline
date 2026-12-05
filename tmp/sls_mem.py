# -*- coding: utf-8 -*-
"""从模拟结束后的内存快照里还原运行时拼接的 SLS endpoint。

事实（2026-12-05 实测）：
  - `cn-h` / `angzhou.` / `log.aliy` 三片能从 licenseManager 的模拟写入里抓到；
  - 但整串在 .rodata 里 grep 0 命中（`aliyuncs` / `log.aliy` / `cn-h` 全 0）；
  - 结论：endpoint 是运行时逐字符/分段写进栈的，属于**反静态扫描**设计。

所以必须跑完再 dump 内存，而不是静态 grep。
"""
import binascii
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf, emulate, STACK_BASE, STACK_SIZE, SCRATCH  # noqa: E402

NEEDLES = ("aliy", "angzhou", "cn-h", "logstores", "sls", "putlogs",
           "project", "logstore", "aio_sls")

SYMS = [
    ("getDefaultWrapper",
     "_ZN14licenseManager17getDefaultWrapperEPNSt6__ndk112basic_stringIcNS0"
     "_11char_traitsIcEENS0_9allocatorIcEEEE"),
    ("init", "_ZN14licenseManager4initEv"),
    ("printBusinessInfo", "_ZN14licenseManager17printBusinessInfoEi"),
    ("checkSdk",
     "_ZN14licenseManager8checkSdkERKNSt6__ndk112basic_stringIcNS0_11char_"
     "traitsIcEENS0_9allocatorIcEEEE"),
    ("checkPlugin",
     "_ZN14licenseManager11checkPluginERKNSt6__ndk112basic_stringIcNS0_11char_"
     "traitsIcEENS0_9allocatorIcEEEE"),
]


def scan(buf, base, tag, hits):
    """在 buf 里找 needle，记录上下文。"""
    low = buf.lower()
    for nd in NEEDLES:
        start = 0
        nb = nd.encode()
        while True:
            i = low.find(nb, start)
            if i < 0:
                break
            start = i + 1
            lo = max(0, i - 60)
            hi = min(len(buf), i + 120)
            txt = "".join(chr(b) if 32 <= b < 127 else "." for b in buf[lo:hi])
            hits.append({"tag": tag, "needle": nd, "at": hex(base + i),
                         "ctx": txt})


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
        dumps = ["%d:%d" % (STACK_BASE, STACK_SIZE),
                 "%d:%d" % (SCRATCH, 0x100000)]
        r = emulate(e, a, [], max_insn, dumps=dumps)
        hits = []
        for d in (r.get("dumps") or []):
            try:
                raw = bytes(bytearray.fromhex(d["hex"]))
                base = int(d["addr"], 16)
            except Exception:
                continue
            scan(raw, base, "mem", hits)
        out.append({"sym": label, "addr": hex(a),
                    "run": r.get("run"), "insn": r.get("insn"),
                    "write_count": r.get("write_count"),
                    "wild_pages": r.get("wild_pages"),
                    "mem_hits": hits[:14],
                    "strings": (r.get("strings") or [])[:12]})
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
