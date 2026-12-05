# -*- coding: utf-8 -*-
"""从写记录里直接定位 endpoint 所在的地址，再按地址窗口连读。

事实：emulate() 的 res["strings"] 有 'angzhou.' / 'cn-h' / 'log.aliy'
三片，但 dump 栈（0x7E000000）与 scratch（0x12000000）都搜不到 ——
说明这些写落在堆（0x30000000）或其它 autopage 补出来的页上。
所以先看 writes 里的字符串落在哪个地址，再按那个地址做窗口读取。
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf, emulate  # noqa: E402

SYMS = {
    "getDefaultWrapper":
        "_ZN14licenseManager17getDefaultWrapperEPNSt6__ndk112basic_stringIcNS0"
        "_11char_traitsIcEENS0_9allocatorIcEEEE",
    "init": "_ZN14licenseManager4initEv",
    "printBusinessInfo": "_ZN14licenseManager17printBusinessInfoEi",
}

WANT = (b"cn-h", b"angzhou", b"log.aliy", b"aliy", b"logstores")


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
    r = emulate(e, a, [], insn, max_writes=500000)
    writes = r.get("writes") or []
    hits = []
    for w in writes:
        h = w.get("hex") or ""
        if not h:
            continue
        try:
            raw = bytes(bytearray.fromhex(h))
        except Exception:
            continue
        for nd in WANT:
            if nd in raw.lower():
                i = raw.lower().find(nd)
                hits.append({"at": w["a"], "n": w["n"],
                             "needle": nd.decode(),
                             "win": raw.decode("latin-1"),
                             "off": i})
                break
    print(json.dumps({"sym": which, "addr": hex(a), "run": r.get("run"),
                      "insn": r.get("insn"),
                      "writes": len(writes),
                      "strings": (r.get("strings") or [])[:20],
                      "hits": hits[:40]}, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
