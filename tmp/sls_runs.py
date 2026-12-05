# -*- coding: utf-8 -*-
"""把窗口 dump 里的 endpoint 精确拼出来。

观察（0x7e0ffc00 + 0x200 的 ascii）：
  ...common.............uncs.com...
两个片段之间的点（不可打印字节）说明中间被别的栈内容隔开，
或者 endpoint 分两个缓冲区写（'cn-hangzhou.log.aliy' + 'uncs.com'）。

这里把窗口切成"可打印 run"，再把包含 aliy/uncs/cn-h 的 run 列出，
并打印其精确 vaddr，便于判断它们是否在同一缓冲区的相邻位置。
"""
import json
import os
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
    "checkPlugin":
        "_ZN14licenseManager11checkPluginERKNSt6__ndk112basic_stringIcNS0_11char_"
        "traitsIcEENS0_9allocatorIcEEEE",
}


def runs(raw, base, minlen=5):
    out = []
    cur = bytearray()
    start = 0
    for i, b in enumerate(bytearray(raw)):
        if 32 <= b < 127:
            if not cur:
                start = i
            cur.append(b)
        else:
            if len(cur) >= minlen:
                out.append((base + start, bytes(cur).decode("latin-1")))
            cur.clear()
    if len(cur) >= minlen:
        out.append((base + start, bytes(cur).decode("latin-1")))
    return out


def main():
    path = sys.argv[1]
    which = sys.argv[2] if len(sys.argv) > 2 else "getDefaultWrapper"
    insn = int(sys.argv[3]) if len(sys.argv) > 3 else 800000
    spec = sys.argv[4] if len(sys.argv) > 4 else "0x7e0ffb00:0x600"
    nm = SYMS.get(which, which)
    e = Elf(path)
    a = e.syms.get(nm)
    if not a:
        print(json.dumps({"sym": which, "skip": "missing"}))
        return
    r = emulate(e, a, [], insn, dumps=[spec], max_writes=1)
    out = {"sym": which, "run": r.get("run"), "insn": r.get("insn"),
           "strings": (r.get("strings") or [])[:10], "runs": []}
    for d in (r.get("dumps") or []):
        if "hex" not in d:
            out["err"] = d
            continue
        raw = bytes(bytearray.fromhex(d["hex"]))
        base = int(d["addr"], 16)
        for va, s in runs(raw, base, 5):
            out["runs"].append({"at": hex(va), "s": s})
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
