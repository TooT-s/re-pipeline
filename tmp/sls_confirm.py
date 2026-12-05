# -*- coding: utf-8 -*-
"""最终确认：把拼接缓冲区的字节拼成完整 endpoint。

已实测对齐（getDefaultWrapper, 800000 条指令）：
  0x7e0ffc80 n=8  1c 00 00 00 'c' 'n' '-' 'h'      <- 0x1c = 28 = 长度
  0x7e0ffc88 n=8  'a' 'n' 'g' 'z' 'h' 'o' 'u' '.'
  0x7e0ffc90 n=8  'l' 'o' 'g' '.' 'a' 'l' 'i' 'y'
  0x7e0ffc98 n=8  'u' 'n' 'c' 's' '.' 'c' 'o' 'm'
=> 0x7e0ffc84 起 28 字节 = cn-hangzhou.log.aliyuncs.com
本脚本把 uncs 也加进 needle，验证 0x7e0ffc98 确实被写过。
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
}

WANT = (b"cn-h", b"angzhou", b"log.aliy", b"uncs", b"aliyuncs")

BASE = 0x7E0FFC80
STRLEN = 28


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

    # 只取落在 [BASE-16, BASE+128) 的写，按地址铺图（后写覆盖先写）
    mem = {}
    for w in writes:
        try:
            ad = int(w["a"], 16)
        except Exception:
            continue
        if not (BASE - 16 <= ad < BASE + 128):
            continue
        if not w.get("hex"):
            continue
        try:
            raw = bytes(bytearray.fromhex(w["hex"]))
        except Exception:
            continue
        for i, b in enumerate(bytearray(raw)):
            mem[ad + i] = b

    s = ""
    for i in range(STRLEN):
        s += chr(mem.get(BASE + 4 + i, 0x2E))
    out = {
        "sym": which, "run": r.get("run"), "insn": r.get("insn"),
        "writes_total": len(writes),
        "len_prefix": hex(mem.get(BASE, 0)),
        "recovered": s,
        "matches_len_prefix": (mem.get(BASE, 0) == STRLEN),
        "strings": (r.get("strings") or [])[:10],
        "win_hex": "".join("%02x" % mem.get(BASE + i, 0) for i in range(40)),
    }
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
