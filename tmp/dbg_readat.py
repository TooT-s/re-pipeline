# -*- coding: utf-8 -*-
"""调试 read_at 与 capstone 反汇编在 0x14fa9c 上的行为。"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as U  # noqa: E402

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"


def main():
    e = U.Elf(SO)
    print("has read_at:", hasattr(e, "read_at"))
    print("segs:", [(hex(b), hex(s), f, len(d) if d else 0)
                    for b, s, f, d in e.segs][:8])
    for spec in ("read_at", "read_mem", "read_vaddr", "read"):
        fn = getattr(e, spec, None)
        if fn is None:
            continue
        try:
            b = fn(0x14FA9C, 64)
            print("  %s -> %d bytes: %s" % (spec, len(b), b[:16].hex()))
        except Exception as ex:
            print("  %s -> ERR %s" % (spec, ex))
    # 直接扫 segs 找 vaddr 0x14fa9c 落在哪段
    for b, s, f, d in e.segs:
        if d and b <= 0x14FA9C < b + s:
            off = 0x14FA9C - b
            print("  in seg base=%s flags=%d off=0x%x" % (hex(b), f, off))
            print("  bytes:", d[off:off + 32].hex())
    md = U.Cs(U.CS_ARCH_ARM64, U.CS_MODE_ARM)
    for b, s, f, d in e.segs:
        if d and b <= 0x14FA9C < b + s:
            off = 0x14FA9C - b
            ins = list(md.disasm(d[off:off + 256], 0x14FA9C))
            print("  capstone n=", len(ins))
            for ii in ins[:12]:
                print("   %s  %s %s" % (hex(ii.address), ii.mnemonic, ii.op_str))


if __name__ == "__main__":
    main()
