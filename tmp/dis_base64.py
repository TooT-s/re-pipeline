# -*- coding: utf-8 -*-
"""看 base64enc 两个重载的真实代码，判断到底走 sret 还是指针返回。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import Elf, Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

NAMES = [
    "_ZN11CicadaUtils9base64encEPKci",
    "_ZN11CicadaUtils9base64encERKNSt6__ndk112basic_stringIcNS0_11char_"
    "traitsIcEENS0_9allocatorIcEEEE",
    "_ZN11CicadaUtils9hmac_sha1EPPhPKhjS3_j",
]

path = sys.argv[1] if len(sys.argv) > 1 else \
    r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
e = Elf(path)
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

for nm in NAMES:
    a = e.syms.get(nm)
    if not a:
        print("MISS", nm)
        continue
    print("=== %s  @%s" % (nm[:80], hex(a)))
    blob = e.read_at(a, 0x140)
    n = 0
    for i in md.disasm(blob, a):
        print("   %x  %-9s %s" % (i.address, i.mnemonic, i.op_str))
        n += 1
        if n >= 46:
            break
    print()
