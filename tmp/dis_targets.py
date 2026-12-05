# -*- coding: utf-8 -*-
"""查 base64enc / hmac_sha1 内部调用的目标到底是什么（PLT 桩 or 真实现）。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import Elf, Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

TARGETS = [0xca550, 0xca9b0, 0xdb8f4, 0xcc960, 0xc9920,
           0xc7eb0, 0xcca50, 0xc8b70, 0xcb7d0, 0xcb4b0, 0xcd940]

path = sys.argv[1] if len(sys.argv) > 1 else \
    r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
e = Elf(path)
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

# 先看有没有 .plt 段信息
secs = {}
for s in e.elf.iter_sections():
    secs[s.name] = (s.header.sh_addr, s.header.sh_size,
                    s.header.sh_flags, s.header.sh_type)

print("sections:", ", ".join(
    "%s@%x+%x" % (k, v[0], v[1]) for k, v in secs.items()
    if k in (".plt", ".text", ".got", ".got.plt", ".rela.plt", ".data")))

print()
for t in TARGETS:
    blob = e.read_at(t, 20)
    ins = []
    n = 0
    for i in md.disasm(blob, t):
        ins.append("%s %s" % (i.mnemonic, i.op_str))
        n += 1
        if n >= 4:
            break
    # 归位到哪个段
    where = "?"
    for k, v in secs.items():
        if v[0] <= t < v[0] + v[1]:
            where = k
            break
    print("0x%-7x [%-10s] %s" % (t, where, " ; ".join(ins)))
