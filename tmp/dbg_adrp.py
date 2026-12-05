# -*- coding: utf-8 -*-
"""诊断 crypto_const_scan 的 adrp 配对为何 0 命中。"""
import io
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_MEM  # noqa: E402

path = sys.argv[1] if len(sys.argv) > 1 else \
    r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"

e = Elf(path)
print("machine", e.machine, "readable", e.readable())
print("PT_LOAD segs:", [(hex(v), hex(sz), fl) for v, sz, fl, _ in e.segs])

text = [(v, b) for v, sz, fl, b in e.segs if fl & 1]
print("exec segs:", [(hex(v), len(b)) for v, b in text])

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True

total = 0
adrp_cnt = 0
pair_ok = 0
sample = []
for va, b in text:
    insns = list(md.disasm(b, va))
    total += len(insns)
    for i in range(len(insns) - 1):
        a = insns[i]
        if a.mnemonic != "adrp":
            continue
        adrp_cnt += 1
        nb = insns[i + 1]
        if nb.mnemonic not in ("add", "ldr"):
            continue
        pair_ok += 1
        if len(sample) < 12:
            rd = a.reg_name(a.operands[0].reg)
            page = a.operands[1].imm
            if nb.mnemonic == "add" and len(nb.operands) >= 3:
                tgt = page + nb.operands[2].imm
            else:
                mem = nb.operands[1]
                tgt = page + (mem.disp if mem.type == ARM64_OP_MEM else 0)
            sample.append((hex(a.address), rd, hex(page), nb.mnemonic, hex(tgt)))

print("insns", total, "adrp", adrp_cnt, "adrp+add/ldr", pair_ok)
for s in sample:
    print("  ", s)
