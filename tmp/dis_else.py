# -*- coding: utf-8 -*-
"""看 checkPlugin 的 else 分支（0x14fe00 附近）到底用什么指令写入那 87 字节。"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
LO, HI = 0x14FD00, 0x150058


def main():
    e = Elf(SO)
    blob = e.read_at(LO, HI - LO)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    rows = []
    for ii in md.disasm(blob, LO):
        rows.append("%s  %-8s %s" % (hex(ii.address), ii.mnemonic, ii.op_str))
    print("\n".join(rows))


if __name__ == "__main__":
    main()
