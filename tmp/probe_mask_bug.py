# -*- coding: utf-8 -*-
"""定位掩码错误：把不一致的指令逐条打出来。"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

BASE = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a")


def show(so, addrs, span=64):
    e = L.Elf(so)
    for a in addrs:
        blob = e.read_at(a, span)
        print("=== 0x%x ===" % a)
        for ii in Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(blob, a):
            w = int.from_bytes(blob[ii.address - a: ii.address - a + 4], "little")
            print("   0x%x  %08x  %-8s %s" % (ii.address, w, ii.mnemonic, ii.op_str))


show(os.path.join(BASE, "libflutter.so"), [0x582acc, 0x583418, 0x584564])
show(os.path.join(BASE, "libSmartPlayer.so"), [0x20a168, 0x215d34])
