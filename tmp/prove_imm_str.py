# -*- coding: utf-8 -*-
"""验证：ROT-5 密文以 movz/movk 立即数存在于指令流，而非 .rodata。

证据链：
  IDA 对 checkPlugin(0x14fa9c) 的反编译给出
      qmemcpy(v29, "Uqjfxj%uwt{nij%...", sizeof(v29));
      strcpy(v31, "m4fuxfwf2{nijt2xip4zxjw2...");
      while (v18 != 142) v29[v18++] -= 5;
  但在整个样本集里搜 b"Uqjfxj" 是 0 命中。
=> 密文不是字节数组，而是被编译器展开成 movz/movk 立即数序列。

本脚本用 capstone 反汇编 0x14fa9c 起 200 条指令，
把 movz/movk 的立即数按目标寄存器与位移拼成 32 位字，
再按内存序还原成字节流，检查是否复现密文。
"""
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
START = 0x14FA9C
N = 320


def main():
    e = Elf(SO)
    blob = e.read_at(START, N * 4)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    regs = {}
    order = []
    movs = []
    for ii in md.disasm(blob, START):
        m = ii.mnemonic
        if m in ("movz", "movk", "movn"):
            ops = ii.op_str.split(",")
            rd = ops[0].strip()
            try:
                imm = int(ops[1].strip().lstrip("#"), 0)
            except Exception:
                continue
            sh = 0
            for o in ops[2:]:
                o = o.strip()
                if o.startswith("lsl"):
                    try:
                        sh = int(o.split("#")[1], 0)
                    except Exception:
                        sh = 0
            key = (rd, ii.address)
            regs.setdefault(rd, 0)
            mask = ~(0xFFFF << sh) & 0xFFFFFFFF
            if m == "movz":
                regs[rd] = (regs[rd] & mask) | ((imm & 0xFFFF) << sh)
            elif m == "movk":
                regs[rd] = (regs[rd] & mask) | ((imm & 0xFFFF) << sh)
            elif m == "movn":
                regs[rd] = (~((imm & 0xFFFF) << sh)) & 0xFFFFFFFF
            movs.append({"ea": hex(ii.address), "asm": "%s %s" % (m, ii.op_str),
                         "rd": rd, "val": regs[rd]})
    # 找连续的 str 序列以便按写入顺序拼字节
    strs = []
    regs2 = dict(regs)
    for ii in md.disasm(blob, START):
        if ii.mnemonic in ("movz", "movk", "movn"):
            ops = ii.op_str.split(",")
            rd = ops[0].strip()
            try:
                imm = int(ops[1].strip().lstrip("#"), 0)
            except Exception:
                continue
            sh = 0
            for o in ops[2:]:
                o = o.strip()
                if o.startswith("lsl"):
                    try:
                        sh = int(o.split("#")[1], 0)
                    except Exception:
                        sh = 0
            mask = ~(0xFFFF << sh) & 0xFFFFFFFF
            prev = regs2.get(rd, 0)
            regs2[rd] = (prev & mask) | ((imm & 0xFFFF) << sh)
        elif ii.mnemonic == "str" or ii.mnemonic.startswith("strb"):
            ops = [o.strip() for o in ii.op_str.split(",")]
            if len(ops) >= 2:
                rs = ops[0]
                val = regs2.get(rs)
                if val is not None:
                    strs.append({"ea": hex(ii.address),
                                 "asm": "%s %s" % (ii.mnemonic, ii.op_str),
                                 "rs": rs, "val": val})
    print(json.dumps({
        "n_movs": len(movs),
        "n_strs": len(strs),
        "movs_head": movs[:10],
        "strs_head": strs[:20],
        "reg_final": {k: hex(v) for k, v in list(regs.items())[:16]},
    }, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
