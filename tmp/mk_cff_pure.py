# -*- coding: utf-8 -*-
"""纯 stdlib 手写 AArch64 编码器，生成 CFF 阳性对照。

为什么不用 keystone：keystone 0.9.2 的 arm64 后端**不支持向后分支**
（`D0: add w1,w1,#1 ; b D0` 直接 KsError(539,0)），而 CFF 的全部结构价值
就在「状态块跳回 dispatcher」这条后向边上。宿主 python 也没有 keystone。

编码表（AArch64 固定 4 字节，全部在此文件内可核算）：
  cmp  wN, #imm12   SUBS(imm) 0x71000000 | imm12<<10 | Rn<<5 | 31
  b.eq  rel19       B.cond    0x54000000 | (imm19&0x7FFFF)<<5 | 0
  b     rel26       B         0x14000000 | (imm26&0x3FFFFFF)
  ret                         0xD65F03C0
  add  wD, wN, #imm ADD(imm)  0x11000000 | imm12<<10 | Rn<<5 | Rd
  eor  wD, wN, wM, lsl #s  EOR(shifted) 0x4A000000 | Rm<<16 | s<<10 | Rn<<5 | Rd
"""
import io
import json
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_BIN = os.path.join(HERE, "cff_positive.bin")
OUT_ELF = os.path.join(HERE, "cff_positive.elf")
N_STATES = 16
CODE_OFF = 0x1000

MASK32 = 0xFFFFFFFF


def _u32(v):
    return struct.pack("<I", v & MASK32)


def cmp_imm(rn, imm12):
    return 0x71000000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | 31


def b_cond(cond, imm19):
    return 0x54000000 | ((imm19 & 0x7FFFF) << 5) | (cond & 0xF)


def b_uncond(imm26):
    return 0x14000000 | (imm26 & 0x3FFFFFF)


RET = 0xD65F03C0


def add_imm(rd, rn, imm12):
    return 0x11000000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31)


def eor_shift(rd, rn, rm, shift):
    return (0x4A000000 | ((rm & 31) << 16) | ((shift & 63) << 10)
            | ((rn & 31) << 5) | (rd & 31))


class Asm(object):
    """两遍汇编：先记标签地址，再算相对偏移。"""

    def __init__(self):
        self.items = []      # (kind, payload) ; kind in ("insn","label")
        self.labels = {}

    def label(self, name):
        self.items.append(("label", name))

    def emit(self, word):
        self.items.append(("insn", word))

    def emit_rel(self, kind, cond=None):
        """占位；kind = 'b' 或 'bc'。"""
        self.items.append(("rel", (kind, cond, len(self.items))))

    def layout(self):
        addr = CODE_OFF
        for i, (kind, payload) in enumerate(self.items):
            if kind == "label":
                self.labels[payload] = addr
            elif kind in ("insn", "rel"):
                # rel 先按 1 条指令占位
                if kind == "rel":
                    self.items[i] = ("insn", 0)  # 临时占位，稍后回填
                addr += 4
        return addr

    def assemble(self):
        self.layout()
        out = bytearray()
        addr = CODE_OFF
        for kind, payload in self.items:
            if kind == "label":
                continue
            out += _u32(payload)
            addr += 4
        return bytes(out)


def build_cff(n_states):
    """生成 CFF：dispatcher 展开成 n 条 cmp/b.eq，每个状态块跳回 dispatcher。

    手工两遍：先算总长，再回填偏移。
    """
    # 第一遍：计算每条指令的地址
    #   布局：
    #     D0:                      at CODE_OFF
    #       cmp w9,#i ; b.eq Li     (2n 条)
    #       ret                     (1 条)
    #     L0..Ln-1:  每个 4 条: add / eor / add / b D0
    n_cmp = n_states * 2 + 1
    disp_addr = CODE_OFF
    state_addr = [disp_addr + 4 * (n_cmp + i * 4) for i in range(n_states)]

    words = []
    # dispatcher
    for i in range(n_states):
        words.append(cmp_imm(9, i))
        # b.eq 到 Li：pc = 当前指令地址，offset = (target - pc) / 4
        pc = disp_addr + 4 * (2 * i + 1)
        off = (state_addr[i] - pc) // 4
        words.append(b_cond(0, off))
    words.append(RET)
    # 状态块
    for i in range(n_states):
        words.append(add_imm(1, 1, i + 1))
        words.append(eor_shift(2, 2, 1, i % 4))
        words.append(add_imm(3, 1, 2))
        blk_end_pc = state_addr[i] + 4 * 3
        off = (disp_addr - blk_end_pc) // 4
        words.append(b_uncond(off))
    return b"".join(_u32(w) for w in words)


def build_elf(code, entry=CODE_OFF):
    ehsize, phentsize, phnum = 64, 56, 1
    filesz = entry + len(code)
    ident = bytearray(16)
    ident[0:4] = b"\x7fELF"
    ident[4] = 2
    ident[5] = 1
    ident[6] = 1
    ehdr = struct.pack("<HHIQQQIHHHHHH", 2, 183, 1, entry, ehsize, 0, 0,
                       ehsize, phentsize, phnum, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, filesz, filesz, 0x1000)
    out = bytearray(ident) + ehdr + phdr
    out += b"\x00" * (entry - len(out))
    out += code
    return bytes(out)


def main():
    code = build_cff(N_STATES)
    with open(OUT_BIN, "wb") as fh:
        fh.write(code)
    elf = build_elf(code)
    with open(OUT_ELF, "wb") as fh:
        fh.write(elf)

    # 自校验：反汇编回来确认结构对不对（capstone 在宿主有）
    ok = None
    try:
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
        import sys
        sys.path.insert(0, os.path.join(HERE, "..", "ops"))
        lines = []
        for ins in Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(code, CODE_OFF):
            lines.append("%x  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))
        ok = lines
    except Exception as e:
        ok = ["disasm err %r" % e]

    print(json.dumps({
        "n_states": N_STATES,
        "code_bytes": len(code),
        "elf_bytes": len(elf),
        "entry": hex(CODE_OFF),
        "wrote_bin": OUT_BIN,
        "wrote_elf": OUT_ELF,
        "first_8": ok[:8],
        "last_4": ok[-4:],
        "total_insns": len(ok),
    }, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
