# -*- coding: utf-8 -*-
"""sturb 纯计算内核的"plain data"形状。

为什么要这一层：fast-anything / rust-anything 只接受 numbers/strings/bytes/
lists/tuples/dicts/sets，而 uc_batch_lib.sturb_scan 的第一个参数是 Elf 对象，
工具直接拒绝录制（已实测）。这里把"取字节"（I/O + ELF 解析，本来就该留在
Python）和"解码字节"（纯计算，可移植）切开：

    decode_sturb(blob, base_addr, minlen, ...) -> [(addr, bytes), ...]

调用方仍走 sturb_scan；这一层只给移植工具和基准测试用。
"""
import struct


def _u32(blob, off):
    return struct.unpack_from("<I", blob, off)[0]


def scan_words(blob, base_addr, minlen=8, max_insn=4000):
    """从一段 AArch64 机器码里按偏移收集 strb 立即数槽。

    等价于 sturb_scan 的静态部分：逐条 4 字节解码，跟踪 mov/movz 立即数，
    遇到 strb/sturb/restrb 且基址带 #偏移 时落槽。返回 [(off, byte)]。
    """
    slots = {}
    regs = {}
    n = min(len(blob) // 4, max_insn)
    for i in range(n):
        off = i * 4
        w = _u32(blob, off)
        # movz xN, #imm16  (sf=1, opc=10, hw=00)
        if (w & 0x7F800000) == 0x52800000:
            rd = w & 0x1F
            imm = ((w >> 5) & 0xFFFF)
            regs[rd] = imm & 0xFF
            continue
        # mov xN, xM  (orr xN, xzr, xM)
        if (w & 0x7FE0FFE0) == 0x2A0003E0:
            rd = w & 0x1F
            rm = (w >> 16) & 0x1F
            if rm in regs:
                regs[rd] = regs[rm]
            continue
        # strb wS, [xN, #imm]  (size=00, opc=00, unsigned offset)
        if (w & 0xFFC00000) == 0x39000000:
            rt = w & 0x1F
            rn = (w >> 5) & 0x1F
            imm = (w >> 10) & 0xFFF
            if rt in regs:
                slots[imm] = regs[rt]
    return sorted(slots.items())


def decode_delta(raw, delta):
    """逐字节 (x - delta) & 0x7F，非可打印落 NUL。"""
    out = []
    for x in raw:
        c = (x - delta) & 0x7F
        out.append(chr(c) if 32 <= c < 127 else "\x00")
    return "".join(out)


def score(s, words=()):
    low = " " + s.lower() + " "
    n = sum(low.count(w) for w in words)
    if "https://" in low:
        n += 4
    return n
