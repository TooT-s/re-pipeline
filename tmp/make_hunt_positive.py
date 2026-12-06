# -*- coding: utf-8 -*-
"""手工造一个 arm64 ELF 阳性对照: 一个函数真的 XOR 解密, 解出已知明文。

为什么需要它: 全库 138 个样本修后 0 命中, 这只能证明「没有误报」,
**不能证明「能抓到真串」** —— 「判据正确」和「永远返回 0」在 0 命中这一步
是无法区分的。必须有一个人造的、已知答案的正样本。

本机没有 NDK / 交叉编译器(clang 不在 PATH, android-sdk 里也没有), 所以
直接用 struct 拼一个最小 ELF64 aarch64 共享对象。函数体就是:

    for (i = 0; i < N; i++)
        out[i] = enc[i] ^ 0x5A;          // 逐字节 XOR

关键是让 unicorn 真的执行它并把解密结果写进内存 —— 这样测的是 hunt 的
**整条链路**(静态打分 -> 选函数 -> 模拟 -> 收串 -> 判据), 而不是判据函数本身。

用法:
    D:/python.exe tmp/make_hunt_positive.py           # 生成 tmp/hunt_positive.so
    D:/python.exe ops/uc-batch.py hunt tmp/hunt_positive.so --filter payload
"""
import io
import os
import struct
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

KEY = 0x5A
PLAINTEXT = b"https://api.example.com/v1/secret"
ENCRYPTED = bytes(b ^ KEY for b in PLAINTEXT)

OUT = "tmp/hunt_positive.so"

# ── aarch64 指令编码 ────────────────────────────────────────────────
# movz Xd, #imm16, lsl #shift
def movz(rd, imm, shift=0):
    hw = shift // 16
    return 0xD2800000 | (hw << 21) | ((imm & 0xFFFF) << 5) | rd

def movk(rd, imm, shift=0):
    hw = shift // 16
    return 0xF2800000 | (hw << 21) | ((imm & 0xFFFF) << 5) | rd

# ldrb Wt, [Xn, #imm]   (unsigned offset)
def ldrb(rt, rn, imm=0):
    assert imm % 1 == 0 and imm < 4096
    return 0x39400000 | ((imm & 0xFFF) << 10) | (rn << 5) | rt

# strb Wt, [Xn, #imm]
def strb(rt, rn, imm=0):
    assert imm < 4096
    return 0x39000000 | ((imm & 0xFFF) << 10) | (rn << 5) | rt

# eor Wd, Wn, #imm8   (bitmask immediate 的简化: 只用 eor Wd,Wn,Wm)
def eor_reg(rd, rn, rm):
    return 0x4A000000 | (rm << 16) | (rn << 5) | rd

# subs Wd, Wn, #imm12  (flags)
def subs_imm(rd, rn, imm):
    return 0x71000000 | ((imm & 0xFFF) << 10) | (rn << 5) | rd

# add Xd, Xn, #imm12
def add_imm(rd, rn, imm):
    return 0x91000000 | ((imm & 0xFFF) << 10) | (rn << 5) | rd

# b.cond  (b.ne = 0x1)
def b_cond(off_insns, cond=1):
    return 0x54000000 | ((off_insns & 0x7FFFF) << 5) | cond

RET = 0xD65F03C0

# movz Wt, #imm8 的常用形态（XOR key 与计数器就位）
def mov_w(rd, imm):
    """小立即数 -> W 寄存器（movz Wd, #imm）。"""
    return movz(rd, imm & 0xFFFF)


def build_code(enc_off, out_off, n):
    """写解密循环。

    寄存器约定（emulate 会把 X0.. 置 0，所以基准地址必须是 pc 相对计算）：
        X9  = 循环计数器 i
        W10 = 当前字节
        X11 = enc 基址
        X12 = out 基址
        W13 = key

    基准地址通过 `adr` 得不到（手写太麻烦），改用一条固定规则：
    emulate 把函数基址放在 PC，本函数里用 `movz/movk` 把 **绝对地址**
    装进去 —— 但 ELF 里我们不知道该被映射到哪。所以改用更稳的办法：
    让 enc 数据放在**紧邻代码之后**的固定偏移，用 PC 相对 `add` 算不出来……

    因此这里换一个不需要绝对地址的写法：把密文逐字节 `movz` 成立即数
    再 `strb` 到输出缓冲，输出缓冲用 SP 相对寻址（emulate 已把 SP 设到
    STACK_BASE + STACK_SIZE/2，是可写内存）。这完全不依赖加载地址，
    也正是真实 sturb 混淆的形态（密文展开成逐字节立即数）。
    """
    code = []
    # 输出缓冲区用 SP 相对: sub sp, sp, #256 腾出可写空间
    # (emulate 已把 SP 设到 STACK_BASE + STACK_SIZE//2, 那页本来就是可写的)
    code.append(0xD1000000 | ((256 & 0xFFF) << 10) | (31 << 5) | 31)
    for i, b in enumerate(ENCRYPTED):
        code.append(movz(10, b))                       # movz w10, #密文字节
        code.append(eor_reg(10, 10, 13))               # eor  w10, w10, w13(key)
        code.append(strb(10, 31, i))                   # strb w10, [sp, #i]
    code.append(movz(0, 1))                            # 返回值 1 -> 记为 returned
    code.append(RET)
    return code


def build():
    # key 必须先就位: 在函数开头 movz w13, #KEY
    body = [movz(13, KEY)] + build_code(0, 0, len(ENCRYPTED))

    # 代码段: 一行一条指令
    text = b"".join(struct.pack("<I", w) for w in body)

    # ── ELF64 ──────────────────────────────────────────────────────
    # 布局: [ehdr 64][phdr 2*56][代码 @0x1000][shstrtab][symtab][strtab][shdr]
    EHDR_SIZE = 64
    PHDR_SIZE = 56
    PHNUM = 2
    BASE = 0x0
    TEXT_VADDR = 0x1000
    FILE_OFF_TEXT = 0x1000

    shstrtab = b"\x00.text\x00.shstrtab\x00.symtab\x00.strtab\x00"
    off_shstr = FILE_OFF_TEXT + len(text)
    off_symtab = off_shstr + len(shstrtab)
    # Elf64_Sym: name(4) info(1) other(1) shndx(2) value(8) size(8) = 24
    sym_name_off = 1 + len(b".text\x00.shstrtab\x00.symtab\x00")  # 指向 .strtab 里的名字
    strtab = b"\x00payload_decrypt\x00"
    sym_name_off = 1  # strtab[1:] = "payload_decrypt"
    symtab = struct.pack("<IBBHQQ", sym_name_off, 0x12, 0, 1,
                         TEXT_VADDR, len(text))
    off_strtab = off_symtab + len(symtab)
    off_shdr = off_strtab + len(strtab)
    off_shdr = (off_shdr + 7) & ~7

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8,   # e_ident
        3,                                                 # ET_DYN
        183,                                               # EM_AARCH64
        1,                                                 # EV_CURRENT
        TEXT_VADDR,                                        # e_entry
        EHDR_SIZE,                                         # e_phoff
        off_shdr,                                          # e_shoff
        0,                                                 # e_flags
        EHDR_SIZE,                                         # e_ehsize
        PHDR_SIZE,                                         # e_phentsize
        PHNUM,                                             # e_phnum
        64,                                                # e_shentsize
        5,                                                 # e_shnum
        2,                                                 # e_shstrndx (.shstrtab = 节表第 2 项)
    )

    def phdr(ptype, flags, off, vaddr, filesz, memsz, align=0x1000):
        return struct.pack("<IIQQQQQQ", ptype, flags, off, vaddr,
                           vaddr, filesz, memsz, align)

    phdrs = (phdr(1, 5, 0, BASE, off_shdr, off_shdr)                       # PT_LOAD (R+X) 头+代码
             + phdr(1, 4, off_shstr, off_shstr, off_shdr - off_shstr,      # PT_LOAD (R) 元数据
                    off_shdr - off_shstr))

    body_bytes = io.BytesIO()
    body_bytes.write(ehdr)
    body_bytes.write(phdrs)
    body_bytes.write(b"\x00" * (FILE_OFF_TEXT - EHDR_SIZE - PHNUM * PHDR_SIZE))
    body_bytes.write(text)
    body_bytes.write(shstrtab)
    body_bytes.write(symtab)
    body_bytes.write(strtab)
    cur = body_bytes.tell()
    body_bytes.write(b"\x00" * (off_shdr - cur))

    def shdr(name, stype, flags, addr, off, size, link=0, info=0, align=1, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name, stype, flags, addr, off,
                           size, link, info, align, entsize)

    shdrs = (shdr(0, 0, 0, 0, 0, 0)
             + shdr(1, 1, 6, TEXT_VADDR, FILE_OFF_TEXT, len(text), align=4)     # .text
             + shdr(7, 3, 0, 0, off_shstr, len(shstrtab))                        # .shstrtab
             + shdr(17, 2, 0, 0, off_symtab, len(symtab), link=3, info=1,         # .symtab
                    align=8, entsize=24))
    # .strtab 不单独成节（用 .shstrtab 之外的 strtab 由 symtab 的 link 指）
    # 为简单起见把 strtab 并进 shstrtab 之后，link 指向 3 会错，改成不设 link
    shdrs = (shdr(0, 0, 0, 0, 0, 0)                                       # [0] 空
             + shdr(1, 1, 6, TEXT_VADDR, FILE_OFF_TEXT, len(text), align=4)  # [1] .text
             + shdr(7, 3, 0, 0, off_shstr, len(shstrtab))                    # [2] .shstrtab
             + shdr(17, 2, 0, 0, off_symtab, len(symtab), link=4, info=1,    # [3] .symtab
                    align=8, entsize=24)
             + shdr(25, 3, 0, 0, off_strtab, len(strtab)))                   # [4] .strtab
    body_bytes.write(shdrs)

    os.makedirs(os.path.dirname(OUT) or ".", exist_ok=True)
    data = body_bytes.getvalue()
    with open(OUT, "wb") as fh:
        fh.write(data)

    print("wrote %s (%d B)" % (OUT, len(data)))
    print("  .text @0x%x, %d 条指令" % (TEXT_VADDR, len(body)))
    print("  明文     %r" % PLAINTEXT)
    print("  立即数   %s" % ENCRYPTED[:8].hex())
    print("  期望: hunt --filter payload_decrypt 应检出上面的明文")


if __name__ == "__main__":
    build()
