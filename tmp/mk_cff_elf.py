# -*- coding: utf-8 -*-
"""把 tmp/cff_positive.bin 的裸 arm64 机器码包成一个最小 ELF64 aarch64 可执行文件。

目的：`cli-ida deobf` / `cli-bn` / `cli-ghidra` 只吃 ELF，不吃裸二进制。
手工构造最小 ELF 比给 cli-ida 加 raw-loader 更省事，且不污染工具。

布局：
  0x000  ELF header (64 B)
  0x040  Program header (56 B)  PT_LOAD, p_offset=0, p_vaddr=0,
                                filesz=memsz=0x1000+len, flags=R|X
  0x1000 code (272 B)，vaddr 也是 0x1000

为什么 vaddr==offset：IDA 加载非 PIE 的 ET_EXEC 时按 p_vaddr 建立线性地址，
于是反汇编地址就是 0x1000，与文件偏移一致，便于人工对照。
"""
import io
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "cff_positive.bin")
DST = os.path.join(HERE, "cff_positive.elf")

CODE_OFF = 0x1000


def build(code):
    ehsize = 64
    phentsize = 56
    phnum = 1

    filesz = CODE_OFF + len(code)
    memsz = filesz

    # e_ident
    ident = bytearray(16)
    ident[0:4] = b"\x7fELF"
    ident[4] = 2      # ELFCLASS64
    ident[5] = 1      # ELFDATA2LSB
    ident[6] = 1      # EV_CURRENT
    ident[7] = 0      # ELFOSABI_NONE

    # Elf64_Ehdr: e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
    #             e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize,
    #             e_shnum, e_shstrndx
    ehdr = struct.pack(
        "<HHIQQQIHHHHHH",
        2,              # ET_EXEC
        183,            # EM_AARCH64
        1,              # EV_CURRENT
        CODE_OFF,       # e_entry
        ehsize,         # e_phoff
        0,              # e_shoff（无节表）
        0,              # e_flags
        ehsize,         # e_ehsize
        phentsize,      # e_phentsize
        phnum,          # e_phnum
        0, 0, 0,        # 无节表
    )

    # Elf64_Phdr: p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz,
    #             p_memsz, p_align
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,              # PT_LOAD
        5,              # PF_R | PF_X
        0,              # p_offset
        0,              # p_vaddr
        0,              # p_paddr
        filesz,         # p_filesz
        memsz,          # p_memsz
        0x1000,         # p_align
    )

    out = bytearray()
    out += bytes(ident) + ehdr
    assert len(out) == ehsize
    out += phdr
    assert len(out) == ehsize + phentsize
    out += b"\x00" * (CODE_OFF - len(out))
    out += code
    return bytes(out)


def main():
    if not os.path.isfile(SRC):
        raise SystemExit("missing %s" % SRC)
    code = io.open(SRC, "rb").read()
    blob = build(code)
    with open(DST, "wb") as fh:
        fh.write(blob)
    print("code_bytes", len(code))
    print("elf_bytes ", len(blob))
    print("entry     ", hex(CODE_OFF))
    print("wrote     ", DST)

    # 自校验：能不能被 pyelftools 读回
    import sys
    sys.path.insert(0, os.path.join(HERE, "..", "ops"))
    try:
        from uc_batch_lib import Elf
        e = Elf(DST)
        print("readable  ", e.readable())
        print("machine   ", e.machine)
        print("eh_funcs  ", len(e.recover_eh()))
    except Exception as ex:
        print("verify err", type(ex).__name__, ex)


if __name__ == "__main__":
    main()
