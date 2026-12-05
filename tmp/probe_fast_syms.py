# -*- coding: utf-8 -*-
"""符号表解析 2.27s 能不能用 struct 直读替掉。

ELF64 symbol = 24B: st_name(u32) st_info(u8) st_other(u8) st_shndx(u16)
                   st_value(u64) st_size(u64)
st_info 低 4 位是 type：STT_FUNC=2, STT_GNU_IFUNC=10
名字在 sh_link 指向的 strtab。
"""
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "ops"))
import uc_batch_lib as L  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402

BASE = os.path.join(ROOT, "frax", "phase3", "decoded", "lib", "arm64-v8a")
STT_FUNC, STT_GNU_IFUNC = 2, 10
SYM_SZ = 24


def fast_syms(path):
    """直读 .symtab/.dynsym -> dict[name]=value（保持 pyelftools 的取舍顺序）"""
    with open(path, "rb") as fp:
        elf = ELFFile(fp)
        out = {}
        names = {}
        for sname in (".symtab", ".dynsym"):
            tab = elf.get_section_by_name(sname)
            if tab is None:
                continue
            link = tab["sh_link"]
            strtab = elf.get_section(link) if link else None
            sdata = strtab.data() if strtab is not None else b""
            raw = tab.data()
            n = len(raw) // SYM_SZ
            for i in range(n):
                o = i * SYM_SZ
                st_name, st_info, _oth, _shndx, st_value, _sz = \
                    struct.unpack_from("<IBBHQQ", raw, o)
                t = st_info & 0xF
                if t not in (STT_FUNC, STT_GNU_IFUNC):
                    continue
                if st_value == 0 or st_name == 0:
                    continue
                e = sdata.find(b"\x00", st_name)
                if e < 0:
                    e = len(sdata)
                nm = sdata[st_name:e].decode("utf-8", "replace")
                if not nm or nm in out:
                    continue
                out[nm] = st_value
                names.setdefault(st_value, nm)
    return out, names


for name in ("libSmartPlayer.so", "libflutter.so"):
    p = os.path.join(BASE, name)
    if not os.path.exists(p):
        continue

    def t_one():
        e = L.Elf(p)
        return e.syms, e.names

    t0 = time.perf_counter(); a = t_one(); t_pyelf = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter(); b = fast_syms(p); t_fast = (time.perf_counter() - t0) * 1000
    sa, na = a
    sb, nb = b
    print("=== %s ===" % name)
    print("  pyelftools = %7.1f ms  (%d syms)" % (t_pyelf, len(sa)))
    print("  struct 直读 = %7.1f ms  (%d syms)  %.1fx" % (t_fast, len(sb), t_pyelf / t_fast))
    print("  syms 一致 = %s" % (sa == sb))
    if sa != sb:
        only_a = set(sa) - set(sb)
        only_b = set(sb) - set(sa)
        diff = [k for k in set(sa) & set(sb) if sa[k] != sb[k]]
        print("     仅旧=%d 仅新=%d 值不同=%d" % (len(only_a), len(only_b), len(diff)))
        for k in list(only_a)[:4]: print("       仅旧: %r -> %#x" % (k, sa[k]))
        for k in list(only_b)[:4]: print("       仅新: %r -> %#x" % (k, sb[k]))
        for k in diff[:4]: print("       值异: %r 旧=%#x 新=%#x" % (k, sa[k], sb[k]))
    print("  names 一致 = %s" % (na == nb))
    print()
