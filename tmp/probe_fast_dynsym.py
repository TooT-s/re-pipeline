# -*- coding: utf-8 -*-
"""reloc_plan 里 dyn.iter_symbols() 还能不能直读替掉。

它需要按 r_info_sym 索引取 (name, st_value)，**不过滤**符号类型，
所以不能复用 _fast_syms 的 FUNC 过滤结果，要一份完整列表。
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
SYM_SZ = 24


def fast_dynsyms(elf):
    """按索引顺序返回 [(name, st_value)]，不做任何类型过滤。"""
    tab = elf.get_section_by_name(".dynsym")
    if tab is None:
        return []
    link = tab["sh_link"]
    strtab = elf.get_section(link) if link else None
    sdata = strtab.data() if strtab is not None else b""
    raw = tab.data()
    out = []
    for i in range(len(raw) // SYM_SZ):
        st_name, _info, _oth, _shndx, st_value, _sz = \
            struct.unpack_from("<IBBHQQ", raw, i * SYM_SZ)
        if st_name == 0:
            out.append(("", st_value))
            continue
        end = sdata.find(b"\x00", st_name)
        if end < 0:
            end = len(sdata)
        out.append((sdata[st_name:end].decode("utf-8", "replace"), st_value))
    return out


for name in ("libSmartPlayer.so", "libflutter.so"):
    p = os.path.join(BASE, name)
    if not os.path.exists(p):
        continue
    elf = ELFFile(open(p, "rb"))
    dyn = elf.get_section_by_name(".dynsym")

    t0 = time.perf_counter()
    a = [(s.name or "", s["st_value"]) for s in dyn.iter_symbols()]
    t_old = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    b = fast_dynsyms(elf)
    t_new = (time.perf_counter() - t0) * 1000

    print("=== %s ===" % name)
    print("  iter_symbols = %8.1f ms  (%d)" % (t_old, len(a)))
    print("  struct 直读  = %8.1f ms  (%d)  %.1fx" % (t_new, len(b), t_old / t_new))
    print("  完全一致     = %s" % (a == b))
    if a != b:
        for i, (x, y) in enumerate(zip(a, b)):
            if x != y:
                print("     首个差异 idx=%d 旧=%r 新=%r" % (i, x, y))
                break
    print()
