# -*- coding: utf-8 -*-
"""拆解 build_uc 的耗时构成，确定缓存哪一段能真正省时间。"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UcError  # noqa: E402
import struct  # noqa: E402

SO = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a",
                  "libflutter.so")
e = L.Elf(SO)
print("segs = %d" % len(e.segs))
for base, size, flags, data in e.segs:
    print("  0x%08x +0x%-8x data=%s" % (base, size, len(data) if data else 0))


def t(label, fn, n=3):
    best = 1e9
    for _ in range(n):
        t0 = time.perf_counter()
        r = fn()
        best = min(best, time.perf_counter() - t0)
    print("%-26s %7.1f ms" % (label, best * 1000))
    return r


# 1) 完整 build_uc
t("build_uc (全量)", lambda: L.build_uc(e, 20000, 0))

# 2) 只 map 段 + 写段（不 apply_relocs）
def map_only():
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for base, size, flags, data in e.segs:
        lo, hi = L.align_down(base), L.align_up(base + size)
        try:
            uc.mem_map(lo, hi - lo, L.UC_PROT_ALL)
        except UcError:
            pass
        if data:
            try:
                uc.mem_write(base, data)
            except UcError:
                pass
    return uc
uc1 = t("map+write 段", map_only)

# 3) 只 apply_relocs（在已建好的 uc 上）
t("apply_relocs (单次)", lambda: L.apply_relocs(uc1, e))

# 4) 纯 pyelftools 解析 relocation（不写内存）
def parse_only():
    n = 0
    for sname in (".rela.plt", ".rela.dyn"):
        sec = e.elf.get_section_by_name(sname)
        if sec is None:
            continue
        for r in sec.iter_relocations():
            n += 1
            _ = (r["r_info_type"], r["r_offset"], r["r_info_sym"], r["r_addend"])
    return n
n = t("pyelftools 逐条解析", parse_only)
print("reloc 条目数 = %d" % n)

# 5) struct 直读同一段
def struct_parse():
    out = []
    for sname in (".rela.plt", ".rela.dyn"):
        sec = e.elf.get_section_by_name(sname)
        if sec is None:
            continue
        raw = sec.data()
        cnt = len(raw) // 24
        vals = struct.unpack("<%dQ" % (cnt * 3), raw[:cnt * 24])
        for i in range(cnt):
            o, info, add = vals[i*3], vals[i*3+1], vals[i*3+2]
            out.append((o, info & 0xFFFFFFFF, info >> 32, add))
    return out
sv = t("struct 直读", struct_parse)
print("struct 条数 = %d" % len(sv))

# 6) 纯 mem_write relocation 槽（1557 条写）
def write_only():
    uc = uc1
    k = 0
    for off, typ, symidx, add in sv:
        uc.mem_write(off, struct.pack("<Q", add or 0))
        k += 1
    return k
t("纯 mem_write 各槽", write_only)
