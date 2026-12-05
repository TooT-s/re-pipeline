# -*- coding: utf-8 -*-
"""关键对比：pyelftools 逐条解析 vs 直接 struct.unpack 段字节。
回答「到底是 Rust 才能救，还是 Python 层换个写法就够」。"""
import os, struct, sys, time
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import uc_batch_lib as L

SO = r"C:\Users\20484\Documents\Default Project\frax\phase3\decoded\lib\arm64-v8a\libSmartPlayer.so"
e = L.Elf(SO)

def slow():
    out = []
    for sn in (".rela.plt", ".rela.dyn"):
        sec = e.elf.get_section_by_name(sn)
        if sec is None:
            continue
        for r in sec.iter_relocations():
            out.append((r["r_offset"], r["r_info_type"], r["r_info_sym"], r["r_addend"]))
    return out

def fast():
    """Rela 条目固定 24 字节: r_offset(8) r_info(8) r_addend(8)。"""
    out = []
    for sn in (".rela.plt", ".rela.dyn"):
        sec = e.elf.get_section_by_name(sn)
        if sec is None:
            continue
        data = sec.data()
        n = len(data) // 24
        vals = struct.unpack("<%dQ" % (n * 3), data[:n * 24])
        for i in range(n):
            off, info, add = vals[3 * i], vals[3 * i + 1], vals[3 * i + 2]
            out.append((off, info & 0xFFFFFFFF, info >> 32, add))
    return out

t0 = time.perf_counter(); a = slow(); t_slow = time.perf_counter() - t0
t0 = time.perf_counter(); b = fast(); t_fast = time.perf_counter() - t0
print("pyelftools  %.3f s  (%d 条)" % (t_slow, len(a)))
print("struct 直读 %.3f s  (%d 条)" % (t_fast, len(b)))
print("一致 =", a == b, " 加速 = %.1fx" % (t_slow / max(t_fast, 1e-9)))
