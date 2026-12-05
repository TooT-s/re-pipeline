# -*- coding: utf-8 -*-
"""量化：apply_relocs 每次 emulation 重复解析 relocation 的浪费。"""
import os, sys, time
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import uc_batch_lib as L

SO = r"C:\Users\20484\Documents\Default Project\frax\phase3\decoded\lib\arm64-v8a\libflutter.so"
e = L.Elf(SO)

# 1) 纯解析 .rela.plt/.rela.dyn 多次，看 pyelftools 重复成本
t0 = time.perf_counter()
for _ in range(5):
    n = 0
    for sn in (".rela.plt", ".rela.dyn"):
        sec = e.elf.get_section_by_name(sn)
        if sec is None: continue
        for r in sec.iter_relocations():
            _ = r["r_info_type"]; _ = r["r_offset"]
            n += 1
t1 = time.perf_counter()
print("reloc parse  x5 = %.2f s  (%d entries) -> %.1f ms/parse" %
      (t1 - t0, n, (t1 - t0) / 5 * 1000))

# 2) 一次 emulation 里 apply_relocs 占多少
import cProfile, pstats, io
pr = cProfile.Profile(); pr.enable()
L.emulate(e, 0x8a283c, [], 4000)
pr.disable()
s = io.StringIO(); pstats.Stats(pr, stream=s).sort_stats("cumtime").print_stats(6)
print(s.getvalue()[:1200])
