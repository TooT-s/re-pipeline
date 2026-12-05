# -*- coding: utf-8 -*-
"""判定符号是导出(dynsym)还是仅静态(symtab)，以及被谁引用。

用途：AES_init_ctx / hmac_sha1 在库内 0 处 bl 引用，需要确认它们是「由外部
模块调用」还是「彻底死代码」。
"""
import io
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402

path = sys.argv[1]
want = sys.argv[2:]
e = Elf(path)

dyn = {}
tab = e.elf.get_section_by_name(".dynsym")
if tab is not None:
    for s in tab.iter_symbols():
        if s["st_value"] and s.name:
            dyn[s.name] = (s["st_value"], s["st_info"]["bind"],
                           s["st_shndx"])

for w in want:
    v = e.syms.get(w)
    if v is None:
        print("%-40s NOT IN syms" % w)
        continue
    d = dyn.get(w)
    print("%-40s va=%-10s dynsym=%s bind=%s shndx=%s" % (
        w, hex(v),
        "yes" if d else "no",
        d[1] if d else "-",
        d[2] if d else "-"))

print("\n--- exported FUNC symbols (dynsym, GLOBAL/WEAK, defined) ---")
rows = []
for nm, (va, bind, shndx) in dyn.items():
    if bind in ("STB_GLOBAL", "STB_WEAK") and shndx != "SHN_UNDEF":
        rows.append((va, nm, bind))
rows.sort()
print("count", len(rows))
for va, nm, bind in rows[:200]:
    print("  %-10s %-8s %s" % (hex(va), bind.replace("STB_", ""), nm))
