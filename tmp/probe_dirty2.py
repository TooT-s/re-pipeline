# -*- coding: utf-8 -*-
"""脏页统计修正版：hook 必须装在 build_uc 之后、且 UC_HOOK_MEM_WRITE 要覆盖写。"""
import os, sys
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import uc_batch_lib as L
from unicorn import UC_HOOK_MEM_WRITE, UC_HOOK_CODE

SO = r"C:\Users\20484\Documents\Default Project\frax\phase3\decoded\lib\arm64-v8a\libSmartPlayer.so"
e = L.Elf(SO)
PAGE = 0x1000

for fname in ("libSmartPlayer.so",):
    uc = L.build_uc(e, 20000, 0)
    stats = {"w": 0, "insn": 0}
    dirty = set()

    def on_write(uc_, access, address, size, value, _):
        stats["w"] += 1
        dirty.add(address & ~(PAGE - 1))

    def on_code(uc_, address, size, _):
        stats["insn"] += 1

    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    uc.hook_add(UC_HOOK_CODE, on_code)
    starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))[:8]
    for i, a in enumerate(starts):
        dirty.clear(); stats["w"] = 0; stats["insn"] = 0
        try:
            L.emulate(e, a, [], 20000)
        except Exception:
            continue
        print("fn%d insn=%-6d writes=%-5d dirty_pages=%d" %
              (i, stats["insn"], stats["w"], len(dirty)))
