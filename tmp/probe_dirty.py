# -*- coding: utf-8 -*-
"""正确性前提：一次 emulate 到底弄脏多少内存页？决定"复用+页快照"是否可行。"""
import os, sys, time, collections
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import uc_batch_lib as L
from unicorn import UC_HOOK_MEM_WRITE

SO = r"C:\Users\20484\Documents\Default Project\frax\phase3\decoded\lib\arm64-v8a\libSmartPlayer.so"
e = L.Elf(SO)
PAGE = 0x1000

uc = L.build_uc(e, 20000, 0)
dirty = set()

def on_write(uc_, access, address, size, value, _):
    dirty.add(address & ~(PAGE - 1))

uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))[:10]
ok = 0
for a in starts:
    dirty.clear()
    try:
        L.emulate(e, a, [], 20000); ok += 1
    except Exception:
        pass
    if ok == 5:
        print("单函数脏页数 = %d (%.1f KB)" % (len(dirty), len(dirty) * 4))
        break
print("成功模拟 %d 个" % ok)
