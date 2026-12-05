# -*- coding: utf-8 -*-
"""定位那一个不一致的函数，并验证「内存脏了」是不是原因。

B 方案 19/20 一致，只有 index 1 不同（A 跑满 20000 条，B 28 条就停）。
若原因是内存残留，那么把函数单独跑（前面不跑别的）结果应与 A 一致。
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402
from unicorn import (  # noqa: E402
    UcError, UC_HOOK_CODE, UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE_UNMAPPED, UC_HOOK_MEM_FETCH_UNMAPPED)

SO = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a",
                  "libSmartPlayer.so")
e = L.Elf(SO)
starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))[:20]
target = starts[1]
print("不一致的函数 = 0x%x" % target)

names = {v: k for k, v in e.syms.items()}
print("符号名 = %s" % names.get(target, "<no symbol>"))

# A: 单独用 emulate 跑它
r = L.emulate(e, target, [], 20000)
print("A 单独: insn=%s run=%s" % (r.get("insn"), r.get("run")))

# B: 全新 UC，只跑它
cnt = [0]


def on_code(uc_, address, size, _):
    cnt[0] += 1


def on_autopage(uc_, access, address, size, value, _):
    try:
        uc_.mem_map(L.align_down(address), L.PAGE, L.UC_PROT_ALL)
    except UcError:
        pass
    return True


uc = L.build_uc(e, 20000, 0)
uc.hook_add(UC_HOOK_CODE, on_code)
uc.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, on_autopage)
uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, on_autopage)
uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, on_autopage)
uc.reg_write(L.UC_ARM64_REG_SP, L.STACK_BASE + L.STACK_SIZE)
err = None
try:
    uc.emu_start(target, 0, count=20000)
except UcError as ex:
    err = str(ex)
print("B 全新UC单独: insn=%d err=%s" % (cnt[0], err))

# 再试：跑过别的函数之后
uc2 = L.build_uc(e, 20000, 0)
uc2.hook_add(UC_HOOK_CODE, on_code)
uc2.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, on_autopage)
uc2.hook_add(UC_HOOK_MEM_READ_UNMAPPED, on_autopage)
uc2.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, on_autopage)
ctx = uc2.context_save()
uc2.reg_write(L.UC_ARM64_REG_SP, L.STACK_BASE + L.STACK_SIZE)
try:
    uc2.emu_start(starts[0], 0, count=20000)   # 先弄脏
except UcError:
    pass
uc2.context_restore(ctx)
uc2.reg_write(L.UC_ARM64_REG_SP, L.STACK_BASE + L.STACK_SIZE)
cnt[0] = 0
err2 = None
try:
    uc2.emu_start(target, 0, count=20000)
except UcError as ex:
    err2 = str(ex)
print("B 跑过别的后: insn=%d err=%s" % (cnt[0], err2))
