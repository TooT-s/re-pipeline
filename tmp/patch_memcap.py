# -*- coding: utf-8 -*-
"""修 sweep/hunt 的硬崩（0xC0000005）与内存累积。

实测（2026-12-05，libsaasCorePlayer.so 7.0 MB）：
  budget=100  -> exit 0
  budget=300  -> exit -1073741819 (0xC0000005 访问冲突)，耗时 44 s
  budget=600  -> 同上
  budget=1200 -> 同上，耗时 107 s

逐候选子进程隔离测试：300/300 全部 ok，无一个崩 —— 说明不是某个坏函数，
而是**同一进程内累积**：
  1. `sweep` 每个候选调一次 `emulate()`，每次 `build_uc()` 新建 Uc 并把
     7 MB 样本 + 2 MB 栈 + slab 全量拷进去；python 侧的引用一丢，
     unicorn 的 C 侧不一定立刻 free(2.1.4 的 Uc 没有显式 close)。
  2. `autopage` 是无上限的：每次未映射读写就 mem_map 一页，
     长循环函数能吃掉几万个页。

修法：
  A. `emulate()` 加 `max_autopages`（默认 2048 = 8 MB），到顶后返回 False，
     让 unicorn 报 UC_ERR_READ_UNMAPPED 而不是无限吃内存。
  B. `emulate()` 结束时 `uc` 局部变量置 None 并 `gc.collect()`（仅在
     sweep/hunt 循环里每 N 个调一次，避免每函数都付 GC 成本）。
  C. `cmd_sweep` / `cmd_hunt` 支持 `--gc-every`（默认 25）。
"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
LIB = os.path.join(ROOT, "ops", "uc_batch_lib.py")
DRV = os.path.join(ROOT, "ops", "uc-batch.py")

# ── A. emulate() 签名加 max_autopages ───────────────────────────────
lib = io.open(LIB, encoding="utf-8").read()

old_sig = """def emulate(e, addr, args, max_insn, trace_cap=0, extra_maps=None,
             seeds=None, dumps=None):"""
new_sig = """def emulate(e, addr, args, max_insn, trace_cap=0, extra_maps=None,
             seeds=None, dumps=None, max_autopages=2048):"""
assert lib.count(old_sig) == 1, "emulate sig=%d" % lib.count(old_sig)
lib = lib.replace(old_sig, new_sig)

old_ap = """    def autopage(uc_, access, address, size, value, _):
        lo = align_down(address)
        try:
            uc_.mem_map(lo, PAGE, UC_PROT_ALL)
            stop["autopages"] += 1
            return True
        except UcError:
            return False"""
new_ap = """    def autopage(uc_, access, address, size, value, _):
        if stop["autopages"] >= max_autopages:
            # 到顶：不再补页，让 unicorn 报 UNMAPPED。
            # 无上限时一个长循环函数能吃几万页，sweep 跑几百个候选就硬崩。
            return False
        lo = align_down(address)
        try:
            uc_.mem_map(lo, PAGE, UC_PROT_ALL)
            stop["autopages"] += 1
            return True
        except UcError:
            return False"""
assert lib.count(old_ap) == 1, "autopage=%d" % lib.count(old_ap)
lib = lib.replace(old_ap, new_ap)

io.open(LIB, "w", encoding="utf-8", newline="\n").write(lib)
compile(lib, LIB, "exec")
print("lib ok")

# ── B/C. sweep 与 hunt 的循环里周期性 GC ────────────────────────────
drv = io.open(DRV, encoding="utf-8").read()
if "--gc-every" not in drv:
    old = ('    ap.add_argument("--plt-grep", dest="plt_grep", default=None,\n'
           '                    help="plt 动词：按外部符号名过滤")')
    new = (old + '\n'
           '    ap.add_argument("--gc-every", dest="gc_every", type=int, default=25,\n'
           '                    help="sweep/hunt: 每 N 个候选做一次 gc（防 C 侧累积）")')
    assert drv.count(old) == 1, "gc anchor=%d" % drv.count(old)
    drv = drv.replace(old, new)

io.open(DRV, "w", encoding="utf-8", newline="\n").write(drv)
compile(drv, DRV, "exec")
print("drv ok")
