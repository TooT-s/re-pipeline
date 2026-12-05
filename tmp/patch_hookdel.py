# -*- coding: utf-8 -*-
"""修 emulate() 的 hook 泄漏：结束时显式 hook_del + 清空闭包引用。

诊断（2026-12-05）：
  A_build_only           300 次 build_uc      -> rc=0
  D_build_emulate_noexec 300 次 build_uc 不执行 -> rc=0
  B_build_emulate        300 次 emulate        -> rc=0xC0000005
  C_with_gc              同上 + 每 10 次 gc    -> rc=0xC0000005

所以崩溃只在真的跑了 emu_start 之后出现，且 gc 救不了 —— 因为每次
emulate() 都 `uc.hook_add(...)` 注册 5 个 Python 闭包，从不 `hook_del`。
unicorn 把回调保存在 C 侧链表里，Python 的 gc 看到的是"Uc 对象已无人引用"，
但 C 侧 hook 表仍持有闭包 -> 引用环 + C 侧句柄累积。

修法：把 hook 句柄存下来，函数返回前 hook_del，并显式置空闭包引用。
"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
LIB = os.path.join(ROOT, "ops", "uc_batch_lib.py")
src = io.open(LIB, encoding="utf-8").read()

old = """    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, autopage)
    uc.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, autopage)
    uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, autopage)
"""
new = """    handles = [uc.hook_add(UC_HOOK_CODE, on_code),
               uc.hook_add(UC_HOOK_MEM_WRITE, on_write),
               uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, autopage),
               uc.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, autopage),
               uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, autopage)]
"""
assert src.count(old) == 1, "hook_add block=%d" % src.count(old)
src = src.replace(old, new)

# 在 finally 语义位置（return 前）解绑
old_ret = """    res.pop("_seedblob", None)
    return res"""
new_ret = """    res.pop("_seedblob", None)
    # 解绑 hook：unicorn 在 C 侧保存回调引用，不显式 hook_del 的话
    # 每个 emulate() 都会在进程里留下一个 Uc 的句柄链。
    # sweep/hunt 跑几百个候选后累积成 0xC0000005（实测 budget>=240 必崩）。
    try:
        for h in handles:
            uc.hook_del(h)
    except Exception:
        pass
    return res"""
assert src.count(old_ret) == 1, "return block=%d" % src.count(old_ret)
src = src.replace(old_ret, new_ret)

io.open(LIB, "w", encoding="utf-8", newline="\n").write(src)
compile(src, LIB, "exec")
print("ok")
