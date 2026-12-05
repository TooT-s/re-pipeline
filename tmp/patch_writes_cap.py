# -*- coding: utf-8 -*-
"""把 emulate() 的写记录上限从硬编码 600 改成参数。

为什么要改：`licenseManager::getDefaultWrapper` 实测写 40676 次，
而拼接 SLS endpoint（'cn-h' + 'angzhou.' + 'log.aliy'）的那几次写
落在第 600 条之后，被静默截掉 —— 长循环函数的证据就这样丢了。
这是第二次栽在同一个 600（上一次是 tbEncryptionInit 的明文）。
"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
LIB = os.path.join(ROOT, "ops", "uc_batch_lib.py")
src = io.open(LIB, encoding="utf-8").read()

old_sig = """             seeds=None, dumps=None, max_autopages=2048):"""
new_sig = """             seeds=None, dumps=None, max_autopages=2048,
             max_writes=600, live_cap=400):"""
assert src.count(old_sig) == 1, "sig=%d" % src.count(old_sig)
src = src.replace(old_sig, new_sig)

old_w = '        if len(res["writes"]) < 600:'
new_w = '        if len(res["writes"]) < max_writes:'
assert src.count(old_w) == 1, "writes cap=%d" % src.count(old_w)
src = src.replace(old_w, new_w)

if 'len(live) < 400' in src:
    src = src.replace('len(live) < 400', 'len(live) < live_cap')

io.open(LIB, "w", encoding="utf-8", newline="\n").write(src)
compile(src, LIB, "exec")
print("ok")
