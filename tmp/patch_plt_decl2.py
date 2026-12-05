# -*- coding: utf-8 -*-
"""给 cli-uc 补 --at / --plt-grep（plt 动词专用）+ plt 动词声明。

注意：上一次 patch_plt_decl.py 只写了动词部分就因断言失败而中断，
文件里 "plt" 动词已经进去了但 BACKEND_FLAGS 没有，导致
selfcheck 报 extra_in_driver=['plt']。这个脚本补齐并做幂等检查。
"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TARGET = os.path.join(ROOT, "ops", "cli_backends.py")
src = io.open(TARGET, encoding="utf-8").read()

# ── 1) 动词声明（幂等）───────────────────────────────────────────────
if '"plt":   {"needs_binary": True},' not in src:
    old = '            "hunt":  {"needs_binary": True},\n        },'
    new = ('            "hunt":  {"needs_binary": True},\n'
           '            # PLT/GOT 反查：bl 0xcXXXX -> 外部符号名（memcpy / av_hmac_*）\n'
           '            "plt":   {"needs_binary": True},\n'
           '        },')
    assert src.count(old) == 1, "verb anchor=%d" % src.count(old)
    src = src.replace(old, new)
    print("verb added")

src = src.replace(
    '"unicorn 2.1.4 的 arm64 模拟器, 4 verbs (list/run/sweep/hunt); "',
    '"unicorn 2.1.4 的 arm64 模拟器, 5 verbs (list/run/sweep/hunt/plt); "')

# ── 2) BACKEND_FLAGS 补 --at / --plt-grep ───────────────────────────
old_flags = ('"cli-uc": ("--out", "--limit", "--filter", "--timeout",\n'
             '               "--envelope", "--raw",\n'
             '               "--max-insn", "--budget", "--max-hits", "--trace",\n'
             '               "--args", "--map", "--seed"),')
new_flags = ('"cli-uc": ("--out", "--limit", "--filter", "--timeout",\n'
             '               "--envelope", "--raw",\n'
             '               "--max-insn", "--budget", "--max-hits", "--trace",\n'
             '               "--args", "--map", "--seed",\n'
             '               "--at", "--plt-grep"),')
assert src.count(old_flags) == 1, "flags anchor=%d" % src.count(old_flags)
src = src.replace(old_flags, new_flags)

# ── 3) PASSTHROUGH_FLAGS 加类型（--at 可重复）───────────────────────
if '"--plt-grep": "str"' not in src:
    anchor = '"--trace": "int",'
    assert src.count(anchor) == 1, "trace anchor=%d" % src.count(anchor)
    src = src.replace(anchor,
                      anchor + '\n    "--at": "str",\n    "--plt-grep": "str",')

io.open(TARGET, "w", encoding="utf-8", newline="\n").write(src)
compile(src, TARGET, "exec")
print("ok")
