# -*- coding: utf-8 -*-
"""给 cli-uc 声明加 plt 动词。"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TARGET = os.path.join(ROOT, "ops", "cli_backends.py")
src = io.open(TARGET, encoding="utf-8").read()

old = '            "hunt":  {"needs_binary": True},\n        },'
new = ('            "hunt":  {"needs_binary": True},\n'
       '            # PLT/GOT 反查：bl 0xcXXXX -> 外部符号名（memcpy / av_hmac_*）\n'
       '            "plt":   {"needs_binary": True},\n'
       '        },')
assert src.count(old) == 1, "anchor count=%d" % src.count(old)
src = src.replace(old, new)

src = src.replace('"unicorn 2.1.4 的 arm64 模拟器, 4 verbs (list/run/sweep/hunt); "',
                  '"unicorn 2.1.4 的 arm64 模拟器, 5 verbs (list/run/sweep/hunt/plt); "')

# --at 是 plt 专用，需登记到 cli-uc 的 flags
old_flags = 'BACKEND_FLAGS["cli-uc"] = ('
i = src.find(old_flags)
assert i != -1
j = src.find(")", src.find('"--seed"', i))
print("flags block:", src[i:j + 1][:300])
if '"--at"' not in src[i:j + 1]:
    src = src[:j] + ', "--at"' + src[j:]

io.open(TARGET, "w", encoding="utf-8", newline="\n").write(src)
compile(src, TARGET, "exec")
print("ok")
