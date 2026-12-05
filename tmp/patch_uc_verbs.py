# -*- coding: utf-8 -*-
"""给 cli-uc 声明加 hunt 动词。"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TARGET = os.path.join(ROOT, "ops", "cli_backends.py")
src = io.open(TARGET, encoding="utf-8").read()

old = '            "sweep": {"needs_binary": True},\n        },'
new = ('            "sweep": {"needs_binary": True},\n'
       '            # 静态筛 + 动态验：把「哪个函数最像解密器」从盲扫变成排序\n'
       '            "hunt":  {"needs_binary": True},\n'
       '        },')
assert src.count(old) == 1, "anchor count=%d" % src.count(old)
src = src.replace(old, new)

src = src.replace('"unicorn 2.1.4 的 arm64 模拟器, 3 verbs; "',
                  '"unicorn 2.1.4 的 arm64 模拟器, 4 verbs (list/run/sweep/hunt); "')

io.open(TARGET, "w", encoding="utf-8", newline="\n").write(src)
compile(src, TARGET, "exec")
print("ok")
