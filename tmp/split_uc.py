# -*- coding: utf-8 -*-
"""把 uc-batch.py 的可复用核心（Elf / build_uc / emulate / printable_runs）
抽成 ops/uc_batch_lib.py，让 uc-batch.py 反过来 import 它。

uc-batch.py 的名字带连字符，不能被 import —— 这是抽模块的唯一理由。
"""
import io

SRC = r"ops\uc-batch.py"
DST = r"ops\uc_batch_lib.py"

s = io.open(SRC, encoding="utf-8").read()
cut = s.index("def _emit(res, args, ev, verb):")
core = s[:cut]
tail = s[cut:]

# 去掉 CLI 专用引导
boot = (
    "sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\n"
    "from recli import (  # noqa: E402\n"
    "    Evidence, require_input, EXIT_USAGE, AUTHORITY_ARTIFACT, UsageParser)\n"
    "\n"
    "\n"
    "def _ensure_parent(path):\n"
    "    parent = os.path.dirname(os.path.abspath(path))\n"
    "    if parent:\n"
    "        os.makedirs(parent, exist_ok=True)\n"
    "\n"
    "\n"
)
assert boot in core, "boot block not found"
core = core.replace(boot, "", 1)

# 替换模块 docstring
i = core.index('"""', core.index('"""') + 3) + 3
core = ('# -*- coding: utf-8 -*-\n'
        '"""uc-batch 的可复用核心：Elf 解析 + unicorn arm64 模拟 + 抽串。\n'
        '\n'
        '由 ops/uc-batch.py（文件名带连字符，不可 import）与本模块共享同一份实现。\n'
        '外部用法：from uc_batch_lib import Elf, emulate\n'
        '"""\n'
        'from __future__ import print_function\n'
        '\n') + core[i:].lstrip("\n")

io.open(DST, "w", encoding="utf-8").write(core)
compile(core, DST, "exec")
print("lib written, lines", core.count("\n"))

# uc-batch.py 改成 import 本模块
head = ('# -*- coding: utf-8 -*-\n'
        '"""unicorn arm64 批量模拟器（CLI）。核心实现在 ops/uc_batch_lib.py。"""\n'
        'import argparse\n'
        'import io\n'
        'import json\n'
        'import os\n'
        'import re\n'
        'import sys\n'
        'import traceback\n'
        '\n'
        'sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\n'
        'from recli import (  # noqa: E402\n'
        '    Evidence, require_input, EXIT_USAGE, AUTHORITY_ARTIFACT, UsageParser)\n'
        'from uc_batch_lib import (  # noqa: E402\n'
        '    Elf, emulate, printable_runs, fmt_addr, align_down, align_up,\n'
        '    SCRATCH, STACK_BASE, STACK_SIZE, PAGE)\n'
        '\n'
        '\n'
        'def _ensure_parent(path):\n'
        '    parent = os.path.dirname(os.path.abspath(path))\n'
        '    if parent:\n'
        '        os.makedirs(parent, exist_ok=True)\n'
        '\n'
        '\n')
io.open(SRC, "w", encoding="utf-8").write(head + tail)
compile(head + tail, SRC, "exec")
print("cli rewritten, lines", (head + tail).count("\n"))
