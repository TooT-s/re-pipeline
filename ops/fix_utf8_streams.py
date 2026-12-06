#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""把 ops/_utf8.py 装进那些「打印 JSON 但没钉 UTF-8」的模块。

## 做什么

给每个目标模块插入两行，位置在**第一个 `import` 之前**（必须在任何输出发生
之前执行）：

    from _utf8 import pin_utf8 as _pin_utf8
    _pin_utf8()

## 为什么不直接用 import recli

`import recli` 会连带拉起 recli 的证据台账、subprocess 封装等一整套依赖；
对一个只打印 JSON 的小工具来说是过重耦合，而且会改变 import 期行为。
`_utf8` 是零依赖的。

## 幂等

已经有 `_pin_utf8` 或 `pin_utf8` 的模块直接跳过，重复运行安全。

## 用法

    python ops/fix_utf8_streams.py --check     # 只报告，不写
    python ops/fix_utf8_streams.py --apply
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# 静态普查：打印 JSON 但没 reconfigure 的模块（本脚本处理它认识的那批）
TARGETS = [
    "edge_cdp.py", "flutter-id.py", "gui-gap-audit.py", "mcp-call.py",
    "mcp-probe-resources.py", "mcp-probe-stdio.py", "re_upgrade.py",
    "test-recli.py", "re_discover.py",
]

SENTINEL = "_pin_utf8()"

# 6 行，带兜底：脚本被直接运行时 ops/ 已在 sys.path[0]，但被以模块方式导入时
# 不在，所以 ImportError 分支把本文件所在目录补进去。不用裸 import 是因为
# "导入失败" 会把一个编码修复变成 import 期崩溃 —— 那比乱码更糟。
INSERT = (
    "try:\n"
    "    from _utf8 import pin_utf8 as _pin_utf8\n"
    "except ImportError:  # 以模块方式导入时 ops/ 不在 sys.path\n"
    "    import os as _os, sys as _sys\n"
    "    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))\n"
    "    from _utf8 import pin_utf8 as _pin_utf8\n"
    "_pin_utf8()\n"
)


def already(module_name, src):
    """返回 (是否已有保护, 说明)。

    三种已保护形态都认：
      - 已有 `_pin_utf8()`（本脚本插入的）
      - 已有 `pin_utf8_streams()`（import recli 带来的）
      - 自己写了 `reconfigure(encoding="utf-8"`
    """
    if SENTINEL in src:
        return True, "已有 _pin_utf8()"
    if re.search(r"^\s*pin_utf8_streams\(\)", src, re.M):
        return True, "已有 pin_utf8_streams()（import recli）"
    if re.search(r"reconfigure\(\s*encoding=[\"']utf-8", src):
        return True, "已有 reconfigure(utf-8)"
    return False, ""


def find_insert_point(src):
    """在 shebang/编码声明/模块 docstring/__future__ 之后、第一个真实语句之前。

    返回 (行号, 说明)。0-based 行号，指「插在这一行之前」。
    """
    lines = src.split("\n")
    i = 0
    n = len(lines)
    # shebang
    if i < n and lines[i].startswith("#!"):
        i += 1
    # 编码声明（前两行内）
    while i < min(2, n) and re.match(r"^#.*coding[:=]", lines[i]):
        i += 1
    # 模块 docstring：只在它出现在第一个语句位置时跳过
    j = i
    while j < n and (lines[j].strip() == "" or lines[j].lstrip().startswith("#")):
        j += 1
    if j < n:
        head = lines[j].lstrip()
        for q in ('"""', "'''"):
            if head.startswith(q):
                rest = head[3:]
                if q in rest:                       # 单行 docstring
                    i = j + 1
                else:                                # 多行 docstring
                    k = j + 1
                    while k < n and q not in lines[k]:
                        k += 1
                    i = k + 1
                break
    # __future__ import 必须留在最前
    k = i
    while k < n:
        s = lines[k].strip()
        if s == "" or s.startswith("#"):
            k += 1
            continue
        if s.startswith("from __future__"):
            k += 1
            continue
        break
    i = k
    return i, "line %d" % (i + 1)


def process(path, apply=False):
    name = os.path.basename(path)
    try:
        src = open(path, encoding="utf-8").read()
    except (OSError, UnicodeDecodeError) as exc:
        return name, "skip", "读不出：%s" % exc
    done, why = already(name, src)
    if done:
        return name, "ok", why
    idx, where = find_insert_point(src)
    lines = src.split("\n")
    # 插入时保证前后有空行，不破坏 PEP8 间距
    block = INSERT.rstrip("\n").split("\n")
    prefix = []
    if idx > 0 and lines[idx - 1].strip() != "":
        prefix.append("")
    suffix = [""]
    new_lines = lines[:idx] + prefix + block + suffix + lines[idx:]
    newsrc = "\n".join(new_lines)
    if apply:
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(newsrc)
        return name, "patched", "插在 %s（原首语句：%r）" % (
            where, (lines[idx] if idx < len(lines) else "")[:50])
    return name, "would-patch", "会插在 %s" % where


def main():
    apply = "--apply" in sys.argv
    print("ops/_utf8.py 注入  (%s)" % ("apply" if apply else "check"))
    print("=" * 68)
    stats = {"patched": 0, "would-patch": 0, "ok": 0, "skip": 0}
    for t in TARGETS:
        p = os.path.join(HERE, t)
        if not os.path.isfile(p):
            print("%-24s MISSING" % t)
            stats["skip"] += 1
            continue
        name, st, why = process(p, apply=apply)
        stats[st] = stats.get(st, 0) + 1
        print("%-24s %-13s %s" % (name, st, why))
    print("=" * 68)
    print("  ".join("%s=%d" % (k, v) for k, v in stats.items() if v))
    return 0


if __name__ == "__main__":
    sys.exit(main())
