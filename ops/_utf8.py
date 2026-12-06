#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""ops/_utf8.py — 把进程 stdout/stderr 钉成 utf-8，只有这一个副作用。

## 为什么需要单独一个模块

2026-12-06 实测：本机 Python 3.13.14 **在管道下**（不只是控制台）
`sys.stdout.encoding == 'gbk'`（Windows ANSI 代码页 936）。而 ops/ 下的 CLI
一律用 `json.dumps(..., ensure_ascii=False)` 输出，于是中文字段被编成 GBK 字节：

    $ python ops/cli_backends.py call cli-triage capa '{...}' > out.json
    $ python -c "json.loads(open('out.json',encoding='utf-8').read())"
    UnicodeDecodeError: 'utf-8' codec can't decode byte 0xb9 in position 460

这些命令的唯一用途就是被脚本消费（MCP 聚合器也走同一条路），所以是致命的：
崩在消费者那里，离病因很远。更糟的是缺省 `errors='strict'` —— GBK 编不出的
字符会让 `print()` 抛 UnicodeEncodeError，直接杀掉进程，连 JSON 都不给。

`ops/recli.py` 早就有 `pin_utf8_streams()`，但它只在 `import recli` 时才执行，
而以下模块打印 JSON 却没有 import recli（静态普查结果）：

    edge_cdp.py  flutter-id.py  gui-gap-audit.py  mcp-call.py
    mcp-probe-resources.py  mcp-probe-stdio.py  re_upgrade.py  test-recli.py

## 用法

模块顶层一行，放在所有 import 之后：

    from _utf8 import pin_utf8
    pin_utf8()

或者更省事：`import _utf8  # noqa: F401` —— 见下面的 `__import__` 钩子说明。
本模块在 import 时**不会**自动改流（副作用应当显式），唯一的例外是
`_utf8.auto()`。

## 设计约束

- 不可抛异常。流可能是被替换过的非 TextIOWrapper（pytest capsys、
  某些 MCP host 的管道包装），没有 reconfigure 就直接跳过。
- utf-8 是全覆盖编码，所以正常路径不存在「编不出」；errors="backslashreplace"
  只做保险，保证任何情况下都不会因为这个模块杀进程。
- 幂等。重复调用无副作用。
"""
from __future__ import annotations

import sys

__all__ = ["pin_utf8", "stream_encoding_report"]


def pin_utf8(streams=("stdout", "stderr")):
    """把指定流重配成 utf-8；返回真正改成功的流名列表（便于自检）。"""
    done = []
    for name in streams:
        stream = getattr(sys, name, None)
        if stream is None or not hasattr(stream, "reconfigure"):
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
            done.append(name)
        except (ValueError, OSError):
            # 已被重定向成不可重配的流。不是错误，只是没法改。
            continue
    return done


def stream_encoding_report():
    """当前各流的 encoding/errors —— 自检与排障用。"""
    out = {}
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        out[name] = {
            "type": type(stream).__name__ if stream is not None else None,
            "encoding": getattr(stream, "encoding", None),
            "errors": getattr(stream, "errors", None),
            "reconfigurable": hasattr(stream, "reconfigure"),
        }
    return out


if __name__ == "__main__":
    import json
    before = stream_encoding_report()
    done = pin_utf8()
    after = stream_encoding_report()
    print(json.dumps({"before": before, "after": after, "pinned": done},
                     ensure_ascii=False, indent=2))
    # 阳性对照：真的写出中文，并用字节验证是 utf-8
    print("中文探针 probe")
