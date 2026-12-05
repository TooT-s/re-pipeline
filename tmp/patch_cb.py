# -*- coding: utf-8 -*-
"""修 cli_backends.py 的声明漂移（selfcheck 报的 4 处）。"""
import io

F = r"ops\cli_backends.py"
s = io.open(F, encoding="utf-8").read()
edits = []


def rep(old, new, tag):
    global s
    assert old in s, "MISS: " + tag
    s = s.replace(old, new, 1)
    edits.append(tag)


# 1) cli-ida: 补 deobf / rewrite
rep(
    '            # 官方 ida-mcp 的 list_databases / save_database\n'
    '            "dbs":       {"needs_binary": True},\n',
    '            # 2026-12-05: deobf 走 ida_hexrays 的 microcode 分层 + CFG 补建;\n'
    '            # rewrite 在 idat 内不可用(ida_domain 不能在 IDA 进程内加载),\n'
    '            # 保留声明只为如实反映 driver 的 VERBS, 真入口是 cli-idalib。\n'
    '            "deobf":     {"needs_binary": True, "needs_target": True},\n'
    '            "rewrite":   {"needs_binary": True, "needs_target": True},\n'
    '            # 官方 ida-mcp 的 list_databases / save_database\n'
    '            "dbs":       {"needs_binary": True},\n',
    "cli-ida verbs",
)

# 2) cli-idalib: 补 rewrite（插在 patch 之后、script 之前）
rep(
    '            "patch":       {"needs_binary": True, "needs_target": True},\n',
    '            "patch":       {"needs_binary": True, "needs_target": True},\n'
    '            # 内部改写: merge/split/unreachable/optlocal/all, 带零边图硬闸门\n'
    '            "rewrite":     {"needs_binary": True, "needs_target": True},\n',
    "cli-idalib rewrite",
)

# 3) cli-jeb: 补 emulate
rep(
    '            "decompiler-events": {"needs_binary": True},\n',
    '            "decompiler-events": {"needs_binary": True},\n'
    '            # 主动模拟: EEmulator 驱动目标例程并抓内存写\n'
    '            "emulate":           {"needs_binary": True, "needs_target": True},\n',
    "cli-jeb emulate",
)

# 4) 两个 IDA 后端的 --action 声明（driver 有、表里没有）
rep(
    '    "--sort": "str",\n',
    '    "--sort": "str",\n'
    '    # cli-ida / cli-idalib 的 rewrite 用\n'
    '    "--action-op": "str",\n',
    "placeholder",
)

io.open(F, "w", encoding="utf-8").write(s)
compile(s, F, "exec")
print("ok:", ", ".join(edits))
