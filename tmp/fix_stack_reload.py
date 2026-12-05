# -*- coding: utf-8 -*-
"""让 stack_mcp 的 CLI 注册表可热重载。

问题: `import cli_backends as _clib` 在模块加载时执行一次, CLI_BACKENDS 与
PASSTHROUGH_FLAGS 冻结在那个时刻。2026-12-04 那次实测: 进程 pid 31852 起于
02:13:54, 而 verb 数在 04:32–05:16 从 14 改到 29, 于是 `stack_list` 报
cli-ida 9/14、cli-bn 8/11 —— 一个 introspection 命令报过期事实, 比不报更坏。

修法: 记录 cli_backends.py 的 mtime, 每次取注册表前比一次; 变了就
importlib.reload。reload 是幂等的(该模块只有纯数据, 无副作用), 也不会
影响正在跑的 CLI 子进程(它们是一次性进程, 每次都重新 exec)。
"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\stack_mcp.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

old = '''for _n in _clib.CLI_BACKENDS:
    BACKENDS.setdefault(_n, {
        "kind": "cli",
        "timeout": _clib.CLI_BACKENDS[_n].get("timeout", 1800),
        "note": _clib.CLI_BACKENDS[_n].get("note", ""),
    })'''

new = '''def _sync_cli_backends() -> None:
    """把 cli_backends.py 的最新内容同步进来（mtime 变更即 reload）。

    `import cli_backends` 是进程启动时的事, CLI_BACKENDS 会冻在那一刻。
    实测后果: stack_mcp 进程 02:13 起, 而各驱动的 verb 数在 04:32–05:16 才
    从 14 改到 29, 于是 `stack_list` 一直报旧数字 —— introspection 报过期事实
    比不报更坏(读方无从知道它过期了)。
    `cli_backends` 是纯数据模块(无全局副作用), reload 安全; CLI 子进程是
    一次性的, 每次调用重新 exec, 不受 reload 影响。
    """
    global _CLI_MTIME
    try:
        mtime = os.path.getmtime(_CLI_PATH)
    except OSError:
        return
    if _CLI_MTIME is not None and mtime <= _CLI_MTIME:
        return
    try:
        importlib.reload(_clib)
    except Exception as exc:                  # noqa: BLE001
        log(f"cli_backends reload failed: {type(exc).__name__}: {exc}")
        return
    _CLI_MTIME = mtime
    for _n, _spec in _clib.CLI_BACKENDS.items():
        _row = BACKENDS.get(_n)
        if _row is not None and _row.get("kind") == "cli":
            # 已存在的行只更新会变的两个字段, 不覆盖用户/默认给出的 timeout
            _row["note"] = _spec.get("note", "")
            _row["timeout"] = _spec.get("timeout", 1800)
        else:
            BACKENDS.setdefault(_n, {
                "kind": "cli",
                "timeout": _spec.get("timeout", 1800),
                "note": _spec.get("note", ""),
            })


_CLI_PATH = os.path.join(HERE, "cli_backends.py")
_CLI_MTIME = None
_sync_cli_backends()'''

assert old in s, "cli backend bootstrap not found"
s = s.replace(old, new, 1)

# 在 stack_list 里先同步一次
old2 = '''        if name == "stack_list":
            b = a.get("backend")'''
new2 = '''        if name in ("stack_list", "stack_help", "stack_call", "stack_chain"):
            # 每次取注册表前先同步 cli_backends.py —— 见 _sync_cli_backends 的注释
            _sync_cli_backends()
        if name == "stack_list":
            b = a.get("backend")'''
assert old2 in s
s = s.replace(old2, new2, 1)

# 确保 import os / importlib 存在
if "\nimport importlib\n" not in s:
    if "\nimport os\n" in s:
        s = s.replace("\nimport os\n", "\nimport importlib\nimport os\n", 1)
    else:
        raise SystemExit("no `import os` anchor")

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
