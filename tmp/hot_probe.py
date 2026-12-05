# -*- coding: utf-8 -*-
"""热加载三层探针：测清楚"现在到底哪一层不是热的"，再决定改什么。

三层:
  L1 注册表  ops/cli_backends.py   —— stack_mcp 按 mtime reload
  L2 驱动    ops/*-batch.py, ida-lib.py —— 每次调用起新进程，天生热
  L3 服务本体 ops/stack_mcp.py      —— 进程启动时 import，改动要重启
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OPS = os.path.join(os.path.dirname(HERE), "ops")

WATCH = [
    "cli_backends.py",
    "stack_mcp.py",
    "recli.py",
    "bn-batch.py",
    "jeb-batch.py",
    "jadx-batch.py",
    "ghidra-batch.py",
    "ida-lib.py",
    "ida-batch.py",
]


def main():
    rows = []
    for name in WATCH:
        p = os.path.join(OPS, name)
        if not os.path.isfile(p):
            rows.append({"file": name, "exists": False})
            continue
        st = os.stat(p)
        rows.append({
            "file": name,
            "exists": True,
            "mtime": st.st_mtime,
            "size": st.st_size,
            "layer": ("L1" if name == "cli_backends.py"
                      else "L3" if name == "stack_mcp.py"
                      else "L2"),
        })
    print(json.dumps(rows, ensure_ascii=False, indent=1))

    # L1 是否真的热：import 两次，看 CLI_BACKENDS 是不是活的
    sys.path.insert(0, OPS)
    import cli_backends
    n1 = len(cli_backends.CLI_BACKENDS)
    print("\nL1 CLI_BACKENDS backends:", n1)
    print("L1 PASSTHROUGH_FLAGS keys:", len(cli_backends.PASSTHROUGH_FLAGS))
    print("L1 has flags_for:", hasattr(cli_backends, "flags_for"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
