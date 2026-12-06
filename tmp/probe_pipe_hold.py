#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""证明 run_backend 超时路径的真实机制（不依赖 capa，2 秒内可控）。

假设 H：`subprocess.run(argv, timeout=T)` 超时后只 kill **直接子进程**；
孙进程若继承了 stdout/stderr 管道句柄且还在跑，`communicate()` 读不到 EOF，
于是**它自己也会一直阻塞** —— 调用方拿到的不是 `timed_out=True`，而是"卡住"。

这台机器上 2026-12-06 的现场：
  capa.exe(21112) -> capa.exe(31352)，两棵树 RSS 8.66 GB / 16.8 GB 机器，
  内存冲到 97.8%，驱动 `--timeout 900` 在 900 s 后**没有返回**（外层 shell
  `timeout 900` 才把它切断，rc=124）。

本脚本用两个 python 进程复现同一形状，全程 < 20 s，用完即清。
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

sys.stdout.reconfigure(encoding="utf-8")

PY = sys.executable
# 父进程：派生一个孙进程（继承管道），自己睡很久
PARENT = (
    "import subprocess, sys, time\n"
    "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
    "print('parent: grandchild spawned', flush=True)\n"
    "time.sleep(60)\n"
)


def token_procs():
    """找本脚本派生的孙进程（按 'time.sleep(60)' 的命令行特征）。"""
    import psutil
    out = []
    for p in psutil.process_iter(["pid", "ppid", "cmdline"]):
        try:
            cl = " ".join(p.info.get("cmdline") or [])
            if "time.sleep(60)" in cl:
                out.append(p.info["pid"])
        except Exception:                                    # noqa: BLE001
            continue
    return out


def main():
    print("=== 1. 用 subprocess.run(timeout=2) 复现 ===")
    t0 = time.time()
    verdict = "?"
    try:
        subprocess.run([PY, "-c", PARENT], timeout=2,
                       capture_output=True, stdin=subprocess.DEVNULL)
        verdict = "returned normally in %.1fs" % (time.time() - t0)
    except subprocess.TimeoutExpired:
        verdict = "raised TimeoutExpired in %.1fs" % (time.time() - t0)
    elapsed = time.time() - t0
    print("   结果: %s" % verdict)
    print("   实耗: %.1fs (期望 ~2s；>10s 即证明 kill 后仍被孙进程的管道拖住)"
          % elapsed)
    left = token_procs()
    print("   残留孙进程: %s" % (left or "无"))

    print("\n=== 2. 清理 ===")
    import psutil
    for pid in left:
        try:
            psutil.Process(pid).kill()
        except Exception:                                    # noqa: BLE001
            pass
    time.sleep(0.8)
    print("   清理后残留: %s" % (token_procs() or "无"))

    print("\n=== 结论 ===")
    if elapsed > 10:
        print("   已证实：kill 直接子进程不足以让 communicate() 返回；")
        print("   孙进程持有管道写端，读端永远等不到 EOF。")
    else:
        print("   未复现：%.1fs 内返回，说明该路径没被孙进程拖住。" % elapsed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
