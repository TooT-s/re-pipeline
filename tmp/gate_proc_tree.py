#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate: run_backend 超时后，后端派生的**子进程树**是否被清掉。

## 为什么这件事必须先测

2026-12-06 实测：`cli-triage capa` 打一个 166.9 MB 的 UE4 Shipping.exe，
capa 自己起了子进程（`capa.exe 21112 -> capa.exe 31352`），两棵进程树
合计 RSS 8.66 GB，而机器只有 16.8 GB —— 用量冲到 97.8%，只剩 0.4 GB。
`run_backend` 用的是 `subprocess.run(argv, timeout=...)`，它在 TimeoutExpired
时只 kill **直接子进程**；孙进程原样留着继续跑、继续占内存。

这个 gate 用可控的替身（一个 python 父进程 + 一个 python 孙进程）复现，
不依赖 capa，也不真去啃 166 MB 的样本：

  A. 后端**正常退出** -> 一个残留进程都不该有
  B. 后端**超时**     -> 驱动应把整棵进程树收掉（这是本 gate 要立的规矩）
  C. 后端**崩溃**     -> 同上
  D. 前者**之外**的对照：手工 `subprocess.Popen` 不清理时，孙进程**确实**活着
     —— 证明本 gate 的观测手段能过、不是恒判"没有残留"

判据用「以唯一标记串作为命令行参数的进程是否还存在」，不靠进程名（同机另有
真 capa 在跑，按名字查会误判）。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time

OPS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ops")
REPO = os.path.dirname(OPS)
sys.path.insert(0, OPS)
sys.stdout.reconfigure(encoding="utf-8")

import psutil                                                    # noqa: E402
from recli import run_backend                                     # noqa: E402

PY = sys.executable
RESULTS = []


def check(name, ok, detail):
    RESULTS.append({"name": name, "verdict": "pass" if ok else "fail",
                    "detail": detail})
    print("[%s] %-46s %s" % ("PASS" if ok else "FAIL", name, detail))
    return ok


# ── 替身：父进程 sleep 之后退出；孙进程 sleep 很久 ────────────────────────
SCRIPT = r'''
import subprocess, sys, time
mode, token, grand = sys.argv[1], sys.argv[2], sys.argv[3]
# 孙进程：带唯一 token，长睡，作为"残留"的观测目标。
# E1 段（hang-solo）**故意不派生**，用来测"只有直接子进程"这条最常见、
# 也曾经恒报 killed_pids=[] 的路径。
if mode != "hang-solo" and mode != "ok-solo":
    subprocess.Popen([sys.executable, "-c",
                      "import time,sys; time.sleep(120)", token, grand])
if mode in ("hang", "hang-solo"):
    print("parent: hanging (grandchild=%s)" % (mode != "hang-solo"), flush=True)
    time.sleep(300)
elif mode == "crash":
    print("parent: spawning then crashing", flush=True)
    sys.exit(int("0xC0000005", 16) & 0xFF)   # 非零退出
else:
    print("parent: done", flush=True)
    time.sleep(0.4)
'''


def procs_with_token(token):
    """返回命令行里带 token 的进程列表（pid, name）。"""
    found = []
    for p in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            cl = p.info.get("cmdline") or []
            if any(token in str(a) for a in cl):
                found.append((p.info["pid"], p.info.get("name")))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return found


def wait_gone(token, timeout=6.0):
    """等 token 进程全部消失；返回最终残留列表。"""
    t0 = time.time()
    while time.time() - t0 < timeout:
        left = procs_with_token(token)
        if not left:
            return []
        time.sleep(0.2)
    return procs_with_token(token)


def kill_token(token):
    for pid, _ in procs_with_token(token):
        try:
            psutil.Process(pid).kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass


def main():
    tmp = tempfile.mkdtemp(prefix="gate-tree-")
    script = os.path.join(tmp, "backend.py")
    with open(script, "w", encoding="utf-8") as fh:
        fh.write(SCRIPT)

    # ── A: 正常退出 ────────────────────────────────────────────────
    tok_a = "gate-tree-ok-%d" % os.getpid()
    run = run_backend([PY, script, "ok", tok_a, tok_a], timeout=30)
    left = wait_gone(tok_a)
    check("A 正常退出后无残留",
          not left,
          "rc=%s 残留=%s" % (run.exit_code, left or "无"))
    kill_token(tok_a)

    # ── B: 超时 ───────────────────────────────────────────────────
    tok_b = "gate-tree-hang-%d" % os.getpid()
    t0 = time.time()
    run = run_backend([PY, script, "hang", tok_b, tok_b], timeout=3)
    elapsed = time.time() - t0
    left = wait_gone(tok_b, timeout=6.0)
    check("B 超时后整棵进程树被收掉",
          not left,
          "timed_out=%s 耗时=%.1fs 残留 pid=%s"
          % (getattr(run, "timed_out", None), elapsed,
             [p for p, _ in left] or "无"))
    kill_token(tok_b)

    # ── C: 崩溃退出 ────────────────────────────────────────────────
    tok_c = "gate-tree-crash-%d" % os.getpid()
    run = run_backend([PY, script, "crash", tok_c, tok_c], timeout=30)
    left = wait_gone(tok_c)
    check("C 崩溃退出后无残留",
          not left,
          "rc=%s 残留 pid=%s" % (run.exit_code, [p for p, _ in left] or "无"))
    kill_token(tok_c)

    # ── D: 阴性对照 —— 不清理时孙进程**必须**活着 ──────────────────
    tok_d = "gate-tree-ctl-%d" % os.getpid()
    raw = subprocess.Popen([PY, script, "hang", tok_d, tok_d],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    alive = procs_with_token(tok_d)
    # 只 kill 直接子进程，故意不管孙进程
    raw.kill()
    raw.wait(timeout=10)
    time.sleep(1.0)
    survivors = procs_with_token(tok_d)
    check("D 阴性对照：只杀直接子进程时孙进程仍活",
          len(alive) >= 2 and len(survivors) >= 1,
          "派生时见到 %d 个进程；只杀父进程后仍剩 %d 个（pid=%s）"
          % (len(alive), len(survivors), [p for p, _ in survivors]))
    kill_token(tok_d)

    # ── E: 证据完整性 —— killed_pids 必须报出「我动过谁」 ─────────────
    #
    # 2026-12-06 现场：这个 gate 的前四段全绿时，`killed_pids` 仍然是 `[]`。
    # 因为前四段只测「进程有没有被收掉」（结果），没测「收了有没有说」
    # （证据）。而「成功但没记账」正是本仓反复出现的故障模式：
    # 事后看 payload 会以为什么都没回收，进而怀疑杀进程根本没生效。
    #
    # 两种形态都要测，它们的代码路径不同：
    #   E1 只有直接子进程（最常见）—— 曾恒报 []
    #   E2 子进程又开了孙进程 —— 曾只报孙进程、漏父进程
    tok_e1 = "gate-tree-e1-%d" % os.getpid()
    run_e1 = run_backend([PY, script, "hang-solo", tok_e1, tok_e1], timeout=3)
    check("E1 单进程超时：killed_pids 报出直接子进程",
          bool(getattr(run_e1, "killed_pids", None)),
          "timed_out=%s killed_pids=%s"
          % (getattr(run_e1, "timed_out", None), getattr(run_e1, "killed_pids", None)))
    kill_token(tok_e1)

    tok_e2 = "gate-tree-e2-%d" % os.getpid()
    run_e2 = run_backend([PY, script, "hang", tok_e2, tok_e2], timeout=3)
    n_killed = len(getattr(run_e2, "killed_pids", None) or [])
    # 一个父 + 一个孙 = 至少 2 个 pid 必须出现在证据里
    check("E2 父子进程超时：killed_pids 报出整棵树",
          n_killed >= 2,
          "killed_pids=%s（期望 >=2）" % (getattr(run_e2, "killed_pids", None),))
    kill_token(tok_e2)

    # ── E3: 正常退出、且没有派生任何东西时，killed_pids 不该伪造 ──
    #
    # 注意必须用 ok-solo：普通的 ok 模式**会**派生孙进程，此时 reap 收掉它
    # 是正确行为、killed_pids 非空也是正确的。我第一版拿 ok 模式测这条，
    # gate 报 FAIL 而代码是对的 —— 判据本身选错了观测对象。
    tok_e3 = "gate-tree-e3-%d" % os.getpid()
    run_e3 = run_backend([PY, script, "ok-solo", tok_e3, tok_e3], timeout=30)
    check("E3 正常退出无派生：killed_pids 为空（不伪造回收）",
          not (getattr(run_e3, "killed_pids", None) or []),
          "rc=%s killed_pids=%s" % (run_e3.exit_code,
                                    getattr(run_e3, "killed_pids", None)))
    kill_token(tok_e3)

    fails = [r for r in RESULTS if r["verdict"] != "pass"]
    print("-" * 78)
    print("pass=%d fail=%d (总 %d)"
          % (len(RESULTS) - len(fails), len(fails), len(RESULTS)))
    if fails:
        print("\n失败:")
        for r in fails:
            print("  · %s -> %s" % (r["name"], r["detail"]))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
