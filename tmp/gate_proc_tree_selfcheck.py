#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""自检：gate_proc_tree 的判据能不能真的抓到缺陷？

gate 全 PASS 有两种可能：
  (a) 代码是对的；
  (b) gate 根本没在测东西。

区分方法只有一种：**故意把代码改坏**，看 gate 是否变红。
三个变异体（全部在临时副本上做，不碰真文件）：

  M1  去掉 _reap_orphans 调用  -> A/C 必须 fail（正常退出/崩溃的残留回来了）
  M2  超时分支退回 proc.kill() -> B 必须 fail（孙进程还在）
  M3  只改一行注释（对照）      -> 四段全 pass（证明变异机器本身不产生噪声）

变异用文本替换，替换点用「必须恰好命中一次」断言，命中 0 次或多次都算变异失败
—— 否则代码一改，变异体就静默变成空操作，自检变成了安慰剂。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OPS = os.path.join(REPO, "ops")
SCRIPT = os.path.join(REPO, "tmp", "gate_proc_tree.py")
sys.stdout.reconfigure(encoding="utf-8")

MUTATIONS = [
    ("M1 不去收正常退出后的孤儿", [
        ("                killed = killed + _reap_orphans(proc.pid, since=t0)",
         "                pass  # MUTATED: 不收孤儿"),
    ]),
    ("M2 超时分支只杀直接子进程", [
        ("                killed = _kill_tree(proc)",
         "                killed = [proc.pid]; proc.kill()  # MUTATED"),
    ]),
    # M4/M5 专门打 E 段（证据完整性）。A-D 段只看「进程有没有被收掉」，
    # 而 killed_pids 报空的时候进程其实收得干干净净 —— 旧 gate 全绿。
    # 没有这两条变异，E 段就是没被验证过的自说自话。
    ("M4 不记孙进程 -> E2 必须 fail", [
        ("    killed.extend([p.pid for p in children])\n    if parent is not None",
         "    pass  # MUTATED: 不记孙进程\n    if parent is not None"),
    ]),
    ("M5 不记直接子进程 -> E1/E2 必须 fail", [
        ("    killed.extend([p.pid for p in children])\n"
         "    if parent is not None and parent.pid not in killed:\n"
         "        killed.append(parent.pid)",
         "    killed.extend([p.pid for p in children])  # MUTATED: 不记父进程"),
    ]),
    ("M3 对照：只改注释", [
        ("    t0 = time.time()\n    # DEVNULL 而不是 pipe",
         "    t0 = time.time()\n    # DEVNULL 而不是 pipe (mutated-comment)"),
    ]),
]


def mutate(src_text, edits, label):
    """在一份源码上应用 edits；每处必须恰好命中一次。返回新文本或 None。"""
    out = src_text
    for old, new in edits:
        n = out.count(old)
        if n != 1:
            print("    [变异失败] %s: 锚点命中 %d 次（要求恰好 1 次）"
                  % (label, n))
            return None
        out = out.replace(old, new)
    return out


def run_gate(workdir):
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONPATH"] = os.path.join(workdir, "ops")
    # gate 里 sys.path.insert(0, OPS) 用的是它自己算出来的上级目录，
    # 所以直接把 gate 复制进 workdir/tmp 即可让它用变异后的 ops。
    try:
        p = subprocess.run([sys.executable,
                            os.path.join(workdir, "tmp", "gate_proc_tree.py")],
                           capture_output=True, env=env, timeout=180)
    except subprocess.TimeoutExpired:
        return None, "gate 超时 180s"
    text = (p.stdout + p.stderr).decode("utf-8", "replace")
    return p.returncode, text


def main():
    with open(os.path.join(OPS, "recli.py"), encoding="utf-8") as fh:
        orig = fh.read()

    results = []
    for label, edits in MUTATIONS:
        print("\n=== %s ===" % label)
        mutated = mutate(orig, edits, label)
        if mutated is None:
            results.append((label, "SKIP",
                            "锚点不存在，变异没做出来（这是自检自身的失败）"))
            continue

        work = tempfile.mkdtemp(prefix="selfcheck-tree-")
        try:
            os.makedirs(os.path.join(work, "ops"))
            os.makedirs(os.path.join(work, "tmp"))
            # 复制整个 ops（驱动会互相 import）
            for name in os.listdir(OPS):
                src = os.path.join(OPS, name)
                if os.path.isfile(src):
                    shutil.copy2(src, os.path.join(work, "ops", name))
            with open(os.path.join(work, "ops", "recli.py"), "w",
                      encoding="utf-8") as fh:
                fh.write(mutated)
            shutil.copy2(SCRIPT, os.path.join(work, "tmp", "gate_proc_tree.py"))

            rc, text = run_gate(work)
            if rc is None:
                results.append((label, "SKIP", text))
                print("    gate 没跑完: %s" % text)
                continue
            # M3 对照必须 rc=0；其余变异必须 rc!=0
            want_fail = not label.startswith("M3")
            ok = (rc != 0) if want_fail else (rc == 0)
            verdict = "pass" if ok else "fail"
            detail = "gate rc=%d（期望 %s）" % (
                rc, "非 0" if want_fail else "0")
            results.append((label, verdict, detail))
            print("    %s  %s" % ("[符合预期]" if ok else "[不符合预期]", detail))
            tail = [ln for ln in text.splitlines()
                    if ln.startswith("[FAIL]") or ln.startswith("[PASS]")
                    or ln.startswith("pass=")]
            for ln in tail[:8]:
                print("      " + ln)
            # 变异「必须打在某个具体判据上」：M4/M5 是 E 段专用，
            # 若它们只让 A-D 变红，说明 E 段其实没起作用（或者锚点漂了）。
            if label.startswith("M4") or label.startswith("M5"):
                hit_e = [ln for ln in text.splitlines()
                         if ln.startswith("[FAIL] E")]
                if not hit_e:
                    results[-1] = (label, "fail",
                                   "E 段没变红 —— 变异打在别处了")
                    print("      [不符合预期] E 段没变红")
        finally:
            shutil.rmtree(work, ignore_errors=True)

    print("\n" + "-" * 78)
    bad = [r for r in results if r[1] != "pass"]
    for label, verdict, detail in results:
        print("  %-32s %-5s %s" % (label, verdict, detail))
    print("-" * 78)
    if bad:
        print("自检失败：%d 项" % len(bad))
        return 1
    print("自检通过：gate 的判据能抓到缺陷，且对照变异不产生噪声")
    return 0


if __name__ == "__main__":
    sys.exit(main())
