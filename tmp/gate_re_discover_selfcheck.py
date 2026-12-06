#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate 自检（re_discover）：把修复逐个退回，确认 gate 真的会红。

一个 gate 如果在「代码退回旧形态」时仍然 PASS，它测的就不是那个缺陷。
这里用**变异副本**：把 ops/re_discover.py 复制到临时目录，按变异规则改文本，
再让 gate 对副本跑。

三个变异：
  M1 去掉 --help 分支          → A 段必须 FAIL（退回 11 分钟无输出）
  M2 去掉 TCP 预检             → D 段必须 FAIL（死端口上重新付 1s+2s）
  M3 不改（对照）              → 必须 PASS

M1 的超时是 60 s，而旧行为是 11 分钟，所以 A 段会以「--help 超时」报 FAIL；
这正是要抓的行为。为控制总耗时，M1 的 gate 运行用 case A 的 60 s 超时即可。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OPS = os.path.join(ROOT, "ops")
GATE = os.path.join(HERE, "gate_re_discover.py")
SRC = os.path.join(OPS, "re_discover.py")
PY = sys.executable or "python"

# 只跑指定段的迷你 gate：把 gate 源码里的 main() 调用替换掉。
MINI = r'''
import sys, importlib.util
spec = importlib.util.spec_from_file_location("g", r"%s")
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
g.case_%s()
print("MINIFAIL", len(g.FAILS))
'''


def make_variant(td, mutate):
    dst = os.path.join(td, "re_discover.py")
    shutil.copy2(SRC, dst)
    src = open(dst, encoding="utf-8").read()
    src2 = mutate(src)
    if src2 == src:
        raise RuntimeError("变异没有改变任何文本")
    open(dst, "w", encoding="utf-8", newline="").write(src2)
    return dst


def run_mini(td, case, timeout=200):
    prog = os.path.join(td, "_mini_%s.py" % case)
    open(prog, "w", encoding="utf-8").write(MINI % (GATE, case))
    # 关键：把 gate 的对象指向变异副本。不设这个变量，gate 仍然测真实文件，
    # 变异就永远抓不到（第一版正是这个错）。
    env = dict(os.environ)
    env["RE_DISCOVER_SCRIPT"] = os.path.join(td, "re_discover.py")
    try:
        p = subprocess.run([PY, prog], cwd=ROOT, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=timeout, env=env)
        out = p.stdout.decode("utf-8", "replace")
        return p.returncode, out
    except subprocess.TimeoutExpired:
        return None, "TIMEOUT"


def mutate_no_help(src):
    # 让 --help 不再被识别：把判断条件改成永不成立
    old = 'if not argv or argv[0] in ("-h", "--help", "help"):'
    return src.replace(old, 'if False:')


def mutate_no_tcp_precheck(src):
    old = """        if not tcp_open(p, timeout=PROBE_CONNECT_TIMEOUT):
            return None
"""
    if old not in src:
        raise RuntimeError("找不到 TCP 预检代码块")
    return src.replace(old, "")


def check(name, td, case, expect_fail):
    rc, out = run_mini(td, case)
    nfail = 0
    for ln in out.splitlines():
        if ln.startswith("MINIFAIL"):
            nfail = int(ln.split()[1])
    got_fail = nfail > 0
    if expect_fail:
        verdict = "OK" if got_fail else "**不符**"
        print("[%s] %s  ->  %s   (FAIL 计数=%d)" % (name, case, verdict, nfail))
        for ln in out.splitlines():
            if "  FAIL  " in ln:
                print("      %s" % ln.strip())
        return got_fail
    verdict = "OK" if not got_fail else "**不符**"
    print("[%s] %s  ->  %s   (FAIL 计数=%d)" % (name, case, verdict, nfail))
    return not got_fail


def main():
    print("gate 自检（re_discover）")
    print("=" * 60)
    problems = 0

    td = tempfile.mkdtemp(prefix="rd_m3_")
    try:
        make_variant(td, lambda s: s + chr(10) + chr(35) + " gate-control" + chr(10))
        if not check("M3 未改动（对照）", td, "a", expect_fail=False):
            problems += 1
        check("M3 未改动（对照）", td, "d", expect_fail=False)
    finally:
        shutil.rmtree(td, ignore_errors=True)

    td = tempfile.mkdtemp(prefix="rd_m1_")
    try:
        make_variant(td, mutate_no_help)
        if not check("M1 去掉 --help 分支", td, "a", expect_fail=True):
            problems += 1
    finally:
        shutil.rmtree(td, ignore_errors=True)

    td = tempfile.mkdtemp(prefix="rd_m2_")
    try:
        make_variant(td, mutate_no_tcp_precheck)
        if not check("M2 去掉 TCP 预检", td, "d", expect_fail=True):
            problems += 1
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print("=" * 60)
    if problems:
        print("FAIL  %d 个变异未被正确处理" % problems)
        return 1
    print("PASS  三个变异全部符合预期")
    return 0


if __name__ == "__main__":
    sys.exit(main())
