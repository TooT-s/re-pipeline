#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate: re_discover 的发现耗时、--help、编码、TCP 预检

四条判据各自对应一个**已经被实测证明为真**的缺陷，gate 做的是把
「以后有人改回去」这件事变成失败，而不是复述设计意图。

  A `--help` 必须 <5 s 返回 rc=0，且输出含「用法」。
     旧实现没有 --help 分支，落到 `discover_all()` 兜底 → 11 分钟无输出，
     被判定为挂死。判据用时间，因为"能返回"这件事已经成立过（11 分钟也是返回）。

  B `all` 必须 <40 s，且 stderr 上逐后端有进度行。
     旧实现 11 分钟且全程静默。两个判据分别抓"慢"与"哑"。

  C stdout/stderr 必须是合法 UTF-8。
     旧实现经管道写出 GBK 字节，任何 utf-8 解码的下游直接 UnicodeDecodeError。

  D TCP 预检必须真的在 HTTP 之前发生。
     这是 34.7 s → 15.8 s 的那一刀。判据不看耗时（会随机器漂移），而是计数：
     对同一批死端口，给 `tcp_open` 打桩，断言 HTTP 探测函数**一次都没被调**。

用法: python tmp/gate_re_discover.py
输出: 每条 PASS/FAIL，最后一行汇总；有任何 FAIL 时 exit 1。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OPS = os.path.join(ROOT, "ops")
# 被 gate 的对象可被覆盖：自检要把 ops/re_discover.py 替换成"变异副本"再跑。
# 2026-12-06：第一版这里写死真实路径，于是副本从未被测试，
# M1/M2 两个变异全部"未被抓到"——而那是自检失效，不是 gate 有效。
SCRIPT = os.environ.get("RE_DISCOVER_SCRIPT") or os.path.join(OPS, "re_discover.py")
PY = sys.executable or "python"

FAILS: list[str] = []


def ok(msg):
    print("  PASS  %s" % msg)


def fail(msg):
    print("  FAIL  %s" % msg)
    FAILS.append(msg)


def run(argv, timeout=120):
    t0 = time.time()
    try:
        p = subprocess.run(argv, cwd=ROOT, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout)
        return p, time.time() - t0
    except subprocess.TimeoutExpired:
        return None, time.time() - t0


# ── A: --help 快且正确 ────────────────────────────────────────────────────
def case_a():
    print("\n[A] --help 必须 <5 s 返回且含用法")
    p, dt = run([PY, SCRIPT, "--help"], timeout=60)
    if p is None:
        fail("--help 超时 60 s（旧行为：落到 discover_all 跑 11 分钟）")
        return
    if dt > 5:
        fail("--help 用了 %.1f s（阈值 5 s）" % dt)
    else:
        ok("--help %.2f s" % dt)
    if p.returncode != 0:
        fail("--help rc=%d（应 0；非 0 会被脚本判成出错）" % p.returncode)
    else:
        ok("rc=0")
    txt = p.stdout.decode("utf-8", "replace")
    if "用法" in txt and "re_discover" in txt:
        ok("输出含用法说明")
    else:
        fail("输出不含用法：%r" % txt[:120])


# ── B: all 要快，且不能哑 ─────────────────────────────────────────────────
def case_b():
    print("\n[B] all <40 s 且 stderr 有逐后端进度")
    p, dt = run([PY, SCRIPT, "all"], timeout=300)
    if p is None:
        fail("all 超时 300 s")
        return
    if dt < 40:
        ok("all %.2f s" % dt)
    else:
        fail("all %.1f s（阈值 40 s；旧实现 11 分钟）" % dt)
    err = p.stderr.decode("utf-8", "replace")
    n_prog = sum(1 for ln in err.splitlines() if ln.startswith("[") and "/8]" in ln)
    if n_prog == 8:
        ok("stderr 有 8 条进度行")
    else:
        fail("stderr 进度行 %d 条（应 8；旧实现 0 条，全程静默）" % n_prog)
    try:
        doc = json.loads(p.stdout.decode("utf-8"))
        if len(doc) == 8:
            ok("stdout 是 8 个后端的 JSON")
        else:
            fail("stdout JSON 只有 %d 个后端" % len(doc))
    except (UnicodeDecodeError, ValueError) as exc:
        fail("stdout 不是合法 UTF-8 JSON：%s" % exc)


# ── C: 编码 ───────────────────────────────────────────────────────────────
def case_c():
    print("\n[C] stdout/stderr 必须是合法 UTF-8（管道下也是）")
    for args, label in ((["--help"], "help"),
                        (["list"], "list"),
                        (["scan"], "scan")):
        p, dt = run([PY, SCRIPT] + args, timeout=120)
        if p is None:
            fail("%s 超时" % label)
            continue
        bad = None
        for nm, raw in (("stdout", p.stdout), ("stderr", p.stderr)):
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                bad = (nm, exc)
        if bad:
            fail("%s 的 %s 不是 UTF-8：%s（旧实现经管道出 GBK 字节）"
                 % (label, bad[0], bad[1]))
        else:
            ok("%s UTF-8 干净" % label)


# ── D: TCP 预检 ───────────────────────────────────────────────────────────
def case_d():
    print("\n[D] 死端口上，HTTP 探测必须一次都不发生（TCP 预检生效）")
    code = r'''
import sys, json
sys.path.insert(0, r"%s")   # 被测对象的目录，不是 ops/
import re_discover as R

calls = {"http": 0, "tcp": 0}
_orig_mcp = R.probe_mcp
_orig_bridge = R._probe_bridge_http
_orig_rest = R._probe_rest_jadx
_orig_tcp = R.tcp_open

def spy_mcp(*a, **k):
    calls["http"] += 1
    return None
def spy_bridge(*a, **k):
    calls["http"] += 1
    return None
def spy_rest(*a, **k):
    calls["http"] += 1
    return None
def spy_tcp(port, *a, **k):
    calls["tcp"] += 1
    return False          # 所有端口都当作关着

R.probe_mcp = spy_mcp
R._probe_bridge_http = spy_bridge
R._probe_rest_jadx = spy_rest
R.tcp_open = spy_tcp

# 缓存指向一个不存在的文件，逼 discover() 走端口段扫描（死端口最多的路径）
R.CACHE_PATH = r"%s"
import tempfile, os
R.CACHE_PATH = os.path.join(tempfile.mkdtemp(), "nostale.json")

snap = R.listening_ports_snapshot()
out = {}
for name in ("jeb", "burp"):
    R.discover(name, attempts=1, snapshot=snap)
    out[name] = dict(calls)
print(json.dumps({"calls": calls, "per": out}))
''' % (os.path.dirname(SCRIPT), os.path.join(OPS, "_gate_never_written.json"))
    with open(os.path.join(HERE, "_probe_tcp_gate.py"), "w", encoding="utf-8") as f:
        f.write(code)
    p, dt = run([PY, os.path.join(HERE, "_probe_tcp_gate.py")], timeout=180)
    if p is None:
        fail("探针超时")
        return
    try:
        doc = json.loads(p.stdout.decode("utf-8").strip().splitlines()[-1])
    except (UnicodeDecodeError, ValueError, IndexError) as exc:
        fail("探针输出不可解析：%s / %r" % (exc, p.stdout[-200:]))
        return
    calls = doc.get("calls") or {}
    if calls.get("tcp", 0) > 0:
        ok("tcp_open 被调用 %d 次（预检确实在跑）" % calls["tcp"])
    else:
        fail("tcp_open 一次都没被调 —— 预检没生效")
    if calls.get("http", 0) == 0:
        ok("HTTP 探测 0 次（死端口上不再付 1s+2s 超时）")
    else:
        fail("HTTP 探测 %d 次 —— 又在死端口上等超时了" % calls["http"])


def main():
    print("gate: re_discover 发现流程（耗时/进度/编码/预检）")
    print("script: %s" % SCRIPT)
    case_a()
    case_b()
    case_c()
    case_d()
    print("\n" + "=" * 60)
    if FAILS:
        print("FAIL  %d 项" % len(FAILS))
        for f in FAILS:
            print("  - %s" % f)
        return 1
    print("PASS  四项全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
