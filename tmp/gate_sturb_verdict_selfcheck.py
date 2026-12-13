# -*- coding: utf-8 -*-
"""gate 的判据自检：本 gate 必须能**抓到**一次真正的 fail/partial。

方法：在临时副本里故意注入三种错误，确认每一种都会让 gate 报 FAIL：
  M1 把 n_delta 分支删掉      -> A/B/F 会变 partial（判据退化）
  M2 把 filter 分支删掉        -> D 会变 partial
  M3 让 sturb_scan 永远返回 0  -> C 会变 fail
不修改工作树文件，全部在 tmp/ 的副本里做。
"""
import io
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.stdout.reconfigure(encoding="utf-8")

PY = "D:/python.exe"


def mutate(dst, name, fn):
    """把 ops/ 复制到 dst/ops，对 name 施加 fn，返回 dst。"""
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(os.path.join(ROOT, "ops"), os.path.join(dst, "ops"),
                    ignore=shutil.ignore_patterns("logs", "evidence",
                                                  "__pycache__", "*.i64",
                                                  "dsh-asar-dump", ".hr"))
    p = os.path.join(dst, "ops", name)
    d = io.open(p, encoding="utf-8").read()
    d2 = fn(d)
    assert d2 != d, "变异没有生效：%s" % name
    io.open(p, "w", encoding="utf-8", newline="").write(d2)
    return dst


def m1(d):
    # 删掉 n_delta 的 not_applicable 分支，退回「有连续段就算可疑」
    return re.sub(
        r'    elif not r\.get\("n_delta"\):\n(?:.*\n)*?'
        r'            % \(r\.get\("funcs_with_runs"\), r\.get\("runs"\)\)\)\n',
        '', d, count=1)


def m2(d):
    return re.sub(
        r'    elif r\["n"\] == 0:\n        ev\.assert_not_applicable\(\n'
        r'            "--filter 匹配",\n(?:.*\n)*?            % \(n_raw, args\.filter\)\)\n',
        '', d, count=1)


def m3(d):
    # sturb_scan 永远返回空 found
    return d.replace('    found.sort(key=lambda f: -f["score"])',
                     '    found = []\n    found.sort(key=lambda f: -f["score"])', 1)


def run_gate(root):
    p = subprocess.run([PY, os.path.join(HERE, "gate_sturb_verdict.py"),
                        "--root", root], capture_output=True, cwd=root)
    return p.returncode, p.stdout.decode("utf-8", "replace")


def main():
    print("=== 判据自检：本 gate 能否抓到注入的错误 ===\n")
    results = []
    for tag, name, fn in (("M1 删 n_delta 分支", "uc-batch.py", m1),
                          ("M2 删 filter 分支", "uc-batch.py", m2),
                          ("M3 scan 恒空", "uc_batch_lib.py", m3)):
        dst = os.path.join(HERE, "mut", tag.split()[0])
        try:
            mutate(dst, name, fn)
        except AssertionError as ex:
            print("[SKIP] %-20s %s" % (tag, ex))
            results.append(None)
            continue
        rc, out = run_gate(dst)
        caught = rc != 0
        print("[%s] %-20s gate rc=%d %s"
              % ("PASS" if caught else "FAIL", tag, rc,
                 "（gate 抓到了）" if caught else "（gate 没抓到，判据无效）"))
        for line in out.splitlines():
            if line.startswith("[FAIL]"):
                print("        %s" % line.strip())
        results.append(caught)

    live = [r for r in results if r is not None]
    allc = live and all(live)
    print("\n判据自检：%d 个变异，抓到 %d 个 -> %s"
          % (len(live), sum(1 for r in live if r), "PASS" if allc else "FAIL"))
    return 0 if allc else 1


if __name__ == "__main__":
    sys.exit(main())
