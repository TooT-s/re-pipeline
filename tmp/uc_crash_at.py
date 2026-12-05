# -*- coding: utf-8 -*-
"""精确定位累积崩溃的迭代序号与函数名。

B 组（300 次 emulate）必崩，但逐个独立跑全过 —— 说明是第 N 次时
前面 N-1 次留下的某个状态让第 N 次自己崩。打印迭代序号即可定位。
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")

CHILD = r'''
import sys, os, gc
sys.path.insert(0, os.path.join(r"ROOT", "ops"))
from uc_batch_lib import Elf, emulate

elf, N, maxi = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
e = Elf(elf)
cands = sorted(e.syms.items(), key=lambda kv: kv[1])[:N]
for i, (name, a) in enumerate(cands):
    print("%d %x %s" % (i, a, name[:60]), flush=True)
    try:
        r = emulate(e, a, [], maxi)
    except Exception as ex:
        print("  PYEXC %s" % type(ex).__name__, flush=True)
print("ALLDONE", flush=True)
'''.replace("ROOT", ROOT)


def main():
    elf = sys.argv[1]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 300
    maxi = int(sys.argv[3]) if len(sys.argv) > 3 else 2000
    p = subprocess.run([sys.executable, "-u", "-c", CHILD, elf, str(n), str(maxi)],
                       capture_output=True, timeout=3600)
    out = (p.stdout or b"").decode("utf-8", "ignore").splitlines()
    print("rc=%s  lines=%d" % (p.returncode, len(out)))
    for line in out[-6:]:
        print("   ", line)
    err = (p.stderr or b"").decode("utf-8", "ignore").strip()[-300:]
    if err:
        print("stderr:", err)


if __name__ == "__main__":
    main()
