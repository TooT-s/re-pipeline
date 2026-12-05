# -*- coding: utf-8 -*-
"""诊断：崩溃是 build_uc 的累积，还是 emulate 里的 hook 闭包循环引用？

三组对照（每组都在独立子进程里跑，父进程记录退出码与 RSS 峰值）：
  A. 只 build_uc()   x N —— 不执行任何代码
  B. build_uc + emulate(极短函数) x N
  C. build_uc + emulate + 显式 del + gc.collect() x N

若 A 就崩，是映射/内存；若只有 B 崩而 C 不崩，是 Uc 没被回收。
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")

CASES = {
    "A_build_only": r'''
import sys, os, json
sys.path.insert(0, os.path.join(%r, "ops"))
from uc_batch_lib import Elf, build_uc
e = Elf(sys.argv[1]); N = int(sys.argv[2])
for i in range(N):
    uc = build_uc(e, 100)
    uc = None
print(json.dumps({"done": N}))
''',
    "B_build_emulate": r'''
import sys, os, json
sys.path.insert(0, os.path.join(%r, "ops"))
from uc_batch_lib import Elf, emulate
e = Elf(sys.argv[1]); N = int(sys.argv[2])
cands = sorted(e.syms.values())[:N]
for a in cands:
    r = emulate(e, a, [], 2000)
print(json.dumps({"done": len(cands)}))
''',
    "C_with_gc": r'''
import sys, os, json, gc
sys.path.insert(0, os.path.join(%r, "ops"))
from uc_batch_lib import Elf, emulate
e = Elf(sys.argv[1]); N = int(sys.argv[2])
cands = sorted(e.syms.values())[:N]
for i, a in enumerate(cands):
    r = emulate(e, a, [], 2000)
    r = None
    if i %% 10 == 0:
        gc.collect()
print(json.dumps({"done": len(cands)}))
''',
    "D_build_emulate_noexec": r'''
import sys, os, json
sys.path.insert(0, os.path.join(%r, "ops"))
from uc_batch_lib import Elf, build_uc
e = Elf(sys.argv[1]); N = int(sys.argv[2])
for i in range(N):
    uc = build_uc(e, 100)
print(json.dumps({"done": N}))
''',
}


def main():
    elf = sys.argv[1]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 300
    out = {}
    for name, body in CASES.items():
        src = body % ROOT if "%r" in body else body
        # 修 % 转义
        src = src.replace("%%", "%")
        p = subprocess.run([sys.executable, "-c", src, elf, str(n)],
                           capture_output=True, timeout=1800)
        tail = (p.stdout or b"").decode("utf-8", "ignore").strip()[-200:]
        err = (p.stderr or b"").decode("utf-8", "ignore").strip()[-200:]
        out[name] = {"rc": p.returncode, "out": tail, "err": err}
        print("%-24s rc=%-12s %s" % (name, p.returncode, tail or err), flush=True)
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
