# -*- coding: utf-8 -*-
"""定位哪一个 sweep 候选会让 unicorn 硬崩（0xC0000005，Python 捕不到）。

策略：父进程枚举候选 → 每个候选 fork 一个子进程单独跑 → 记录子进程退出码。
Python 层的 UcError 能被 try/except 接住；这种硬崩接不住，所以必须隔离进程。

用法：
  python tmp/sweep_bisect.py <elf> [--budget N] [--max-insn N] [--filter S]
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))

CHILD = r'''
import json, os, sys
sys.path.insert(0, os.path.join(%r, "..", "ops"))
from uc_batch_lib import Elf, emulate, fmt_addr

e = Elf(sys.argv[1])
addr = int(sys.argv[2], 0)
max_insn = int(sys.argv[3])
try:
    r = emulate(e, addr, [], max_insn)
    print(json.dumps({"run": r.get("run"), "insn": r.get("insn")}))
except Exception as ex:
    print(json.dumps({"run": "PYEXC", "err": "%%s: %%s" %% (type(ex).__name__, str(ex)[:100])}))
''' % HERE


def list_candidates(elf, eh, filt, budget):
    from uc_batch_lib import Elf
    e = Elf(elf)
    cands = []
    if eh:
        cands = sorted(e.recover_eh())
    else:
        for name, addr in sorted(e.syms.items(), key=lambda kv: kv[1]):
            if filt and filt.lower() not in name.lower():
                continue
            cands.append(addr)
    if budget and len(cands) > budget:
        step = max(1, len(cands) // budget)
        cands = cands[::step][:budget]
    return cands


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("elf")
    ap.add_argument("--budget", type=int, default=300)
    ap.add_argument("--max-insn", type=int, default=20000)
    ap.add_argument("--filter", default="")
    ap.add_argument("--eh", action="store_true")
    ap.add_argument("--stop-first", action="store_true", default=True)
    a = ap.parse_args()

    cands = list_candidates(a.elf, a.eh, a.filter, a.budget)
    print("candidates: %d" % len(cands), flush=True)

    bad, ok, other = [], 0, 0
    for i, addr in enumerate(cands):
        p = subprocess.run([sys.executable, "-c", CHILD, a.elf,
                            hex(addr), str(a.max_insn)],
                           capture_output=True, timeout=600)
        if p.returncode == 0:
            ok += 1
            continue
        if p.returncode == -1073741819 or p.returncode == 3221225477:
            bad.append({"addr": hex(addr), "rc": "ACCESS_VIOLATION"})
            print("  CRASH %s" % hex(addr), flush=True)
            if a.stop_first:
                break
        else:
            other += 1
            err = (p.stderr or b"").decode("utf-8", "ignore").strip()[-120:]
            if other <= 3:
                print("  rc=%s %s %s" % (p.returncode, hex(addr), err), flush=True)
        if (i + 1) % 25 == 0:
            print("  ...%d/%d ok=%d bad=%d" % (i + 1, len(cands), ok, len(bad)),
                  flush=True)

    print(json.dumps({"tried": len(cands), "ok": ok, "crashes": bad,
                      "other": other}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
