# -*- coding: utf-8 -*-
"""gate 2：执行级等价 —— 改动后 build_uc 与改动前语义必须逐函数一致。

参照基线不靠记忆：用 master 分支 checkout 出来的旧版模块跑同一批函数，
两边比对 (insn 数, run 状态, 返回寄存器 x0/x1, 已写地址集合)。
"""
import os
import sys
import subprocess
import json

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402

BASE = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a")
CASES = [
    ("libSmartPlayer.so", 24),
    ("libflutter.so", 24),
]


def probe():
    out = {}
    for name, n in CASES:
        p = os.path.join(BASE, name)
        if not os.path.exists(p):
            continue
        e = L.Elf(p)
        starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))[:n]
        rows = []
        for a in starts:
            try:
                r = L.emulate(e, a, [], 6000)
                rows.append({
                    "a": a,
                    "insn": r.get("insn", 0),
                    "run": r.get("run"),
                    "ret": r.get("ret"),
                    "nw": len(r.get("writes") or []),
                    "nstr": len(r.get("strings") or []),
                })
            except Exception as ex:
                rows.append({"a": a, "err": "%s: %s" % (type(ex).__name__, str(ex)[:60])})
        out[name] = rows
    return out


if __name__ == "__main__":
    print(json.dumps(probe(), sort_keys=True))
