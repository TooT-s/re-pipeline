# -*- coding: utf-8 -*-
"""在指定模块路径下跑执行签名，供 gate 比对。

用法: python probe_exec_sig2.py <module_dir> <out.json>
"""
import os
import sys
import json

HERE = os.path.dirname(os.path.abspath(__file__))
mod_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "ops")
out_path = sys.argv[2] if len(sys.argv) > 2 else None

sys.path.insert(0, mod_dir)
import uc_batch_lib as L  # noqa: E402

BASE = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a")
CASES = [("libSmartPlayer.so", 24), ("libflutter.so", 24)]

out = {"module": L.__file__, "so": {}}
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
            rows.append([a, r.get("insn", 0), r.get("run"),
                         r.get("ret"), len(r.get("writes") or []),
                         len(r.get("strings") or [])])
        except Exception as ex:
            rows.append([a, -1, "EXC:%s" % type(ex).__name__, None, 0, 0])
    out["so"][name] = rows

txt = json.dumps(out, sort_keys=True)
if out_path:
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(txt)
    print("wrote %s  module=%s" % (out_path, L.__file__))
else:
    print(txt)
