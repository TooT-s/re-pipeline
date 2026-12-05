# -*- coding: utf-8 -*-
"""决定性实验（修正版）：UC 复用的内存快照成本。

unicorn 2.1.4 的 uc.mem_regions() 返回 (begin, end, perms) 元组，end 是
闭区间 —— 上一版用 r.begin/r.end 属性访问，异常被吞掉，量到的 0.0ms 是假的。
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402
from unicorn import UcError  # noqa: E402

BASE = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a")


def regions(uc):
    out = []
    for r in uc.mem_regions():
        b, e = r[0], r[1]
        out.append((b, e - b + 1))
    return out


for name in ("libSmartPlayer.so", "libflutter.so"):
    p = os.path.join(BASE, name)
    if not os.path.exists(p):
        continue
    e = L.Elf(p)
    uc = L.build_uc(e, 20000, 0)
    rs = regions(uc)
    total = sum(s for _, s in rs)
    print("=== %s ===" % name)
    print("  regions=%d  已映射总量=%.1f MB" % (len(rs), total / 1e6))
    if not rs:
        print("  regions 仍为空，跳过")
        continue

    t0 = time.perf_counter()
    snap = []
    for b, s in rs:
        try:
            snap.append((b, bytes(uc.mem_read(b, s))))
        except UcError:
            pass
    t_snap = time.perf_counter() - t0
    got = sum(len(x[1]) for x in snap)

    t0 = time.perf_counter()
    for b, buf in snap:
        try:
            uc.mem_write(b, buf)
        except UcError:
            pass
    t_restore = time.perf_counter() - t0

    L.reloc_plan(e)
    t0 = time.perf_counter()
    for _ in range(5):
        L.build_uc(e, 20000, 0)
    t_build = (time.perf_counter() - t0) / 5

    print("  实读 %.1f MB" % (got / 1e6))
    print("  快照 = %7.1f ms | 还原 = %7.1f ms | 合计 %7.1f ms"
          % (t_snap * 1000, t_restore * 1000, (t_snap + t_restore) * 1000))
    print("  build_uc = %7.1f ms  (当前做法)" % (t_build * 1000))
    print("  => %s" % ("复用无意义" if (t_snap + t_restore) > t_build
                       else "复用仍有价值"))
    print()
