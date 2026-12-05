# -*- coding: utf-8 -*-
"""决定性实验：UC 复用的内存快照要多少钱？和现在 build_uc 的 32ms 比。

之前已证明 context_restore 只恢复寄存器、不恢复内存，会让下一个函数被
残留内存污染（B 跑过别的后只 28 条指令）。所以"复用"必须配内存还原。
这里量：全量内存快照 / 还原一次要多久。若 > 32ms，复用这条路就该放弃。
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
    """列出所有已映射区间。"""
    out = []
    try:
        for r in uc.mem_regions():
            out.append((r.begin, r.end - r.begin + 1))
    except Exception:
        pass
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

    # 全量快照
    t0 = time.perf_counter()
    snap = []
    for b, s in rs:
        try:
            snap.append((b, s, bytes(uc.mem_read(b, s))))
        except UcError:
            pass
    t_snap = time.perf_counter() - t0

    # 全量还原
    t0 = time.perf_counter()
    for b, s, buf in snap:
        try:
            uc.mem_write(b, buf)
        except UcError:
            pass
    t_restore = time.perf_counter() - t0

    # 换成"每函数新建 UC"的当前成本
    L.reloc_plan(e)
    t0 = time.perf_counter()
    for _ in range(5):
        L.build_uc(e, 20000, 0)
    t_build = (time.perf_counter() - t0) / 5

    print("  快照   = %7.1f ms" % (t_snap * 1000))
    print("  还原   = %7.1f ms" % (t_restore * 1000))
    print("  build  = %7.1f ms  (当前做法)" % (t_build * 1000))
    verdict = "复用无意义" if (t_snap + t_restore) > t_build else "复用仍有价值"
    print("  => 快照+还原 %.1f ms vs 新建 %.1f ms  => %s"
          % ((t_snap + t_restore) * 1000, t_build * 1000, verdict))
    print()
