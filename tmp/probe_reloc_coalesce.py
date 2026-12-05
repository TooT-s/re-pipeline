# -*- coding: utf-8 -*-
"""合并连续槽后实测 mem_write 次数与耗时。"""
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402


def coalesce(plan):
    """把一个 plan 里相邻 8 字节的槽合并成 (start_off, packed_bytes)。

    必须保持「就地覆盖」语义：不同 kind 的槽各写各的 8 字节，
    合并只是把多次 mem_write 变成一次，不能改变写入内容。
    """
    items = sorted(plan, key=lambda x: x[0])
    out = []
    cur_start = None
    cur_buf = bytearray()
    cur_end = None
    for off, kind, val, nm in items:
        blob = struct.pack("<Q", 0)  # 占位，实际值在下方分配
        out.append((off, kind, val, nm))
    return items


def apply_coalesced(uc, e, stub_for):
    plan = sorted(L.reloc_plan(e), key=lambda x: x[0])
    runs = []
    cur_off = None
    buf = bytearray()
    for off, kind, val, nm in plan:
        if kind == "stub":
            val = stub_for(nm)
        b = struct.pack("<Q", val)
        if cur_off is not None and off == cur_off + len(buf):
            buf.extend(b)
        else:
            if cur_off is not None:
                runs.append((cur_off, bytes(buf)))
            cur_off, buf = off, bytearray(b)
    if cur_off is not None:
        runs.append((cur_off, bytes(buf)))
    for off, blob in runs:
        uc.mem_write(off, blob)
    return len(runs), len(plan)


BASE = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a")
for name in ("libSmartPlayer.so", "libflutter.so"):
    p = os.path.join(BASE, name)
    if not os.path.exists(p):
        continue
    e = L.Elf(p)
    L.reloc_plan(e)                                    # 预热缓存
    uc = L.build_uc(e, 20000, 0)                        # 已带桩

    # 现状
    t0 = time.perf_counter()
    for _ in range(5):
        L.apply_relocs(uc, e)
    t_old = (time.perf_counter() - t0) / 5

    alloc = {}
    def stub_for(nm):
        if nm not in alloc:
            alloc[nm] = L.STUB_BASE + len(alloc) * L.STUB_STRIDE
        return alloc[nm]

    t0 = time.perf_counter()
    for _ in range(5):
        nr, ni = apply_coalesced(uc, e, stub_for)
    t_new = (time.perf_counter() - t0) / 5
    print("%-20s 现状 %6.1fms | 合并 %6.1fms  (%d 次 mem_write, %d 条目)  %.1fx"
          % (name, t_old * 1000, t_new * 1000, nr, ni, t_old / t_new))
