# -*- coding: utf-8 -*-
"""预打补丁方案：把 reloc 直接写进段数据副本，build_uc 只写一次段。

前提与等价性：
  1. 桩地址按"首次出现顺序"分配 -> 必须对 plan 顺序做一次确定性预处理，
     把 stub 地址固定下来，后续 build 直接复用，不再重新分配。
  2. stub 体由 install_stubs 单独写（mem_map 一块区域），与本方案无关。
  3. 只有 100% 目标落在段内时才启用（已实测两样本都是）。

先做原型并对照现有实现的输出完全一致，再谈接入。
"""
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "ops"))
import uc_batch_lib as L  # noqa: E402

BASE = os.path.join(ROOT, "frax", "phase3", "decoded", "lib", "arm64-v8a")


def make_patched_segs(e):
    """返回 (segs_with_patches, stubs, stats) —— 纯数据，不含 Uc。"""
    plan = L.reloc_plan(e)
    stats = {"internal": 0, "relative": 0, "extern": 0}
    want = {}
    stubs = {}
    # 先固定桩地址（按 plan 首次出现顺序，与 apply_relocs 完全一致）
    resolved = []
    for off, kind, val, nm in plan:
        if kind == "rel":
            stats["relative"] += 1
        elif kind == "int":
            stats["internal"] += 1
        else:
            a = want.get(nm)
            if a is None:
                a = L.STUB_BASE + len(want) * L.STUB_STRIDE
                want[nm] = a
                stubs[a] = nm
            val = a
            stats["extern"] += 1
        resolved.append((off, val))

    # 段数据副本（由大到小一次性打补丁，避免重复拷贝）
    segs = [(b, s, f, bytearray(d)) for (b, s, f, d) in e.segs if d]
    for off, val in resolved:
        packd = struct.pack("<Q", val)
        for idx, (b, s, f, buf) in enumerate(segs):
            if b <= off and off + 8 <= b + len(buf):
                o = off - b
                buf[o:o + 8] = packd
                break
    return [(b, s, f, bytes(buf)) for (b, s, f, buf) in segs], stubs, stats


def build_uc_patched(e, max_insn=20000):
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UcError
    segs, stubs, stats = e._patched
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for base, size, flags, data in segs:
        lo, hi = L.align_down(base), L.align_up(base + size)
        try:
            uc.mem_map(lo, hi - lo, L.UC_PROT_ALL)
        except UcError:
            pass
        try:
            uc.mem_write(base, data)
        except UcError:
            pass
    uc.mem_map(L.STACK_BASE, L.STACK_SIZE, L.UC_PROT_ALL)
    uc.mem_map(L.TLS_BASE, 0x10000, L.UC_PROT_ALL)
    uc.mem_map(L.SENTINEL, L.PAGE, L.UC_PROT_ALL)
    try:
        uc.mem_map(L.SCRATCH, L.SCRATCH_SIZE, L.UC_PROT_ALL)
        uc.mem_write(L.SCRATCH, b"A" * 4096)
    except UcError:
        pass
    uc.mem_write(L.TLS_BASE + 0x28, struct.pack("<Q", L.CANARY))
    uc.reg_write(L.UC_ARM64_REG_TPIDR_EL0, L.TLS_BASE)
    try:
        uc.mem_map(L.HEAP_BASE, L.HEAP_SIZE, L.UC_PROT_ALL)
    except UcError:
        pass
    L.install_stubs(uc, stubs)
    return uc


def best(fn, n=3):
    b = 1e9
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        b = min(b, time.perf_counter() - t0)
    return b * 1000


for name in ("libSmartPlayer.so", "libflutter.so"):
    p = os.path.join(BASE, name)
    if not os.path.exists(p):
        continue
    e = L.Elf(p)
    t_pre = best(lambda: make_patched_segs(e), 3) if not hasattr(e, "_patched") else 0
    if not hasattr(e, "_patched"):
        e._patched = make_patched_segs(e)
    segs, stubs, stats = e._patched

    cur = L.build_uc(e, 20000, 0)
    new = build_uc_patched(e, 20000)

    # 等价性：比较全部已映射区域在 reloc 槽上的字节 + 桩集合
    def reloc_bytes(uc):
        out = []
        for off, kind, val, nm in L.reloc_plan(e):
            try:
                out.append((off, uc.mem_read(off, 8)))
            except Exception:
                out.append((off, None))
        return out

    a, b = reloc_bytes(cur), reloc_bytes(new)
    same = a == b
    stub_same = set(new._stubs.keys()) == set(cur._stubs.keys()) if hasattr(cur, "_stubs") else None

    print("=== %s ===" % name)
    print("  预打包一次性      = %7.1f ms" % t_pre)
    print("  build_uc 现状     = %7.1f ms" % best(lambda: L.build_uc(e, 20000, 0)))
    print("  build_uc 预打包   = %7.1f ms" % best(lambda: build_uc_patched(e, 20000)))
    print("  reloc 槽字节一致  = %s  (%d 槽)" % (same, len(a)))
    print("  stats=%s stubs=%d" % (stats, len(stubs)))
    print()
