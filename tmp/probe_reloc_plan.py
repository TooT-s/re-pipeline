# -*- coding: utf-8 -*-
"""验证「relocation 解析结果可缓存」：缓存后 build_uc 剩余成本是多少。

真代码改动只需要把 apply_relocs 的解析结果（off/type/symidx/addend/target）
预先算一次存起来，build_uc 只做 mem_write 与装桩。
"""
import os
import sys
import struct
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UcError  # noqa: E402

BASE = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a")
R_PLT, R_GLOB, R_REL, R_ABS = (L.R_AARCH64_JUMP_SLOT, L.R_AARCH64_GLOB_DAT,
                               L.R_AARCH64_RELATIVE, L.R_AARCH64_ABS64)


def plan_relocs(e):
    """一次性解析成纯数据计划：[(off, kind, value_or_name)]，不碰 Uc。"""
    plan = []
    dyn = e.elf.get_section_by_name(".dynsym")
    if dyn is None:
        return plan
    syms = [s for s in dyn.iter_symbols()]
    for sname, types in ((".rela.plt", (R_PLT,)),
                         (".rela.dyn", (R_PLT, R_GLOB, R_REL, R_ABS))):
        sec = e.elf.get_section_by_name(sname)
        if sec is None:
            continue
        raw = sec.data()
        cnt = len(raw) // 24
        if not cnt:
            continue
        vals = struct.unpack("<%dQ" % (cnt * 3), raw[:cnt * 24])
        for i in range(cnt):
            off, info, add = vals[i * 3], vals[i * 3 + 1], vals[i * 3 + 2]
            t = info & 0xFFFFFFFF
            if t not in types:
                continue
            if t == R_REL:
                if add:
                    plan.append((off, "abs", add, None))
                continue
            idx = info >> 32
            nm, stval = "", 0
            if 0 <= idx < len(syms):
                nm = syms[idx].name or ""
                stval = syms[idx]["st_value"]
            if stval:
                plan.append((off, "abs", stval, None))
            elif nm:
                plan.append((off, "stub", 0, nm))
    return plan


def apply_plan(uc, plan, stub_alloc, stats):
    buf = {}
    for off, kind, val, nm in plan:
        if kind == "abs":
            buf[off] = struct.pack("<Q", val)
            stats["abs"] += 1
        else:
            if nm not in stub_alloc:
                stub_alloc[nm] = L.STUB_BASE + len(stub_alloc) * L.STUB_STRIDE
            buf[off] = struct.pack("<Q", stub_alloc[nm])
            stats["stub"] += 1
    for off, b in buf.items():
        uc.mem_write(off, b)
    return stub_alloc


def map_segs(e):
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for base, size, flags, data in e.segs:
        lo, hi = L.align_down(base), L.align_up(base + size)
        try:
            uc.mem_map(lo, hi - lo, L.UC_PROT_ALL)
        except UcError:
            pass
        if data:
            try:
                uc.mem_write(base, data)
            except UcError:
                pass
    return uc


for name in ("libSmartPlayer.so", "libflutter.so"):
    p = os.path.join(BASE, name)
    if not os.path.exists(p):
        continue
    e = L.Elf(p)

    t0 = time.perf_counter()
    plan = plan_relocs(e)
    t_plan = time.perf_counter() - t0

    t0 = time.perf_counter()
    orig = L.build_uc(e, 20000, 0)
    t_orig = time.perf_counter() - t0
    o_stats = dict(orig.reloc_stats)

    # 缓存后的等价路径：map + apply_plan + 其余固定 map
    t0 = time.perf_counter()
    uc = map_segs(e)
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
    stats = {"abs": 0, "stub": 0}
    alloc = apply_plan(uc, plan, {}, stats)
    L.install_stubs(uc, {v: k for k, v in alloc.items()}) if hasattr(L, "install_stubs") else None
    t_new = time.perf_counter() - t0

    print("%-18s 原 build_uc=%7.1fms | plan 解析=%5.1fms(一次性) 新路径=%7.1fms"
          % (name, t_orig * 1000, t_plan * 1000, t_new * 1000))
    print("   reloc 原: internal=%s relative=%s extern=%s"
          % (o_stats.get("internal"), o_stats.get("relative"), o_stats.get("extern")))
    print("   plan: abs=%d stub=%d (共 %d)"
          % (stats["abs"], stats["stub"], len(plan)))
    print("   -> 每函数省 %.1f ms" % ((t_orig - t_new) * 1000))
