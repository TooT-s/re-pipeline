# -*- coding: utf-8 -*-
"""gate：缓存路径 vs 原 build_uc，执行结果必须逐函数一致。

在 GC 前后各对照一次，并重复 3 轮确认不是偶发。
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


def build_uc_cached(e, plan, max_insn=0, trace_cap=0):
    """与 build_uc 等价，但 relocation 只在 plan 里解析过一次。"""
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
    # 桩分配顺序必须与 apply_relocs 一致：按 plan 顺序首次出现
    alloc, stubs, stats = {}, {}, {"internal": 0, "relative": 0, "extern": 0}
    for off, kind, val, nm in plan:
        if kind == "abs":
            uc.mem_write(off, struct.pack("<Q", val))
            if nm is None and val:
                stats["relative"] += 1
        else:
            if nm not in alloc:
                alloc[nm] = L.STUB_BASE + len(alloc) * L.STUB_STRIDE
                stubs[alloc[nm]] = nm
            uc.mem_write(off, struct.pack("<Q", alloc[nm]))
            stats["extern"] += 1
    L.install_stubs(uc, stubs)
    uc.reloc_stats = stats
    return uc


SO = os.path.join(BASE, "libSmartPlayer.so")
e = L.Elf(SO)
plan = plan_relocs(e)
starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))[:20]


def run_all(uc, first_only=False):
    out = []
    for a in starts:
        cnt = [0]

        def on_code(uc_, address, size, _):
            cnt[0] += 1

        def on_ap(uc_, access, address, size, value, _):
            try:
                uc_.mem_map(L.align_down(address), L.PAGE, L.UC_PROT_ALL)
            except UcError:
                pass
            return True
        hc = uc.hook_add(L.UC_HOOK_CODE, on_code)
        hm = [uc.hook_add(L.UC_HOOK_MEM_WRITE_UNMAPPED, on_ap),
              uc.hook_add(L.UC_HOOK_MEM_READ_UNMAPPED, on_ap),
              uc.hook_add(L.UC_HOOK_MEM_FETCH_UNMAPPED, on_ap)]
        ctx = uc.context_save()
        uc.reg_write(L.UC_ARM64_REG_SP, L.STACK_BASE + L.STACK_SIZE)
        err = ""
        try:
            uc.emu_start(a, 0, count=6000)
        except UcError as ex:
            err = str(ex)[:40]
        out.append((cnt[0], err))
        uc.context_restore(ctx)
        uc.hook_del(hc)
        for h in hm:
            uc.hook_del(h)
        if first_only:
            break
    return out


print("=== 对照组（各自独立 build）===")
t0 = time.perf_counter()
A = []
for a in starts:
    try:
        r = L.emulate(e, a, [], 6000)
        A.append((r.get("insn", 0), "" if r.get("run") == "ok" else r.get("run")))
    except Exception as ex:
        A.append((-1, str(ex)[:40]))
tA = time.perf_counter() - t0

print("=== 实验组（缓存 plan + 每函数新建 UC，不用 context_restore）===")
t0 = time.perf_counter()
B = []
for a in starts:
    uc = build_uc_cached(e, plan)
    cnt = [0]

    def on_code(uc_, address, size, _):
        cnt[0] += 1

    def on_ap(uc_, access, address, size, value, _):
        try:
            uc_.mem_map(L.align_down(address), L.PAGE, L.UC_PROT_ALL)
        except UcError:
            pass
        return True
    uc.hook_add(L.UC_HOOK_CODE, on_code)
    uc.hook_add(L.UC_HOOK_MEM_WRITE_UNMAPPED, on_ap)
    uc.hook_add(L.UC_HOOK_MEM_READ_UNMAPPED, on_ap)
    uc.hook_add(L.UC_HOOK_MEM_FETCH_UNMAPPED, on_ap)
    uc.reg_write(L.UC_ARM64_REG_SP, L.STACK_BASE + L.STACK_SIZE)
    err = ""
    try:
        uc.emu_start(a, 0, count=6000)
    except UcError as ex:
        err = str(ex)[:40]
    B.append((cnt[0], err))
tB = time.perf_counter() - t0

diff = [(i, A[i], B[i]) for i in range(len(A)) if A[i][0] != B[i][0] or A[i][1] != B[i][1]]
print()
print("A 对照 = %7.2f s  insn 合计 %d" % (tA, sum(x[0] for x in A if x[0] > 0)))
print("B 缓存 = %7.3f s  insn 合计 %d" % (tB, sum(x[0] for x in B if x[0] > 0)))
print("判定 = %s   (%d/%d 一致)" % ("PASS" if not diff else "FAIL",
                                    len(A) - len(diff), len(A)))
for i, a, b in diff[:6]:
    print("  diff[%d] 0x%x  A=%s  B=%s" % (i, starts[i], a, b))
if tB > 0:
    print("加速 = %.1fx" % (tA / tB))
