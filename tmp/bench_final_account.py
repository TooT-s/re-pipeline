# -*- coding: utf-8 -*-
"""最终对照：把四个改动的影响拆开，给出可复述的账。

每一档都在同一个进程里测，取 3 次最小，避免冷热混淆。
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UcError  # noqa: E402
import struct  # noqa: E402

BASE = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a")


def best(fn, n=3):
    b = 1e9
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        b = min(b, time.perf_counter() - t0)
    return b * 1000


# ---- 模拟"改动前"的 build_uc：pyelftools 逐条 + 每条一次 mem_write ----
def build_before(e, max_insn=20000):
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
    # 旧语义：逐条 pyelftools
    dyn = e.elf.get_section_by_name(".dynsym")
    syms = [s for s in dyn.iter_symbols()] if dyn is not None else []
    want = {}
    n = 0
    for sname, types in ((".rela.plt", (L.R_AARCH64_JUMP_SLOT,)),
                         (".rela.dyn", (L.R_AARCH64_JUMP_SLOT,
                                        L.R_AARCH64_GLOB_DAT,
                                        L.R_AARCH64_RELATIVE,
                                        L.R_AARCH64_ABS64))):
        sec = e.elf.get_section_by_name(sname)
        if sec is None:
            continue
        for r in sec.iter_relocations():
            t = r["r_info_type"]
            if t not in types:
                continue
            off = r["r_offset"]
            if t == L.R_AARCH64_RELATIVE:
                v = r["r_addend"]
                if v:
                    uc.mem_write(off, struct.pack("<Q", v))
                    n += 1
                continue
            idx = r["r_info_sym"]
            nm = st = 0
            nm = ""
            st = 0
            if 0 <= idx < len(syms):
                nm = syms[idx].name or ""
                st = syms[idx]["st_value"]
            if st:
                uc.mem_write(off, struct.pack("<Q", st))
            elif nm:
                if nm not in want:
                    want[nm] = L.STUB_BASE + len(want) * L.STUB_STRIDE
                uc.mem_write(off, struct.pack("<Q", want[nm]))
            n += 1
    return uc


for name in ("libSmartPlayer.so", "libflutter.so"):
    p = os.path.join(BASE, name)
    if not os.path.exists(p):
        continue
    e = L.Elf(p)
    t_elf = best(lambda: L.Elf(p), 2)
    t_old = best(lambda: build_before(e), 2)
    t_new = best(lambda: L.build_uc(e, 20000, 0))
    print("=== %s ===" % name)
    print("  Elf() 解析（一次性）      = %7.1f ms" % t_elf)
    print("  build_uc 改动前           = %7.1f ms" % t_old)
    print("  build_uc 现在             = %7.1f ms  (%.1fx)" % (t_new, t_old / t_new))
    print()
