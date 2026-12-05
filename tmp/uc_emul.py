# -*- coding: utf-8 -*-
"""用 unicorn 直接模拟 ELF 里的 arm64 函数，绕过 JEB EEmulator 的
「未翻译指令」限制（尤其是 mrs xN, tpidr_el0 / stack canary）。

用法：
  python tmp/uc_emul.py <elf> <func_name_or_0xaddr> [--max-insn N]
                        [--seed addr:hex] [--args v1,v2,...] [--trace]
"""
import argparse
import io
import json
import os
import struct
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn import (
    Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED, UC_PROT_ALL,
    UcError)
from unicorn.arm64_const import (
    UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_LR,
    UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_X0)

PAGE = 0x1000


def align_down(v, a=PAGE):
    return v & ~(a - 1)


def align_up(v, a=PAGE):
    return (v + a - 1) & ~(a - 1)


class Elf(object):
    def __init__(self, path):
        self.fp = io.open(path, "rb")
        self.elf = ELFFile(self.fp)
        self.is64 = self.elf.elfclass == 64
        self.machine = self.elf["e_machine"]
        self.entry = self.elf["e_entry"]
        self.segs = []
        for seg in self.elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            self.segs.append((seg["p_vaddr"], int(seg["p_memsz"]),
                              seg["p_flags"], seg.data()))
        self.syms = {}
        self.sym_by_addr = {}
        # 优先 .symtab；剥离过的库只有 .dynsym
        for sname in (".symtab", ".dynsym"):
            tab = self.elf.get_section_by_name(sname)
            if tab is None:
                continue
            for s in tab.iter_symbols():
                t = s["st_info"]["type"]
                if t not in ("STT_FUNC", "STT_GNU_IFUNC"):
                    continue
                if s["st_value"] == 0 or not s.name:
                    continue
                if s.name in self.syms:
                    continue
                self.syms[s.name] = s["st_value"]
                self.sym_by_addr.setdefault(s["st_value"], s.name)

    def va_to_off(self, va):
        for base, size, flags, data in self.segs:
            if base <= va < base + size:
                return va - base
        return None

    def read(self, va, n):
        off = self.va_to_off(va)
        if off is None:
            return None
        for base, size, flags, data in self.segs:
            if base <= va < base + size:
                return data[off:off + n]
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("elf")
    ap.add_argument("target")
    ap.add_argument("--max-insn", type=int, default=200000)
    ap.add_argument("--seed", action="append", default=[])
    ap.add_argument("--map", action="append", default=[],
                    help="额外映射 addr:size（可多次）")
    ap.add_argument("--args", default="")
    ap.add_argument("--trace", type=int, default=0)
    ap.add_argument("--stack", default="0x7e000000")
    ap.add_argument("--tls", default="0x6000000")
    a = ap.parse_args()

    e = Elf(a.elf)
    if "AARCH64" not in str(e.machine):
        print(json.dumps({"error": "not AArch64 (e_machine=%s)" % e.machine}))
        return 2

    # 目标解析
    tgt = a.target
    addr = None
    name = tgt
    if tgt.startswith("0x") or tgt.startswith("0X"):
        addr = int(tgt, 16)
    elif tgt in e.syms:
        addr = e.syms[tgt]
    else:
        # JEB 风格 C++ 短名 licenseManager::checkSdk -> mangled
        for k, v in e.syms.items():
            if tgt.lower() in k.lower():
                addr, name = v, k
                break
    out = {"elf": a.elf, "target": tgt, "resolved": name}
    if addr is None:
        out["error"] = "function not found in .symtab"
        print(json.dumps(out, indent=2))
        return 1
    out["addr"] = "0x%x" % addr

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)

    # 映射所有 PT_LOAD
    mapped = []
    for base, size, flags, data in e.segs:
        lo = align_down(base)
        hi = align_up(base + size)
        try:
            uc.mem_map(lo, hi - lo, UC_PROT_ALL)
        except UcError:
            pass
        if data:
            uc.mem_write(base, data)
        mapped.append((lo, hi - lo))
    out["mapped_segments"] = ["0x%x+0x%x" % m for m in mapped]

    # 栈 + TLS + 返回哨兵
    stack = int(a.stack, 0)
    uc.mem_map(stack, 0x200000, UC_PROT_ALL)
    tls = int(a.tls, 0)
    uc.mem_map(tls, 0x10000, UC_PROT_ALL)
    sentinel = 0x9000000
    uc.mem_map(sentinel, PAGE, UC_PROT_ALL)

    # TLS 布局：tpidr_el0 -> tls base；canary 放在 tls+0x28（glibc 惯例）
    canary = 0x5A5A1234DEADBEEF
    uc.mem_write(tls + 0x28, struct.pack("<Q", canary))
    uc.reg_write(UC_ARM64_REG_TPIDR_EL0, tls)
    uc.reg_write(UC_ARM64_REG_SP, stack + 0x100000)
    uc.reg_write(UC_ARM64_REG_LR, sentinel)
    uc.reg_write(UC_ARM64_REG_PC, addr)

    # 额外映射（输入缓冲区、输出缓冲区等）
    for mm in a.map:
        try:
            k, v = mm.split(":", 1)
            ad = int(k, 0)
            sz = align_up(int(v, 0))
            uc.mem_map(ad, sz, UC_PROT_ALL)
        except Exception as ex:
            out.setdefault("map_errs", []).append(str(ex))

    # 参数
    args = [int(x, 0) for x in a.args.split(",") if x.strip()]
    if args:
        # scratch 区给指针参数用（已被 --map 映射时跳过）
        scratch = 0x12000000
        try:
            uc.mem_map(scratch, 0x100000, UC_PROT_ALL)
        except UcError:
            pass
        for i, v in enumerate(args[:8]):
            uc.reg_write(UC_ARM64_REG_X0 + i, v)

    # seed 内存
    for s in a.seed:
        try:
            k, v = s.split(":", 1)
            ad = int(k, 0)
            blob = bytes.fromhex(v)
            uc.mem_write(ad, blob)
        except Exception as ex:
            out.setdefault("seed_errs", []).append(str(ex))

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    trace = []
    writes = []
    insn_count = [0]
    stop = {"reason": None}

    def on_code(uc_, address, size, _):
        insn_count[0] += 1
        if a.trace and len(trace) < a.trace:
            code = uc_.mem_read(address, size)
            dasm = "?"
            for ii in md.disasm(bytes(code), address):
                dasm = "%s %s" % (ii.mnemonic, ii.op_str)
                break
            trace.append({"ea": "0x%x" % address, "asm": dasm})
        if insn_count[0] > a.max_insn:
            stop["reason"] = "max-insn"
            uc_.emu_stop()

    def on_write(uc_, access, address, size, value, _):
        try:
            raw = uc_.mem_read(address, size)
            h = "".join("%02x" % b for b in raw)
        except UcError:
            h = ""
        if len(writes) < 400:
            writes.append({"a": "0x%x" % address, "n": size, "hex": h})

    def on_rd_unmapped(uc_, access, address, size, value, _):
        # 自动补页：把未映射的读当成全零页，让模拟继续跑
        lo = align_down(address)
        try:
            uc_.mem_map(lo, PAGE, UC_PROT_ALL)
            stop.setdefault("autopages", 0)
            stop["autopages"] += 1
            return True
        except UcError:
            return False

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, on_rd_unmapped)

    run = "ok"
    try:
        uc.emu_start(addr, sentinel, count=a.max_insn)
    except UcError as ex:
        run = "FAIL:%s" % ex
    if stop.get("reason"):
        run = "STOP:" + stop["reason"]

    out["run"] = run
    out["insn_count"] = insn_count[0]
    out["pc"] = "0x%x" % uc.reg_read(UC_ARM64_REG_PC)
    out["autopages"] = stop.get("autopages", 0)
    out["returned"] = uc.reg_read(UC_ARM64_REG_PC) == sentinel
    out["x0"] = "0x%x" % uc.reg_read(UC_ARM64_REG_X0)
    out["sp"] = "0x%x" % uc.reg_read(UC_ARM64_REG_SP)
    out["writes"] = len(writes)
    out["write_sample"] = writes[:60]
    if a.trace:
        out["trace"] = trace

    # 尝试从 x0 读疑似字符串（返回值是指针的情况）
    try:
        p = uc.reg_read(UC_ARM64_REG_X0)
        if p:
            raw = uc.mem_read(p, 128)
            printable = bytes(bytearray(b & 0xFF for b in raw))
            cut = printable.split(b"\x00")[0]
            if len(cut) >= 4 and all(32 <= c < 127 for c in cut):
                out["x0_string"] = cut.decode("ascii", "replace")
    except Exception:
        pass

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
