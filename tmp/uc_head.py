# -*- coding: utf-8 -*-
"""unicorn 批量模拟器：绕过 JEB EEmulator 的「未翻译指令」限制。

背景（实测）：
  JEB EEmulator 无法执行 arm64 的 `mrs xN, tpidr_el0`（stack canary 序言），
  报 `eval() fails: untranslated instruction @ <ea>`。几乎每个 C++ 函数序言
  都有这条，所以真实函数在 JEB 下只能跑 5~17 条就停。
  EEmuUtil.setupGenericThreadLocalStorageInfo 修不了（setup 返回非零但 PC 不变），
  IEEmulatorHooks.evaluateUntranslated 也从不被调用（hook_calls 恒 0）。
  JEB 自带的 UnicornEngine 绑定缺 unicorn.dll（jar 内无原生库），不可用。

  系统 Python 的 unicorn 2.1.4 能正确执行 `mrs x8, tpidr_el0`
  （x8 = tpidr_el0 的值），因此这里绕过 JEB 直接跑机器码。

用法：
  python ops/uc-batch.py sweep  <elf> [--max-insn N] [--budget K]
  python ops/uc-batch.py run    <elf> <func|0xaddr> [--args ...] [--map ...]
  python ops/uc-batch.py list   <elf> [--filter RE]
"""
import argparse
import io
import json
import os
import re
import struct
import sys
import traceback

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
except ImportError:
    Cs = None

try:
    from elftools.elf.elffile import ELFFile
except ImportError:
    ELFFile = None

from unicorn import (
    Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_HOOK_MEM_FETCH_UNMAPPED, UC_PROT_ALL, UcError,
    UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED, UC_ERR_FETCH_UNMAPPED)
from unicorn.arm64_const import (
    UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_LR,
    UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_X0)

PAGE = 0x1000
SENTINEL = 0x9000000
STACK_BASE = 0x7E000000
STACK_SIZE = 0x200000
TLS_BASE = 0x6000000
SCRATCH = 0x12000000
SCRATCH_SIZE = 0x200000
CANARY = 0x5A5A1234DEADBEEF


def align_down(v, a=PAGE):
    return v & ~(a - 1)


def align_up(v, a=PAGE):
    return (v + a - 1) & ~(a - 1)


class Elf(object):
    def __init__(self, path):
        self.path = path
        self.fp = io.open(path, "rb")
        self.elf = ELFFile(self.fp)
        self.machine = str(self.elf["e_machine"])
        self.segs = []
        for seg in self.elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            self.segs.append((seg["p_vaddr"], int(seg["p_memsz"]),
                              seg["p_flags"], seg.data()))
        self.syms = {}
        self.names = {}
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
                self.names.setdefault(s["st_value"], s.name)

    def readable(self):
        return "AARCH64" in self.machine.upper() or "ARM64" in self.machine.upper()


def build_uc(e, max_insn, trace_cap=0, on_string=None):
    """建一个已映射好样本 + 栈 + TLS + 哨兵的 Uc。"""
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for base, size, flags, data in e.segs:
        lo = align_down(base)
        hi = align_up(base + size)
        try:
            uc.mem_map(lo, hi - lo, UC_PROT_ALL)
        except UcError:
            pass
        if data:
            try:
                uc.mem_write(base, data)
            except UcError:
                pass
    uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
    uc.mem_map(TLS_BASE, 0x10000, UC_PROT_ALL)
    uc.mem_map(SENTINEL, PAGE, UC_PROT_ALL)
    try:
        uc.mem_map(SCRATCH, SCRATCH_SIZE, UC_PROT_ALL)
        uc.mem_write(SCRATCH, b"A" * 4096)
    except UcError:
        pass
    # glibc 惯例：canary 在 tpidr_el0 + 0x28
    uc.mem_write(TLS_BASE + 0x28, struct.pack("<Q", CANARY))
    uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS_BASE)
    return uc


def fmt_addr(v):
    try:
        return "0x%x" % (int(v) & 0xFFFFFFFFFFFFFFFF)
    except Exception:
        return str(v)


def printable_runs(buf, minlen=4):
    """从字节里挑出 >=minlen 的可打印 ASCII 段。"""
    out = []
    cur = []
    for b in bytearray(buf):
        if 32 <= b < 127 or b in (9,):
            cur.append(chr(b))
        else:
            if len(cur) >= minlen:
                out.append("".join(cur))
            cur = []
    if len(cur) >= minlen:
        out.append("".join(cur))
    return out


def emulate(e, addr, args, max_insn, trace_cap=0, extra_maps=None):
    """跑一个函数，返回结构化结果。"""
    res = {"addr": fmt_addr(addr), "run": "ok", "insn": 0, "writes": [],
           "trace": [], "strings": [], "returned": False}
    uc = build_uc(e, max_insn, trace_cap)
    for mm in (extra_maps or []):
        try:
            lo = align_down(int(mm[0], 0))
            hi = align_up(int(mm[0], 0) + int(mm[1], 0))
            uc.mem_map(lo, hi - lo, UC_PROT_ALL)
        except Exception:
            pass
    for i, v in enumerate(list(args or [])[:8]):
        uc.reg_write(UC_ARM64_REG_X0 + i, int(v))
    uc.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE // 2)
    uc.reg_write(UC_ARM64_REG_LR, SENTINEL)
    uc.reg_write(UC_ARM64_REG_PC, addr)

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM) if (trace_cap and Cs) else None
    cnt = [0]
    stop = {"why": None, "autopages": 0}

    # BR Rn 的编码：0xD61F0000 | (Rn << 5)
    BR_MASK = 0xFFFFFC1F
    BR_BASE = 0xD61F0000
    RET_BASE = 0xD65F0000
    ext_calls = {"n": 0, "targets": {}}

    def on_code(uc_, address, size, _):
        cnt[0] += 1
        # 外部调用（PLT stub 的 `br x17`，GOT 未重定位 -> 目标 0）：
        # 直接当作「返回 0」处理，否则会跳到地址 0 执行垃圾。
        try:
            w = struct.unpack("<I", bytes(bytearray(uc_.mem_read(address, 4))))[0]
            # br xN  (0xD61F0000|Rn<<5) / ret xN (0xD65F0000|Rn<<5)
            if (w & BR_MASK) in (BR_BASE, RET_BASE):
                rn = (w >> 5) & 0x1F
                if rn == 30:
                    tgt = uc_.reg_read(UC_ARM64_REG_LR)
                elif rn == 31:
                    tgt = 0
                else:
                    tgt = uc_.reg_read(UC_ARM64_REG_X0 + rn)
                # 目标是 0 / 极小值 = 未重定位的外部符号（PLT）或坏返回地址
                if tgt < 0x10000:
                    ext_calls["n"] += 1
                    k = fmt_addr(tgt)
                    ext_calls["targets"][k] = (
                        ext_calls["targets"].get(k, 0) + 1)
                    lr = uc_.reg_read(UC_ARM64_REG_LR)
                    if lr < 0x10000 or lr == address:
                        # 没有可用的返回地址 -> 视为函数整体返回
                        stop["why"] = "extern-exit"
                        uc_.emu_stop()
                    else:
                        uc_.reg_write(UC_ARM64_REG_X0, 0)
                        uc_.reg_write(UC_ARM64_REG_PC, lr)
                    return
        except Exception:
            pass
        if md is not None and len(res["trace"]) < trace_cap:
            try:
                raw = bytes(bytearray(uc_.mem_read(address, size)))
                asm = "?"
                for ii in md.disasm(raw, address):
                    asm = "%s %s" % (ii.mnemonic, ii.op_str)
                    break
                res["trace"].append({"ea": fmt_addr(address), "asm": asm})
            except Exception:
                pass
        if cnt[0] > max_insn:
            stop["why"] = "max-insn"
            uc_.emu_stop()

    def on_write(uc_, access, address, size, value, _):
        if len(res["writes"]) < 600:
            try:
                raw = bytes(bytearray(uc_.mem_read(address, size)))
                h = "".join("%02x" % b for b in raw)
            except Exception:
                h = ""
            res["writes"].append({"a": fmt_addr(address), "n": size, "hex": h})

    def autopage(uc_, access, address, size, value, _):
        lo = align_down(address)
        try:
            uc_.mem_map(lo, PAGE, UC_PROT_ALL)
            stop["autopages"] += 1
            return True
        except UcError:
            return False

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, autopage)
    uc.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, autopage)
    uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, autopage)

    try:
        uc.emu_start(addr, SENTINEL, count=max_insn)
    except UcError as ex:
        res["run"] = "FAIL:%s" % ex
    if stop["why"]:
        res["run"] = "STOP:" + stop["why"]
    res["insn"] = cnt[0]
    res["ext_calls"] = ext_calls["n"]
    res["autopages"] = stop["autopages"]
    try:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        res["pc"] = fmt_addr(pc)
        res["returned"] = (pc == SENTINEL)
        res["x0"] = fmt_addr(uc.reg_read(UC_ARM64_REG_X0))
    except Exception:
        pass

    # 从 x0 读疑似字符串
    try:
        p = uc.reg_read(UC_ARM64_REG_X0)
        if p and p > 0x1000:
            raw = bytes(bytearray(uc.mem_read(p, 256)))
            cut = raw.split(b"\x00")[0]
            if len(cut) >= 4 and all(32 <= c < 127 for c in cut):
                res["x0_string"] = cut.decode("ascii", "replace")
    except Exception:
        pass

    # 从内存写里挑可打印段
    seen = set()
    for w in res["writes"]:
        try:
            raw = bytes(bytearray.fromhex(w["hex"]))
        except Exception:
            continue
        for s in printable_runs(raw):
            if s not in seen:
                seen.add(s)
                res["strings"].append(s)
    return res


