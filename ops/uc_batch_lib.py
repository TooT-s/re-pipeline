# -*- coding: utf-8 -*-
"""uc-batch 的可复用核心：Elf 解析 + unicorn arm64 模拟 + 抽串。

由 ops/uc-batch.py（文件名带连字符，不可 import）与本模块共享同一份实现。
外部用法：from uc_batch_lib import Elf, emulate
"""
from __future__ import print_function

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
    UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_X0,
    UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6,
    UC_ARM64_REG_X7, UC_ARM64_REG_X8)

PAGE = 0x1000
SENTINEL = 0x9000000
STACK_BASE = 0x7E000000
STACK_SIZE = 0x200000
TLS_BASE = 0x6000000
SCRATCH = 0x12000000
SCRATCH_SIZE = 0x200000
CANARY = 0x5A5A1234DEADBEEF
STUB_BASE = 0x40000000      # 导入函数桩页
STUB_STRIDE = 8             # 每个桩 8 字节
HEAP_BASE = 0x30000000      # 简易堆（malloc 用）
HEAP_SIZE = 0x400000



def align_down(v, a=PAGE):
    return v & ~(a - 1)


def align_up(v, a=PAGE):
    return (v + a - 1) & ~(a - 1)


STT_FUNC = 2
STT_GNU_IFUNC = 10
SYM_SZ = 24          # ELF64: st_name(4) st_info(1) st_other(1) shndx(2) value(8) size(8)


def _fast_syms(elf):
    """直读 .symtab/.dynsym -> (syms, names)。

    与 pyelftools 的 iter_symbols 版本逐项等价（已实测两样本 syms/names 全等），
    但省掉 construct 的逐字段解析：20 MB 样本 510 ms -> 14 ms。
    取舍顺序（先 .symtab 后 .dynsym、重名取先出现的、只收 STT_FUNC/STT_GNU_IFUNC
    且 st_value != 0）与旧实现保持完全一致。
    """
    syms = {}
    names = {}
    for sname in (".symtab", ".dynsym"):
        tab = elf.get_section_by_name(sname)
        if tab is None:
            continue
        link = tab["sh_link"]
        strtab = elf.get_section(link) if link else None
        sdata = strtab.data() if strtab is not None else b""
        raw = tab.data()
        for i in range(len(raw) // SYM_SZ):
            st_name, st_info, _oth, _shndx, st_value, _sz = \
                struct.unpack_from("<IBBHQQ", raw, i * SYM_SZ)
            t = st_info & 0xF
            if t != STT_FUNC and t != STT_GNU_IFUNC:
                continue
            if st_value == 0 or st_name == 0:
                continue
            end = sdata.find(b"\x00", st_name)
            if end < 0:
                end = len(sdata)
            nm = sdata[st_name:end].decode("utf-8", "replace")
            if not nm or nm in syms:
                continue
            syms[nm] = st_value
            names.setdefault(st_value, nm)
    return syms, names


def _fast_dynsym(elf):
    """按索引顺序返回 .dynsym 的 [(name, st_value)]，不做类型过滤。

    reloc_plan 要用 r_info_sym 直接索引到符号，所以这里必须保留全部条目
    （含 st_name==0 的空名表项），顺序与 iter_symbols() 完全一致。
    直读比 construct 快 63x（18261 符号 480ms -> 7.6ms）。
    """
    tab = elf.get_section_by_name(".dynsym")
    if tab is None:
        return []
    link = tab["sh_link"]
    strtab = elf.get_section(link) if link else None
    sdata = strtab.data() if strtab is not None else b""
    raw = tab.data()
    out = []
    for i in range(len(raw) // SYM_SZ):
        st_name, _info, _oth, _shndx, st_value, _sz = \
            struct.unpack_from("<IBBHQQ", raw, i * SYM_SZ)
        if st_name == 0:
            out.append(("", st_value))
            continue
        end = sdata.find(b"\x00", st_name)
        if end < 0:
            end = len(sdata)
        out.append((sdata[st_name:end].decode("utf-8", "replace"), st_value))
    return out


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
        self.addrs = []
        self._eh = None
        self.names = {}
        # 符号表直读：pyelftools 的 iter_symbols/get_symbol 每次都要走 construct
        # 解析，20 MB 样本上 14272 个符号要 510 ms，而 struct 直读只要 14 ms，
        # 且两者产出的 syms/names 逐项相等（实测）。这在 Elf() 冷路径里是最大头。
        self.syms, self.names = _fast_syms(self.elf)

    def recover_eh(self):
        """.eh_frame_hdr 的二分查找表 -> 全部函数起点（含被 strip 的静态函数）。"""
        if self._eh is not None:
            return self._eh
        self._eh = []
        try:
            sec = ELFFile(io.open(self.path, "rb")).get_section_by_name(
                ".eh_frame_hdr")
            if sec is None:
                return self._eh
            data = sec.data()
            if len(data) < 12 or data[0] != 1:
                return self._eh
            base = sec["sh_addr"]
            cnt = struct.unpack_from("<I", data, 8)[0]
            if cnt == 0 or cnt > 200000:
                return self._eh
            off = 12
            out = []
            for _ in range(cnt):
                if off + 8 > len(data):
                    break
                a, _b = struct.unpack_from("<ii", data, off)
                out.append(base + a)
                off += 8
            self._eh = sorted(set(out))
        except Exception:
            pass
        return self._eh

    def readable(self):
        return "AARCH64" in self.machine.upper() or "ARM64" in self.machine.upper()

    def loadmap(self):
        """[(file_off_lo, file_off_hi, vaddr)]，只取 PT_LOAD。"""
        if getattr(self, "_loadmap", None) is not None:
            return self._loadmap
        out = []
        for seg in self.elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            out.append((seg["p_offset"], seg["p_offset"] + seg["p_filesz"],
                        seg["p_vaddr"]))
        self._loadmap = out
        return out

    def off2va(self, off):
        for lo, hi, va in self.loadmap():
            if lo <= off < hi:
                return va + (off - lo)
        return None

    def read_at(self, vaddr, n):
        """按 vaddr 读 n 字节（只覆盖文件里有内容的部分）。"""
        for lo, hi, va in self.loadmap():
            if va <= vaddr < va + (hi - lo):
                self.fp.seek(lo + (vaddr - va))
                return self.fp.read(min(n, va + (hi - lo) - vaddr))
        return None


# ── 重定位与导入桩 ────────────────────────────────────────────────────
R_AARCH64_JUMP_SLOT = 1026
R_AARCH64_GLOB_DAT = 1025
R_AARCH64_RELATIVE = 1027
R_AARCH64_ABS64 = 257

# 需要真实语义的导入；不在表里的桩一律 x0=0 后 ret
_STUB_IMPL = ("memcpy", "memmove", "memset", "strlen", "strnlen", "strcmp",
              "strncmp", "strcpy", "strncpy", "strcat", "strncat", "strchr",
              "strrchr", "strstr", "memcmp", "malloc", "calloc", "realloc",
              "free", "abort", "pthread_mutex_lock", "pthread_mutex_unlock",
              "pthread_mutex_init", "pthread_mutex_destroy", "pthread_once",
              "pthread_cond_wait", "pthread_cond_signal", "pthread_cond_broadcast",
              "__cxa_guard_acquire", "__cxa_guard_release", "__cxa_atexit",
              "__stack_chk_fail", "gettimeofday", "clock_gettime", "time",
              "usleep", "sleep", "srand", "rand", "atoi", "atol")


def reloc_plan(e):
    """把 .rela.plt/.rela.dyn 解析成纯数据计划，缓存在 Elf 上。

    条目形如 (r_offset, kind, value, name)：
      kind="rel"  -> R_AARCH64_RELATIVE，value 是 r_addend
      kind="int"  -> 内部符号，value 是 st_value
      kind="stub" -> name 是要装桩的导入名（地址按首次出现顺序分配）
    解析一次的代价远大于逐次写内存（实测 20 MB 样本 481 ms vs 31 ms），
    而同一 Elf 上会反复 build_uc（每函数一次），所以必须缓存。
    """
    cached = getattr(e, "_reloc_plan", None)
    if cached is not None:
        return cached
    plan = []
    try:
        # 符号表直读：这里要用 r_info_sym 按索引取 (name, st_value)，
        # pyelftools 的 iter_symbols 在 18k 符号上要 480 ms，直读 7.6 ms。
        syms = _fast_dynsym(e.elf)
        if syms:
            for sname, types in ((".rela.plt", (R_AARCH64_JUMP_SLOT,)),
                                 (".rela.dyn", (R_AARCH64_JUMP_SLOT,
                                                R_AARCH64_GLOB_DAT,
                                                R_AARCH64_RELATIVE,
                                                R_AARCH64_ABS64))):
                sec = e.elf.get_section_by_name(sname)
                if sec is None:
                    continue
                for r in sec.iter_relocations():
                    t = r["r_info_type"]
                    if t not in types:
                        continue
                    off = r["r_offset"]
                    if t == R_AARCH64_RELATIVE:
                        val = r["r_addend"]
                        if val:
                            plan.append((off, "rel", val, None))
                        continue
                    idx = r["r_info_sym"]
                    nm = ""
                    stval = 0
                    if 0 <= idx < len(syms):
                        nm, stval = syms[idx]
                    if stval:
                        plan.append((off, "int", stval, None))
                    elif nm:
                        plan.append((off, "stub", 0, nm))
    except Exception as ex:
        # 解析失败不缓存，让下次重试；错误在 apply_relocs 里照旧上报
        e._reloc_plan_err = "%s: %s" % (type(ex).__name__, str(ex)[:120])
        return plan
    e._reloc_plan = plan
    return plan


def prepatched_segs(e):
    """把 reloc 直接打进段数据副本，让 build_uc 只写一次段。

    为什么值得：reloc 槽 100% 落在已加载段内（两样本实测 39833/37627 全是），
    而每个 build 都要重新算地址、重新 pack、再 mem_write 16700+ 次——这些字节
    对同一个 Elf 是恒定的，所以一次算好就能省掉整段写放大。
    桩地址按 plan 首次出现顺序固定，与 apply_relocs 逐条分配的结果完全一致。

    返回 (segs, stubs, stats) 并缓存在 e 上；任何一步失败就返回 None，
    build_uc 回退到原来的 apply_relocs 路径。
    """
    cached = getattr(e, "_prepatched", None)
    if cached is not None:
        return cached if cached is not False else None
    try:
        plan = reloc_plan(e)
        if not plan:
            e._prepatched = False
            return None
        stats = {"internal": 0, "relative": 0, "extern": 0}
        want = {}
        stubs = {}
        resolved = []
        for off, kind, val, nm in plan:
            if kind == "rel":
                stats["relative"] += 1
            elif kind == "int":
                stats["internal"] += 1
            else:
                a = want.get(nm)
                if a is None:
                    a = STUB_BASE + len(want) * STUB_STRIDE
                    want[nm] = a
                    stubs[a] = nm
                val = a
                stats["extern"] += 1
            resolved.append((off, val))
        segs = [(b, s, f, bytearray(d)) for (b, s, f, d) in e.segs if d]
        # 目标必须完整落在某个段内，否则回退（跨段/未映射无法预打）
        for off, val in resolved:
            packd = struct.pack("<Q", val)
            for b, s, f, buf in segs:
                if b <= off and off + 8 <= b + len(buf):
                    o = off - b
                    buf[o:o + 8] = packd
                    break
            else:
                e._prepatched = False
                return None
        out = ([(b, s, f, bytes(buf)) for (b, s, f, buf) in segs], stubs, stats)
        e._prepatched = out
        return out
    except Exception:
        e._prepatched = False
        return None


def apply_relocs(uc, e):
    """把 .rela.plt/.rela.dyn 写回内存；内部符号直接落真地址，外部符号分桩。

    返回 {"internal","relative","extern","stubs":{stub_addr: name},"errors":[]}
    """
    res = {"internal": 0, "relative": 0, "extern": 0,
           "stubs": {}, "errors": []}
    err = getattr(e, "_reloc_plan_err", None)
    if err:
        res["errors"].append(err)
    try:
        want = {}       # name -> stub_addr
        next_stub = [0]
        # 边算地址边把相邻的 8 字节槽拼进同一个 buffer：一次 mem_write 覆盖
        # 一整段连续槽。纯 mem_write 仍是 build_uc 的主要成本（约占一半），
        # 而 reloc 槽有 45% 落在相邻位置，拼起来能省掉近一半 ctypes 往返。
        cur_off = None
        buf = bytearray()
        runs = []
        for off, kind, val, nm in reloc_plan(e):
            if kind == "rel":
                res["relative"] += 1
            elif kind == "int":
                res["internal"] += 1
            else:
                a = want.get(nm)
                if a is None:
                    a = STUB_BASE + next_stub[0] * STUB_STRIDE
                    next_stub[0] += 1
                    want[nm] = a
                    res["stubs"][a] = nm
                val = a
                res["extern"] += 1
            if cur_off is not None and off == cur_off + len(buf):
                buf.extend(struct.pack("<Q", val))
            else:
                if cur_off is not None:
                    runs.append((cur_off, bytes(buf)))
                cur_off = off
                buf = bytearray(struct.pack("<Q", val))
        if cur_off is not None:
            runs.append((cur_off, bytes(buf)))
        for off, blob in runs:
            uc.mem_write(off, blob)
    except Exception as ex:
        res["errors"].append("%s: %s" % (type(ex).__name__, str(ex)[:120]))
    return res


def install_stubs(uc, stubs, heap=None):
    """给每个导入桩装 hook：常用 libc 给真实语义，其余 x0=0 后 PC+4。"""
    if not stubs:
        return None
    if heap is None:
        heap = {"cur": HEAP_BASE, "end": HEAP_BASE + HEAP_SIZE}

    # 桩体：默认 x0=0, ret。先统一写 ret，hook 里再覆盖返回值。
    lo = min(stubs)
    hi = max(stubs) + STUB_STRIDE
    try:
        uc.mem_map(lo & ~0xFFF, ((hi - lo) + 0x1FFF) & ~0xFFF, UC_PROT_ALL)
    except UcError:
        pass
    for a in stubs:
        uc.mem_write(a, b"\xc0\x03\x5f\xd6")     # ret

    def _r64(addr, n=8):
        try:
            return int.from_bytes(uc.mem_read(addr, n), "little")
        except UcError:
            return 0

    def _w64(addr, v):
        try:
            uc.mem_write(addr, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))
        except UcError:
            pass

    def _cstr(addr, cap=4096):
        try:
            b = bytes(uc.mem_read(addr, cap))
        except UcError:
            return b""
        i = b.find(b"\x00")
        return b if i < 0 else b[:i]

    # FFmpeg AMF: AVHMACType -> hashlib 名
    _HMAC_TYPES = {0: "md5", 1: "sha1", 2: "sha224",
                   3: "sha256", 4: "sha384", 5: "sha512"}
    _HMAC = {}          # ctxptr -> {"type": int, "key": bytes, "buf": bytearray}
    _hmac_next = [HEAP_BASE + HEAP_SIZE - 0x4000]

    def _hmac_alloc(typ):
        import hashlib
        if int(typ) not in _HMAC_TYPES:
            return 0
        p = _hmac_next[0]
        _hmac_next[0] += 0x100
        _HMAC[p] = {"type": int(typ), "key": b"", "buf": bytearray()}
        _ = hashlib            # 只为确认依赖可用
        return p

    def _hmac_init(ptr, key):
        st = _HMAC.get(ptr)
        if st is None:
            return -1
        st["key"] = key
        st["buf"] = bytearray()
        return 0

    def _hmac_update(ptr, data):
        st = _HMAC.get(ptr)
        if st is not None:
            st["buf"].extend(data)

    def _hmac_final(ptr):
        import hashlib
        import hmac as _h
        st = _HMAC.get(ptr)
        if st is None:
            return None
        algo = _HMAC_TYPES.get(st["type"])
        if not algo:
            return None
        return _h.new(st["key"], bytes(st["buf"]), algo).digest()

    def hook(uc_, address, size, ud):
        name = stubs.get(address) or ""
        x = [uc_.reg_read(UC_ARM64_REG_X0 + i) for i in range(8)]
        ret = 0
        try:
            if name in ("memcpy", "memmove"):
                n = x[2]
                if n and n < 0x1000000:
                    data = bytes(uc_.mem_read(x[1], n))
                    uc_.mem_write(x[0], data)
                ret = x[0]
            elif name == "memset":
                n = x[2]
                if n and n < 0x1000000:
                    uc_.mem_write(x[0], bytes([x[1] & 0xFF]) * n)
                ret = x[0]
            elif name == "strlen":
                ret = len(_cstr(x[0]))
            elif name == "strnlen":
                ret = min(len(_cstr(x[0], x[1])), x[1])
            elif name in ("strcmp", "strncmp"):
                a, b = _cstr(x[0]), _cstr(x[1])
                if name == "strncmp":
                    a, b = a[:x[2]], b[:x[2]]
                ret = 0 if a == b else (1 if a > b else -1)
            elif name == "memcmp":
                n = x[2]
                a = bytes(uc_.mem_read(x[0], n)) if n else b""
                b = bytes(uc_.mem_read(x[1], n)) if n else b""
                ret = 0 if a == b else (1 if a > b else -1)
            elif name in ("strcpy", "strncpy"):
                s = _cstr(x[1])
                if name == "strncpy":
                    s = s[:x[2]].ljust(x[2], b"\x00")
                else:
                    s = s + b"\x00"
                uc_.mem_write(x[0], s)
                ret = x[0]
            elif name in ("strcat", "strncat"):
                dst = _cstr(x[0])
                src = _cstr(x[1])
                if name == "strncat":
                    src = src[:x[2]]
                s = dst + src + b"\x00"
                uc_.mem_write(x[0], s)
                ret = x[0]
            elif name in ("strchr", "strrchr"):
                s = _cstr(x[0])
                ch = x[1] & 0xFF
                i = s.find(bytes([ch])) if name == "strchr" else s.rfind(bytes([ch]))
                ret = (x[0] + i) if i >= 0 else 0
            elif name == "strstr":
                a, b = _cstr(x[0]), _cstr(x[1])
                i = a.find(b)
                ret = (x[0] + i) if i >= 0 else 0
            elif name == "malloc":
                n = (x[0] + 15) & ~15
                if heap["cur"] + n < heap["end"]:
                    ret = heap["cur"]
                    heap["cur"] += n
                    try:
                        uc_.mem_write(ret, b"\x00" * min(n, 4096))
                    except UcError:
                        pass
            elif name == "calloc":
                n = ((x[0] * x[1]) + 15) & ~15
                if heap["cur"] + n < heap["end"]:
                    ret = heap["cur"]
                    heap["cur"] += n
            elif name == "realloc":
                n = (x[1] + 15) & ~15
                if heap["cur"] + n < heap["end"]:
                    ret = heap["cur"]
                    if x[0] and x[1]:
                        try:
                            uc_.mem_write(ret, bytes(uc_.mem_read(x[0], x[1])))
                        except UcError:
                            pass
                    heap["cur"] += n
            elif name == "__cxa_guard_acquire":
                ret = 0          # 0 = 已初始化，跳过
            elif name in ("pthread_mutex_lock", "pthread_mutex_unlock",
                          "pthread_mutex_init", "pthread_mutex_destroy",
                          "pthread_cond_signal", "pthread_cond_broadcast"):
                ret = 0
            elif name == "atoi":
                try:
                    ret = int(_cstr(x[0]).decode("ascii", "ignore").strip() or 0)
                except Exception:
                    ret = 0
            elif name == "atol":
                try:
                    ret = int(_cstr(x[0]).decode("ascii", "ignore").strip() or 0)
                except Exception:
                    ret = 0
            elif name == "time":
                ret = 1700000000
                if x[0]:
                    _w64(x[0], ret)
            elif name == "gettimeofday":
                if x[0]:
                    _w64(x[0], 1700000000)
                    _w64(x[0] + 8, 0)
                ret = 0
            elif name == "clock_gettime":
                if x[1]:
                    _w64(x[1], 1700000000)
                    _w64(x[1] + 8, 0)
                ret = 0
            elif name == "av_base64_encode":
                # (char *out, size_t out_size, const uint8_t *in, size_t in_size)
                import base64 as _b64
                n = x[3]
                raw = bytes(uc_.mem_read(x[2], n)) if n else b""
                enc = _b64.b64encode(raw)
                if len(enc) < x[1]:
                    uc_.mem_write(x[0], enc + b"\x00")
                    ret = x[0]
                else:
                    ret = 0
            elif name == "av_base64_decode":
                # (uint8_t *out, const char *in, int out_size)
                import base64 as _b64
                s = _cstr(x[1]).strip()
                s += b"=" * (-len(s) % 4)
                try:
                    raw = _b64.b64decode(s)
                except Exception:
                    raw = b""
                if not raw:
                    ret = -1
                elif len(raw) > x[2]:
                    ret = -1
                else:
                    uc_.mem_write(x[0], raw)
                    ret = len(raw)
            elif name == "av_hmac_alloc":
                ret = _hmac_alloc(x[0])
            elif name == "av_hmac_init":
                ret = _hmac_init(x[0], bytes(uc_.mem_read(x[1], x[2])) if x[2] else b"")
            elif name == "av_hmac_update":
                if x[2]:
                    _hmac_update(x[0], bytes(uc_.mem_read(x[1], x[2])))
                ret = 0
            elif name == "av_hmac_final":
                d = _hmac_final(x[0])
                if d is None:
                    ret = 0
                else:
                    n = min(len(d), x[2])
                    uc_.mem_write(x[1], d[:n])
                    ret = n
            elif name == "av_hmac_free":
                _HMAC.pop(x[0], None)
                ret = 0
            else:
                ret = 0
        except UcError:
            ret = 0
        uc_.reg_write(UC_ARM64_REG_X0, ret)
        # ret 指令已写好，无需改 PC
        return True

    return uc.hook_add(UC_HOOK_CODE, hook, begin=lo & ~0xFFF, end=hi)


def build_uc(e, max_insn, trace_cap=0, on_string=None):
    """建一个已映射好样本 + 栈 + TLS + 哨兵的 Uc。"""
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    # 快路径：reloc 已预打进段数据，写段时一次到位，不再逐槽 mem_write。
    # 慢路径（预打失败/目标越界）完全走原逻辑，行为不变。
    pre = prepatched_segs(e)
    segs = pre[0] if pre else e.segs
    for base, size, flags, data in segs:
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
    # 堆（malloc 桩用）
    try:
        uc.mem_map(HEAP_BASE, HEAP_SIZE, UC_PROT_ALL)
    except UcError:
        pass
    # 重定位：外部/内部 PLT 槽 + RELATIVE 指针；外部函数装桩
    if pre:
        try:
            install_stubs(uc, pre[1])
            uc.reloc_stats = dict(pre[2], stubs=pre[1], errors=[])
        except Exception as _ex:
            uc.reloc_stats = {"error": str(_ex)[:120]}
    else:
        try:
            rel = apply_relocs(uc, e)
            install_stubs(uc, rel.get("stubs") or {})
            uc.reloc_stats = rel
        except Exception as _ex:
            uc.reloc_stats = {"error": str(_ex)[:120]}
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


def emulate(e, addr, args, max_insn, trace_cap=0, extra_maps=None,
             seeds=None, dumps=None, max_autopages=2048,
             max_writes=600, live_cap=400):
    """跑一个函数，返回结构化结果。"""
    res = {"addr": fmt_addr(addr), "run": "ok", "insn": 0, "writes": [],
           "trace": [], "strings": [], "returned": False}
    live = set()
    wcount = [0]
    written = []          # [(addr, size)] —— 所有写入，用来在跑完后合成区间重读
    spin = {"last": None, "same": 0, "max_same": 0}
    uc = build_uc(e, max_insn, trace_cap)
    for mm in (extra_maps or []):
        try:
            lo = align_down(int(mm[0], 0))
            hi = align_up(int(mm[0], 0) + int(mm[1], 0))
            uc.mem_map(lo, hi - lo, UC_PROT_ALL)
        except Exception:
            pass
    seeded = []
    for sd in (seeds or []):
        try:
            k, v = sd.split(":", 1)
            a0 = int(k, 0)
            blob = bytes(bytearray.fromhex(v))
            lo = align_down(a0)
            hi = align_up(a0 + len(blob))
            try:
                uc.mem_map(lo, hi - lo, UC_PROT_ALL)
            except Exception:
                pass
            uc.mem_write(a0, blob)
            back = bytes(bytearray(uc.mem_read(a0, len(blob))))
            seeded.append({"addr": fmt_addr(a0), "n": len(blob),
                           "ok": back == blob})
        except Exception as ex:
            seeded.append({"spec": sd, "error": str(ex)[:80]})
    res["seeded"] = seeded
    _seed_bytes = []
    for sd in (seeds or []):
        try:
            _seed_bytes.append(bytes(bytearray.fromhex(sd.split(":", 1)[1])))
        except Exception:
            pass
    res["_seedblob"] = b"".join(_seed_bytes)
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
    # 是不是 br/ret 只取决于该地址的指令字，而实测同一函数里 98.5% 的指令
    # 地址会重复回调（循环），所以按地址缓存判定结果，省掉每次 mem_read。
    branch_at = {}

    def on_code(uc_, address, size, _):
        cnt[0] += 1
        # 外部调用（PLT stub 的 `br x17`，GOT 未重定位 -> 目标 0）：
        # 直接当作「返回 0」处理，否则会跳到地址 0 执行垃圾。
        try:
            is_br = branch_at.get(address)
            if is_br is None:
                w = struct.unpack("<I", uc_.mem_read(address, 4))[0]
                # br xN  (0xD61F0000|Rn<<5) / ret xN (0xD65F0000|Rn<<5)
                is_br = (w & BR_MASK) in (BR_BASE, RET_BASE)
                branch_at[address] = is_br
            if is_br:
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
        wcount[0] += 1
        if spin["last"] == address:
            spin["same"] += 1
            spin["max_same"] = max(spin["max_same"], spin["same"])
        else:
            spin["last"] = address
            spin["same"] = 1
        try:
            raw = bytes(bytearray(uc_.mem_read(address, size)))
            for run in printable_runs(raw):
                if run not in live and len(live) < live_cap:
                    live.add(run)
        except Exception:
            pass
        # 逐字节写（strb / strb imm）每次 size=1，上面的 printable_runs
        # 用 minlen=4 永远不命中 —— 于是"一个字节一个字节拼出来的明文"
        # **根本收不到**。这正是 sturb 混淆的形态（见下面 951-957 的注释）。
        #
        # 实测 tmp/hunt_positive.so（人造阳性对照：33 次 strb 拼出
        # "https://api.example.com/v1/secret"）：wc=33，每次 n=1，
        # strings=[] —— 函数明明执行了，明文就在内存里，却一个字没收到。
        #
        # 修法：记录写入过的字节区间，跑完统一重读。合成后的连续区间
        # 才是"这个函数写出去的东西"，而不是每一次 store 的瞬时快照。
        if size <= 4:
            written.append((address, size))
        if len(res["writes"]) < max_writes:
            try:
                raw = bytes(bytearray(uc_.mem_read(address, size)))
                h = "".join("%02x" % b for b in raw)
            except Exception:
                h = ""
            res["writes"].append({"a": fmt_addr(address), "n": size, "hex": h})

    def autopage(uc_, access, address, size, value, _):
        # 地址合理性：野指针（0 / 近 2^64）一律不补页，让 unicorn 正常报错。
        # 不设这道闸时 align_down(0)=0 会映射 0 页，align_down 近 2^64 会回绕，
        # 两者都能把 unicorn 内部结构踩掉 —— 表现为间歇性 0xC0000005，Python 接不住。
        if address < 0x10000 or address >= 0xF0000000:
            stop["wild_pages"] = stop.get("wild_pages", 0) + 1
            return False
        if stop["autopages"] >= max_autopages:
            # 到顶：不再补页，让 unicorn 报 UNMAPPED。
            # 无上限时一个长循环函数能吃几万页，sweep 跑几百个候选就硬崩。
            return False
        lo = align_down(address)
        try:
            uc_.mem_map(lo, PAGE, UC_PROT_ALL)
            stop["autopages"] += 1
            return True
        except UcError:
            return False

    handles = [uc.hook_add(UC_HOOK_CODE, on_code),
               uc.hook_add(UC_HOOK_MEM_WRITE, on_write),
               uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, autopage),
               uc.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, autopage),
               uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, autopage)]

    try:
        uc.emu_start(addr, SENTINEL, count=max_insn)
    except UcError as ex:
        res["run"] = "FAIL:%s" % ex
    if stop["why"]:
        res["run"] = "STOP:" + stop["why"]
    res["insn"] = cnt[0]
    res["ext_calls"] = ext_calls["n"]
    res["autopages"] = stop["autopages"]
    if stop.get("wild_pages"):
        res["wild_pages"] = stop["wild_pages"]
    res["write_count"] = wcount[0]
    res["max_same_addr"] = spin["max_same"]
    try:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        res["pc"] = fmt_addr(pc)
        res["returned"] = (pc == SENTINEL)
        res["x0"] = fmt_addr(uc.reg_read(UC_ARM64_REG_X0))
    except Exception:
        pass

    # 跑完后导出指定区间（--dump ADDR:LEN）
    dumped = []
    for spec in (dumps or []):
        try:
            k, v = spec.split(":", 1)
            a0 = int(k, 0)
            n0 = int(v, 0)
            raw = bytes(bytearray(uc.mem_read(a0, n0)))
            dumped.append({"addr": fmt_addr(a0), "n": n0,
                           "hex": "".join("%02x" % b for b in raw),
                           "ascii": "".join(
                               chr(b) if 32 <= b < 127 else "."
                               for b in raw)})
        except Exception as ex:
            dumped.append({"spec": spec, "error": str(ex)[:80]})
    if dumped:
        res["dumps"] = dumped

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

    # 从内存写里挑可打印段（明细只留前 600 条，但 live 是全量的）
    seen = set()
    for s0 in sorted(live):
        if s0 not in seen:
            seen.add(s0)
            res["strings"].append(s0)
    for w in res["writes"]:
        try:
            raw = bytes(bytearray.fromhex(w["hex"]))
        except Exception:
            continue
        for s in printable_runs(raw):
            if s not in seen:
                seen.add(s)
                res["strings"].append(s)

    # ── 逐字节写入的合成重读 ────────────────────────────────────────
    # 上面两条路都只看单次 store 的字节，对 `strb wN, [xM, #k]` 拼串无效
    # （size=1 < minlen=4）。这里把写入地址合并成连续区间，跑完后整体重读。
    # 实测人造阳性对照 33 次 strb：修复前 strings=[]，修复后能整条还原。
    if written:
        ranges = []
        for a, n in sorted(written):
            if ranges and a <= ranges[-1][1]:
                ranges[-1][1] = max(ranges[-1][1], a + n)
            else:
                ranges.append([a, a + n])
        synth = []
        for lo, hi in ranges:
            # 单区间封顶 4 KB：一段散乱写入不该把整个地址空间读一遍
            hi = min(hi, lo + 4096)
            try:
                raw = bytes(bytearray(uc.mem_read(lo, hi - lo)))
            except Exception:
                continue
            for s in printable_runs(raw):
                if s not in seen:
                    seen.add(s)
                    synth.append(s)
        if synth:
            res["strings"].extend(synth)
            res["strings_from_runs"] = len(synth)
    res.pop("_seedblob", None)
    # 解绑 hook：unicorn 在 C 侧保存回调引用，不显式 hook_del 的话
    # 每个 emulate() 都会在进程里留下一个 Uc 的句柄链。
    # sweep/hunt 跑几百个候选后累积成 0xC0000005（实测 budget>=240 必崩）。
    try:
        for h in handles:
            uc.hook_del(h)
    except Exception:
        pass
    return res




# ── 逐字节 sturb 字符串混淆还原 ───────────────────────────────────────────
# 形态（libsaasCorePlayer.so checkPlugin @0x14fa9c 实测）：
#     mov   w21, #0x6d
#     sturb w21, [x29, #-0xd8]
#     mov   w10, #0x6c
#     sturb w10, [x29, #-0xd7]
# 运行期再整体 `-= K`。文件里没有任何明文字节，strings/grep 必然 0 命中，
# IDA 显示的 qmemcpy 是它把这段模式识别后美化出来的，字节并不在文件里。

_STURB_WORDS = (
    " the ", " and ", " for ", " you ", " please ", " license ", " error ",
    " https://", "http://", " not ", " with ", " this ", " that ", " from ",
    " have ", " will ", " info ", " provide ", " correct ", " before ",
    " more ", " visit ", " api ", " sdk ", " key ", " video ", " player ",
    " failed ", " invalid ", " unsupported ", " missing ", " cannot ",
    " unable ", " file ", " path ", " your ", " used ", " only ", " log ",
    " track ", " aliyun ", " logstore ", " project ", " endpoint ",
)


_STURB_VOWELS = frozenset("aeiouAEIOU")

# 加密常量里高频、自然文本里低频的字节。用来把 'mmm$]ee]b[Wf_i$Yec'、
# 'sv;;;:///////~~~~~' 这类「全可打印但明显不是人写的」串滤掉。
_STURB_NOISE = frozenset("{}[]$~^|\\`")

# URL 方案名：'https://' 'oss://' 'ftp://' … 但不含 ';;;://///'。
_STURB_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{1,15}://")


def _sturb_words(s):
    """切出「像词」的字母块（>=2 字母且含元音）。

    这是区分「人写的文本」与「全可打印但无意义的查表数据」的关键：
    'pppqqqrrrsssttt...' 切出 0 个，'SELECT password FROM' 切出 4 个。
    """
    cur, out = [], []
    for c in s:
        if c.isalpha():
            cur.append(c)
        else:
            if len(cur) >= 2:
                out.append("".join(cur))
            cur = []
    if len(cur) >= 2:
        out.append("".join(cur))
    return [w for w in out if any(c in _STURB_VOWELS for c in w)]


def _sturb_monotone(s):
    """最长单调方向占全串比例。常量表（'pppqqqrrr'、'0123456'）接近 1.0。"""
    n = len(s)
    if n < 4:
        return 0.0
    up = dn = 0
    for i in range(1, n):
        if s[i] >= s[i - 1]:
            up += 1
        if s[i] <= s[i - 1]:
            dn += 1
    return max(up, dn) / (n - 1)


def _sturb_vowel(s):
    letters = [c for c in s if c.isalpha()]
    if not letters:
        return 0.0
    return sum(1 for c in letters if c in _STURB_VOWELS) / len(letters)


def _sturb_score(s):
    """命中分：旧词表 + 语言结构 + URL 方案（任一成立即算真串）。

    演进（每一轮都推翻了上一轮，见 tmp/calib_sturb[1-9].py 与
    tmp/gate_sturb_golden.py）：
      R1 ratio>=0.95                 -> 309/516 负样本通过（minlen=4，错集合）
      R2 H>=2.5                      -> 39/516（top40 有偏样本上看似 0）
      R3 n>=8 & H>=2.5 & alpha>=0.9  -> 5/516，但那 5 条全是常量表
      R4 nwords>=2 & vowel & mono    -> 0/516，但只 3 条阳性
      R5 扩到 25 条阳性              -> 结构判据 22/25，仍 0 误报
      R6 补 '://' 与 TLD             -> 24/25，0/516 —— 但集合仍是 minlen=4
      R7 按生产 minlen={8,12} 重取  -> 发现标定集合与生产集合不同
      R8 按生产语义 max-over-deltas  -> 误报 11.2%/15.3%（真实水平）
      R9 加 clean（解码无 \\x00）    -> 误报 0.9%/1.5%
      R10 金标准（libsaasCorePlayer 7 条人工确认串）暴露 TLD 子句过宽：
          'aliyuncs.com' / '.aliyuncs.com/' 这类片段被当成命中，
          且 'sv;;;://////~~~' 靠 '://' 也能过 -> 改成「方案名 + 词长/噪声比」

    clean 是**必要条件**：`_sturb_decode` 把非可打印字节变成 '\\x00'，
    结果含 \\x00 就说明这个 delta 解不全（猜错 delta，或原文不是纯 ASCII）。

    只保留旧词表当唯一判据时（实测 25 条真实形态里漏 21 条）：
    'SELECT password FROM ...'、'http://...'、'/data/data/...'、
    'C:\\Program Files\\...'、hex 密钥、JWT、JSON、XML、日志行全部漏。

    已知仍漏：'Forbidden' 这类单单词 —— 与常量表在本判据下不可分，
    刻意接受漏判，因为误报代价更高（会让人去追不存在的明文）。
    """
    if "\x00" in s:          # 解不全，不是明文
        return 0
    low = " " + s.lower() + " "
    # A 旧词表（保留原行为，不回归）
    n = sum(low.count(w) for w in _STURB_WORDS)
    if "https://" in low:
        n += 4
    if n >= 3:
        return n
    # B URL 方案名（'https://' / 'oss://' …），排除 ';;;://///' 这类填充
    if _STURB_SCHEME.search(s):
        return max(n, 3)
    # C 语言结构：>=2 个含元音的字母块 + 至少一个 >=4 字母的块
    #   + 噪声字节 <=12% + 元音比在自然语言区间 + 非单调表
    #
    # 周期表守卫（2026-12-06 加 --sturb-exhaustive 后才浮出水面：
    # 默认只试 delta 0..25，打不出这两类）：
    #   位图 / 调色板 / 查表数据解出来是 'ReRReRReRReRReRReR@@@RReRRRe@ReR'
    #   与 'qEq/q/E////EEqEq/E//q/EqEqEq/q/' —— 单字节最高占比 0.594 / 0.387；
    #   而 6 条金标准真串的同一量是 0.084-0.159（7 条里最高 0.159）。
    #   阈值 0.30 落在 0.159 与 0.387 之间，两侧都留了余量。
    # 注意：这只挡得住「周期性表数据」这一类误报。'OuSy[w_zavcx'（maxfreq
    # 0.083，uniq 12）这类短随机 ASCII **挡不住**，它需要别的证据（上下文
    # 连续性 / 交叉引用），目前仍会误报，已记在报告里。
    if s and max(s.count(c) for c in set(s)) / float(len(s)) >= 0.30:
        return n
    words = _sturb_words(s)
    if len(words) >= 2:
        longest = max(len(w) for w in words)
        noise = sum(1 for c in s if c in _STURB_NOISE) / len(s)
        if (longest >= 4 and noise <= 0.12
                and 0.20 <= _sturb_vowel(s) <= 0.55
                and _sturb_monotone(s) <= 0.75):
            return max(n, 3)
    return n


def _sturb_decode(bs, delta):
    out = []
    for x in bs:
        c = (x - delta) & 0x7F
        out.append(chr(c) if 32 <= c < 127 else "\x00")
    return "".join(out)


def _sturb_runs(slots, minlen):
    keys = sorted(slots)
    out = []
    cur = bytearray()
    prev = None
    for k in keys:
        if prev is None or k == prev + 1:
            cur.append(slots[k])
        else:
            if len(cur) >= minlen:
                out.append(bytes(cur))
            cur = bytearray([slots[k]])
        prev = k
    if len(cur) >= minlen:
        out.append(bytes(cur))
    return out


def _sturb_deltas(insns):
    """从 `ldrb` → `sub wN,wN,#K` 解密循环读位移量（确定性，不暴破）。"""
    dels = []
    recent_ldrb = False
    for m, ops in insns:
        if m in ("ldrb", "ldurb", "ldrsb"):
            recent_ldrb = True
            continue
        if recent_ldrb and m in ("sub", "add", "subs", "adds") \
                and len(ops) == 3 and ops[2].startswith("#"):
            try:
                k = int(ops[2].lstrip("#"), 0)
            except Exception:
                k = None
            if k is not None and 0 < k < 64:
                v = k if m.startswith("sub") else (256 - k) & 0x7F
                if v not in dels:
                    dels.append(v)
            recent_ldrb = False
            continue
        if m in ("sturb", "strb", "restrb", "stur", "str"):
            recent_ldrb = False
    return dels


def sturb_scan(e, minlen=12, cap_func=8192, max_insn=4000, min_score=3,
               only_func=None, exhaustive=False):
    """扫全库的 sturb 混淆串。

    返回 {"funcs", "funcs_with_sturb", "n", "found":[{ea,off,n,score,delta,text}]}

    exhaustive=True 时对**每一个** run 试全部 256 个 delta（而不是只用从
    `ldrb -> sub` 读到的候选 + 0..25 兜底）。这是「证明不存在」的穷举：
    2026-12-06 对 12 个「有解密环但没解出串」的库做穷举，全部 256 个 delta
    的最高分仍是 0 或 3（最高的 `'ReRReRReRReRReRReR@@@RReRRRe@ReR'` 明显是
    位图/表数据），而真阳性 `libsaasCorePlayer` 用声明的 delta 就能到 5-8 分。
    代价：一个 run 从 <=26 次打分涨到 256 次，只在「有环却 0 命中」时开。
    """
    starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))
    if only_func is not None:
        starts = [a for a in starts if int(a) == int(only_func)]
    found = []
    n_run = 0
    n_with_runs = 0
    n_runs = 0
    n_delta = 0
    best_all = 0
    # Cs() 的构造每次都跑一遍 `from . import ccapstone`，即一次 importlib
    # 查找 + 37868 次 nt.stat；本库有 5 万多个函数起点，放循环里就是
    # 3.2 秒纯开销。构造一次、按函数复用即可，disasm() 本身不持有状态。
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for i, a in enumerate(starts):
        nxt = starts[i + 1] if i + 1 < len(starts) else a + cap_func
        size = min(nxt - a, cap_func)
        if size < 16:
            continue
        try:
            blob = e.read_at(a, size)
        except Exception:
            continue
        regs = {}
        slots = {}
        insns = []
        cnt = 0
        for (_ia, _isz, m, op_str) in md.disasm_lite(blob, a):
            cnt += 1
            if cnt > max_insn:
                break
            ops = [o.strip() for o in op_str.split(",")]
            insns.append((m, ops))
            if m in ("mov", "movz") and len(ops) == 2 and ops[1].startswith("#"):
                try:
                    regs[ops[0]] = int(ops[1].lstrip("#"), 0) & 0xFF
                except Exception:
                    pass
                continue
            if m in ("sturb", "strb", "restrb") and len(ops) >= 2:
                src = ops[0]
                mem = op_str[op_str.find("["):]
                if "#" not in mem:
                    continue
                try:
                    off = int(mem.split("#")[1].split("]")[0].strip(), 0)
                except Exception:
                    continue
                if src in regs:
                    slots[off] = regs[src]
        if len(slots) < minlen:
            continue
        # 两个不同的量，不要混：
        #   funcs_with_sturb —— 有 >= minlen 个 mov+strb 槽位的函数（**含零散**）。
        #     这是 2026-12-06 之前就有、并已写进报告的指标（corpus 全库 363），
        #     语义保持不变，否则 138 库的基线（tmp/sturb-real-world.json）失效。
        #   funcs_with_runs  —— 其中还存在 >= minlen 个**连续**槽位段的那部分。
        #     只有它会进入解码。真实编译器输出的零散 mov+strb 累计到 12 个很常见
        #     （干净的 libandroidndkgif.so 就有 6 个函数如此，但一条连续段都没有），
        #     把它算成「含 sturb 混淆」会让 n=0 被误判成「判据可疑」。
        n_run += 1
        runs = _sturb_runs(slots, minlen)
        if not runs:
            continue
        n_with_runs += 1
        n_runs += len(runs)
        dels = _sturb_deltas(insns)
        if dels:
            # 存在 `ldrb -> sub wN,wN,#K` 解密循环 = 真的做了逐字节解密。
            # 纯数据表复制（NETSCAPE2.0、调色板表这类）没有这个循环。
            n_delta += 1
        cands = dels if dels else list(range(0, 26))
        if exhaustive:
            cands = list(range(256))
        for raw in runs:
            best = None
            for d in cands:
                t = _sturb_decode(raw, d)
                sc = _sturb_score(t)
                if best is None or sc > best[0]:
                    best = (sc, d, t)
            sc, d, txt = best
            if sc > best_all:
                best_all = sc
            if sc >= min_score:
                found.append({"ea": fmt_addr(a), "n": len(raw), "score": sc,
                              "delta": d, "text": txt})
    found.sort(key=lambda f: -f["score"])
    return {"funcs": len(starts), "funcs_with_sturb": n_run,
            "funcs_with_runs": n_with_runs,
            "runs": n_runs, "n_delta": n_delta, "best_score": best_all,
            "n": len(found), "found": found}
