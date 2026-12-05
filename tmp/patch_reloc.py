# -*- coding: utf-8 -*-
"""给 ops/uc_batch_lib.py 打补丁：重定位解析 + 导入函数桩。

修的是真缺陷：build_uc 从不处理 .rela.plt / .rela.dyn，于是
  * 内部符号经 PLT 调用 -> GOT 槽是 0 -> br x17 跳 0 -> UC_ERR_EXCEPTION
  * .data.rel.ro 里的函数指针 / vtable -> 全是 0
sweep 统计里 46/200 的 FAIL:UC_ERR_EXCEPTION 主因就是这个。

补丁内容：
  1) 新常量 STUB_BASE / HEAP_BASE / STUB_STRIDE
  2) module 级 _RELOC_CACHE
  3) Elf 上新增 loadmap / off2va / read_at
  4) apply_relocs(uc, e) -> {"internal":n,"relative":n,"extern":n,"stubs":{addr:name}}
  5) install_stubs(uc, stubs) -> 装 UC_HOOK_CODE，实现常用 libc 语义
  6) build_uc 末尾调用这两个函数（可关）
"""
import io
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TARGET = os.path.join(ROOT, "ops", "uc_batch_lib.py")
src = io.open(TARGET, encoding="utf-8").read()
orig = src

# ── 1) 常量 ───────────────────────────────────────────────────────────
anchor = "CANARY = 0x5A5A1234DEADBEEF"
if "STUB_BASE" not in src:
    src = src.replace(
        anchor,
        anchor + "\n"
        "STUB_BASE = 0x40000000      # 导入函数桩页\n"
        "STUB_STRIDE = 8             # 每个桩 8 字节\n"
        "HEAP_BASE = 0x30000000      # 简易堆（malloc 用）\n"
        "HEAP_SIZE = 0x400000\n")
    assert "STUB_BASE" in src, "const inject failed"

# ── 2) Elf 增加 loadmap / off2va / read_at 方法 ────────────────────────
if "def off2va(self" not in src:
    m = re.search(r"(    def readable\(self\):\n(?:.*\n)*?        [^\n]*\n)", src)
    assert m, "readable() not found"
    add = '''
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
'''
    src = src[:m.end()] + add + src[m.end():]
    assert "def off2va(self" in src

# ── 3) 重定位 + 桩 ────────────────────────────────────────────────────
if "def apply_relocs(" not in src:
    helper = '''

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


def apply_relocs(uc, e):
    """把 .rela.plt/.rela.dyn 写回内存；内部符号直接落真地址，外部符号分桩。

    返回 {"internal","relative","extern","stubs":{stub_addr: name},"errors":[]}
    """
    res = {"internal": 0, "relative": 0, "extern": 0,
           "stubs": {}, "errors": []}
    try:
        dyn = e.elf.get_section_by_name(".dynsym")
        if dyn is None:
            return res
        syms = [s for s in dyn.iter_symbols()]
        want = {}       # name -> stub_addr
        next_stub = [0]

        def stub_for(name):
            if name in want:
                return want[name]
            a = STUB_BASE + next_stub[0] * STUB_STRIDE
            next_stub[0] += 1
            want[name] = a
            res["stubs"][a] = name
            return a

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
                        uc.mem_write(off, struct.pack("<Q", val))
                        res["relative"] += 1
                    continue
                idx = r["r_info_sym"]
                nm = ""
                stval = 0
                if 0 <= idx < len(syms):
                    nm = syms[idx].name or ""
                    stval = syms[idx]["st_value"]
                if stval:
                    uc.mem_write(off, struct.pack("<Q", stval))
                    res["internal"] += 1
                else:
                    if not nm:
                        continue
                    uc.mem_write(off, struct.pack("<Q", stub_for(nm)))
                    res["extern"] += 1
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
        uc.mem_write(a, b"\\xc0\\x03\\x5f\\xd6")     # ret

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
        i = b.find(b"\\x00")
        return b if i < 0 else b[:i]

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
                    s = s[:x[2]].ljust(x[2], b"\\x00")
                else:
                    s = s + b"\\x00"
                uc_.mem_write(x[0], s)
                ret = x[0]
            elif name in ("strcat", "strncat"):
                dst = _cstr(x[0])
                src = _cstr(x[1])
                if name == "strncat":
                    src = src[:x[2]]
                s = dst + src + b"\\x00"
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
                        uc_.mem_write(ret, b"\\x00" * min(n, 4096))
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
            else:
                ret = 0
        except UcError:
            ret = 0
        uc_.reg_write(UC_ARM64_REG_X0, ret)
        # ret 指令已写好，无需改 PC
        return True

    return uc.hook_add(UC_HOOK_CODE, hook, begin=lo & ~0xFFF, end=hi)
'''
    # 插在 build_uc 之前
    i = src.index("def build_uc(")
    src = src[:i] + helper.strip("\n") + "\n\n\n" + src[i:]

# ── 4) build_uc 里接线 ────────────────────────────────────────────────
if "apply_relocs(uc, e)" not in src:
    old = """    uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS_BASE)
    return uc"""
    new = """    uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS_BASE)
    # 堆（malloc 桩用）
    try:
        uc.mem_map(HEAP_BASE, HEAP_SIZE, UC_PROT_ALL)
    except UcError:
        pass
    # 重定位：外部/内部 PLT 槽 + RELATIVE 指针
    try:
        rel = apply_relocs(uc, e)
        install_stubs(uc, rel.get("stubs") or {})
        uc.reloc_stats = rel
    except Exception as _ex:
        uc.reloc_stats = {"error": str(_ex)[:120]}
    return uc"""
    assert old in src, "build_uc tail not found"
    src = src.replace(old, new)

io.open(TARGET, "w", encoding="utf-8", newline="\n").write(src)
compile(src, TARGET, "exec")
print("patched %s (%d -> %d chars)" % (TARGET, len(orig), len(src)))
