# -*- coding: utf-8 -*-
"""sret-probe: 处理返回 std::string 的 C++ 函数（Itanium ABI 隐藏首参 x8）。

`_ZN11CicadaUtils9base64encEPKci` 的 mangled 名只编码显式参数 (char const*, int)，
但 C++ 里它返回 std::string —— 实际调用约定是 base64enc(std::string* sret, char const*, int)，
sret 在 **x8**（AArch64 的间接结果寄存器）。

libc++ 的 std::string 布局（24 字节）：
  [0..7]  data 指针（短串时指向自身 +1）
  [8..15] size
  [16..23] 容量/标志（短串时 = size<<1 | 1，末字节为 0）

只读 [0..7] 与 [8..15] 就够了。
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import (Elf, build_uc, SCRATCH,  # noqa: E402
                          UC_ARM64_REG_X0, UC_ARM64_REG_X8, UC_ARM64_REG_SP,
                          UC_ARM64_REG_LR, UC_ARM64_REG_PC)
from unicorn import UcError  # noqa: E402

BUF = SCRATCH + 0x1000
SRET = SCRATCH + 0x80000
RET = 0x9000000


def rd(mu, a, n):
    try:
        return bytes(mu.mem_read(a, n))
    except UcError:
        return b""


def call_sret(mu, fn, args, max_insn=400000, sret=SRET):
    mu.reg_write(UC_ARM64_REG_SP, 0x7E000000 + 0x100000)
    mu.reg_write(UC_ARM64_REG_X8, sret)
    for i, a in enumerate(args):
        mu.reg_write(UC_ARM64_REG_X0 + i, a)
    mu.reg_write(UC_ARM64_REG_LR, RET)
    mu.reg_write(UC_ARM64_REG_PC, fn)
    try:
        mu.emu_start(fn, RET, count=max_insn)
        return True, None
    except UcError as ex:
        return False, str(ex)


def read_string(mu, addr):
    """读 libc++ std::string。"""
    blob = rd(mu, addr, 24)
    if len(blob) < 24:
        return {"err": "unreadable", "addr": hex(addr)}
    ptr = int.from_bytes(blob[0:8], "little")
    size = int.from_bytes(blob[8:16], "little")
    cap = int.from_bytes(blob[16:24], "little")
    # 短串优化：ptr == addr+1，size <= 22
    if size > 0x10000:
        return {"err": "bad size", "addr": hex(addr), "ptr": hex(ptr),
                "size": size, "cap": hex(cap)}
    data = rd(mu, ptr, size) if size else b""
    return {"addr": hex(addr), "ptr": hex(ptr), "size": size,
            "sso": ptr == addr + 1,
            "s": data.decode("utf-8", "replace")}


def main():
    path = sys.argv[1]
    e = Elf(path)
    out = {"path": path}

    tests = [
        ("base64enc(char*,int)", "_ZN11CicadaUtils9base64encEPKci",
         [BUF, 5], b"hello", "aGVsbG8="),
    ]
    for label, sym, args, payload, want in tests:
        fn = e.syms.get(sym)
        if not fn:
            out[label] = {"skip": "symbol missing"}
            continue
        mu = build_uc(e, max_insn=400000)
        mu.mem_write(BUF, payload + b"\x00")
        mu.mem_write(SRET, b"\x00" * 32)
        ok, err = call_sret(mu, fn, args)
        got = read_string(mu, SRET)
        got["ok"] = ok
        got["err"] = err
        got["want"] = want
        got["match"] = got.get("s") == want
        out[label] = got

    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
