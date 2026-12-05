# -*- coding: utf-8 -*-
"""sts-chain: 验证 KeyManager / CicadaUtils 的 base64 与 hmac_sha1 是否
真的能跑通，以及它们与 SLS 上传链路的关系。

用已知输入喂进去，看输出是否与标准库一致：
  base64enc("hello")            -> "aGVsbG8="
  hmac_sha1(key="key", msg="msg") -> 与 hmac 标准实现比对

这两个函数是 SLS 日志上报的签名原语（x-log-signaturemethod:hmac-sha1）。
"""
import binascii
import hashlib
import hmac
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import (Elf, build_uc, SCRATCH,  # noqa: E402
                          UC_ARM64_REG_X0, UC_ARM64_REG_SP,
                          UC_ARM64_REG_LR, UC_ARM64_REG_PC)
from unicorn import UcError  # noqa: E402

SEC = SCRATCH
BUF = SEC + 0x1000
KEY = SEC + 0x2000
MSG = SEC + 0x3000
OUT = SEC + 0x4000
RET = 0x9000000


def call(mu, fn, args, max_insn=200000):
    mu.reg_write(UC_ARM64_REG_SP, 0x7E000000 + 0x100000)
    for i, a in enumerate(args):
        mu.reg_write(UC_ARM64_REG_X0 + i, a)
    mu.reg_write(UC_ARM64_REG_LR, RET)
    mu.reg_write(UC_ARM64_REG_PC, fn)
    try:
        mu.emu_start(fn, RET, count=max_insn)
        return True, None
    except UcError as ex:
        return False, str(ex)


def rd(mu, a, n):
    try:
        return bytes(mu.mem_read(a, n))
    except UcError:
        return b""


def cstr(mu, a, cap=512):
    b = rd(mu, a, cap)
    i = b.find(b"\x00")
    return b if i < 0 else b[:i]


def main():
    path = sys.argv[1]
    e = Elf(path)
    out = {"path": path}

    # ── 1) base64enc(const char*, int) ───────────────────────────────
    mu = build_uc(e, max_insn=400000)
    payload = b"hello"
    mu.mem_write(BUF, payload + b"\x00")
    ok, err = call(mu, e.syms["_ZN11CicadaUtils9base64encEPKci"], [BUF, len(payload)])
    x0 = mu.reg_read(UC_ARM64_REG_X0)
    got = cstr(mu, x0) if 0x1000 < x0 < 0x80000000 else b""
    out["base64enc"] = {
        "ok": ok, "err": err, "ret": hex(x0),
        "got": got.decode("ascii", "replace"),
        "want": "aGVsbG8=",
        "match": got.decode("ascii", "replace") == "aGVsbG8=",
    }

    # ── 2) base64dec(std::string) —— 返回 std::string，太难对接，跳过 ──
    # 改为验证 hmac_sha1(key, keylen, msg, msglen, out) 之类
    # 先看 hmac_sha1 的签名: _ZN11CicadaUtils9hmac_sha1EPPhPKhjS3_j
    # 解出来 = CicadaUtils::hmac_sha1(unsigned char**, unsigned char const*, unsigned int, unsigned char const*, unsigned int)
    # 猜测 (out_ptr_addr, key, keylen, msg, msglen)
    hk = b"key"
    hm = b"The quick brown fox jumps over the lazy dog"
    mu2 = build_uc(e, max_insn=800000)
    mu2.mem_write(KEY, hk + b"\x00")
    mu2.mem_write(MSG, hm + b"\x00")
    mu2.mem_write(SEC, b"\x00" * 8)          # unsigned char* out = NULL
    ok2, err2 = call(mu2, e.syms["_ZN11CicadaUtils9hmac_sha1EPPhPKhjS3_j"],
                     [SEC, KEY, len(hk), MSG, len(hm)], max_insn=800000)
    x0b = mu2.reg_read(UC_ARM64_REG_X0)
    op = int.from_bytes(rd(mu2, SEC, 8), "little")
    got20 = rd(mu2, op, 20) if 0x1000 < op < 0x80000000 else b""
    want20 = hmac.new(hk, hm, hashlib.sha1).digest()
    out["hmac_sha1"] = {
        "ok": ok2, "err": err2, "x0": hex(x0b), "out_ptr": hex(op),
        "got": binascii.hexlify(got20).decode(),
        "want": binascii.hexlify(want20).decode(),
        "match": got20 == want20,
    }

    # ── 3) KeyManager::Init 是否接受任意 key ─────────────────────────
    for nm in ("_ZN10KeyManager11GetInstanceEv", "_ZN10KeyManager4InitEPKcS1_"):
        out.setdefault("syms", {})[nm] = hex(e.syms.get(nm, 0))

    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
