# -*- coding: utf-8 -*-
"""aes-harness: 在 unicorn 里直接调用 libsaasCorePlayer.so 导出的 AES API，
用 NIST FIPS-197 / SP 800-38A 测试向量验证实现是否正确。

这是「主动模拟」最有说服力的一步：不反编译、不猜，直接执行导出的
AES_init_ctx / AES_CBC_encrypt_buffer，把已知明文+密钥喂进去，比对
已知密文。能对上 → 实现是标准 AES；对不上 → 自定义/魔改。

AES-128 密钥: 2b7e151628aed2a6abf7158809cf4f3c
明文(ECB):   6bc1bee22e409f96e93d7e117393172a
密文(ECB):   3ad77bb40d7a3660a89ecaf32466ef97
IV:          000102030405060708090a0b0c0d0e0f
CBC 密文:    7649abac8119b246cee98e9b12e9197d
"""
import binascii
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import Elf, build_uc, SCRATCH  # noqa: E402
from unicorn import UcError  # noqa: E402
from unicorn.arm64_const import (UC_ARM64_REG_SP, UC_ARM64_REG_LR,  # noqa: E402
                                UC_ARM64_REG_X0, UC_ARM64_REG_X1,
                                UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                                UC_ARM64_REG_PC)

KEY = binascii.unhexlify("2b7e151628aed2a6abf7158809cf4f3c")
PLAIN = binascii.unhexlify("6bc1bee22e409f96e93d7e117393172a")
IV = binascii.unhexlify("000102030405060708090a0b0c0d0e0f")
EXP_ECB = binascii.unhexlify("3ad77bb40d7a3660a89ecaf32466ef97")
EXP_CBC = binascii.unhexlify("7649abac8119b246cee98e9b12e9197d")

SEC = SCRATCH                 # 0x12000000
CTX = SEC                      # AES_ctx (~256B)
PT = SEC + 0x1000              # 明文/密文缓冲
KEYB = SEC + 0x2000
IVB = SEC + 0x3000
RET = SEC + 0x4000


def run_call(mu, fn, args, timeout_insn=200000):
    """调用 fn(args...)，返回 (ok, error)。"""
    sp = 0x7E000000 + 0x100000
    mu.reg_write(UC_ARM64_REG_SP, sp)
    for i, a in enumerate(args):
        mu.reg_write(UC_ARM64_REG_X0 + i, a)
    # LR 指向 RET（函数返回即停）
    mu.reg_write(UC_ARM64_REG_LR, RET)
    mu.reg_write(UC_ARM64_REG_PC, fn)
    try:
        mu.emu_start(fn, RET, count=timeout_insn)
        return True, None
    except UcError as ex:
        return False, str(ex)


def main():
    path = sys.argv[1]
    e = Elf(path)
    mu = build_uc(e, max_insn=400000)

    def rd(a, n):
        return bytes(mu.mem_read(a, n))

    # 播种
    mu.mem_write(CTX, b"\0" * 0x100)
    mu.mem_write(KEYB, KEY)
    mu.mem_write(PT, PLAIN)
    mu.mem_write(IVB, IV)

    out = {"path": path}

    # 1) ECB 加密: AES_init_ctx(&ctx, key); AES_ECB_encrypt(&ctx, buf)
    ok1, err1 = run_call(mu, e.syms["AES_init_ctx"], [CTX, KEYB])
    ok2, err2 = run_call(mu, e.syms["AES_ECB_encrypt"], [CTX, PT])
    got_ecb = rd(PT, 16)
    exp = EXP_ECB
    # 有的实现只做轮函数, 不含 AddRoundKey 之外的差异; 先看是否命中标准
    out["ecb"] = {
        "init_ok": ok1, "init_err": err1, "enc_ok": ok2, "enc_err": err2,
        "got": binascii.hexlify(got_ecb).decode(),
        "want": binascii.hexlify(exp).decode(),
        "match": got_ecb == exp,
        "roundtrip": getattr(mu, "stop_reason", None),
    }

    # 2) ECB 解密回原文
    ok3, err3 = run_call(mu, e.syms["AES_init_ctx"], [CTX, KEYB])
    ok4, err4 = run_call(mu, e.syms["AES_ECB_decrypt"], [CTX, PT])
    got_dec = rd(PT, 16)
    out["ecb_dec"] = {
        "ok": ok3 and ok4, "err": err3 or err4,
        "got": binascii.hexlify(got_dec).decode(),
        "want": binascii.hexlify(PLAIN).decode(),
        "match": got_dec == PLAIN,
    }

    # 3) CBC 加密: AES_init_ctx_iv(&ctx,key,iv); AES_CBC_encrypt_buffer(&ctx,buf,16)
    mu.mem_write(PT, PLAIN)
    mu.mem_write(CTX, b"\0" * 0x100)
    ok5, err5 = run_call(mu, e.syms["AES_init_ctx_iv"], [CTX, KEYB, IVB])
    ok6, err6 = run_call(mu, e.syms["AES_CBC_encrypt_buffer"], [CTX, PT, 16])
    got_cbc = rd(PT, 16)
    out["cbc"] = {
        "init_ok": ok5, "init_err": err5, "enc_ok": ok6, "enc_err": err6,
        "got": binascii.hexlify(got_cbc).decode(),
        "want": binascii.hexlify(EXP_CBC).decode(),
        "match": got_cbc == EXP_CBC,
    }

    # 4) CBC 解密回原文
    mu.mem_write(CTX, b"\0" * 0x100)
    ok7, err7 = run_call(mu, e.syms["AES_init_ctx_iv"], [CTX, KEYB, IVB])
    ok8, err8 = run_call(mu, e.syms["AES_CBC_decrypt_buffer"], [CTX, PT, 16])
    got_cbcd = rd(PT, 16)
    out["cbc_dec"] = {
        "ok": ok7 and ok8, "err": err7 or err8,
        "got": binascii.hexlify(got_cbcd).decode(),
        "want": binascii.hexlify(PLAIN).decode(),
        "match": got_cbcd == PLAIN,
    }

    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
