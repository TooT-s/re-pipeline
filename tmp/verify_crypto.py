# -*- coding: utf-8 -*-
"""verify-crypto: 用标准库对照验证库内 3 个密码学原语。

三个关键事实（2026-12-05 实测确认）：
1. `CicadaUtils::base64enc` 自己没有实现 —— 它 PLT 调 **FFmpeg libavutil**
   的 `av_base64_encode`。`base64dec` 调 `av_base64_decode`。
2. `CicadaUtils::hmac_sha1` 调 `av_hmac_alloc/init/update/final`（同样是
   libavutil）。**参数顺序是 (out**, msg, msglen, key, keylen)** ——
   反汇编证据：`init(ctx, arg4, arg5)` + `update(ctx, arg2, arg3)`。
3. libc++ std::string 布局（我第一版读反了）：
       long : [0..7]=cap [8..15]=size [16..23]=data_ptr
       short: [0]=size<<1, [1..23]=data（SSO）
   判据是 byte[0] & 1 —— long 时 cap 的最低位为 1。
"""
import base64
import binascii
import hashlib
import hmac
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


def read_cxx_string(mu, addr):
    """按 libc++ 真实布局读 std::string。"""
    b = rd(mu, addr, 24)
    if len(b) < 24:
        return {"err": "unreadable"}
    first = b[0]
    if first & 1:                       # long
        cap = int.from_bytes(b[0:8], "little")
        size = int.from_bytes(b[8:16], "little")
        ptr = int.from_bytes(b[16:24], "little")
        if size > 0x10000:
            return {"err": "bad long size", "size": size}
        return {"mode": "long", "cap": cap & ~1, "size": size,
                "s": rd(mu, ptr, size).decode("utf-8", "replace")}
    size = first >> 1                   # short
    return {"mode": "short", "size": size,
            "s": b[1:1 + size].decode("utf-8", "replace")}


def call(mu, fn, args, max_insn=600000, sret=SRET):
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


def main():
    path = sys.argv[1]
    e = Elf(path)
    out = {"path": os.path.basename(path)}

    # ── 1) base64enc(const char*, int) -> std::string（sret 在 x8）────
    for payload in (b"hello", b"", b"\x00\x01\x02\xff",
                    b"The quick brown fox jumps over the lazy dog"):
        mu = build_uc(e, max_insn=600000)
        mu.mem_write(BUF, payload + b"\x00")
        mu.mem_write(SRET, b"\x00" * 32)
        ok, err = call(mu, e.syms["_ZN11CicadaUtils9base64encEPKci"],
                       [BUF, len(payload)])
        got = read_cxx_string(mu, SRET)
        want = base64.b64encode(payload).decode()
        out.setdefault("base64enc", []).append({
            "in_hex": binascii.hexlify(payload[:16]).decode(),
            "in_len": len(payload),
            "ok": ok, "err": err,
            "got": got.get("s"), "mode": got.get("mode"),
            "want": want, "match": got.get("s") == want,
        })

    # ── 2) hmac_sha1(out**, msg, msglen, key, keylen) ────────────────
    for key, msg in ((b"key", b"The quick brown fox jumps over the lazy dog"),
                     (b"", b"abc"),
                     (b"a" * 64, b"b" * 200)):
        kb, mb = SCRATCH + 0x20000, SCRATCH + 0x30000
        outp = SCRATCH + 0x40000
        mu = build_uc(e, max_insn=1200000)
        mu.mem_write(kb, key + b"\x00")
        mu.mem_write(mb, msg + b"\x00")
        mu.mem_write(outp, b"\x00" * 8)
        ok, err = call(mu, e.syms["_ZN11CicadaUtils9hmac_sha1EPPhPKhjS3_j"],
                       [outp, mb, len(msg), kb, len(key)],
                       max_insn=1200000)
        ptr = int.from_bytes(rd(mu, outp, 8), "little")
        digest = rd(mu, ptr, 20) if 0x1000 < ptr < 0x80000000 else b""
        want = hmac.new(key, msg, hashlib.sha1).digest()
        out.setdefault("hmac_sha1", []).append({
            "key_len": len(key), "msg_len": len(msg),
            "ok": ok, "err": err, "out_ptr": hex(ptr),
            "got": binascii.hexlify(digest).decode(),
            "want": binascii.hexlify(want).decode(),
            "match": digest == want,
        })

    # ── 3) AES 回归（确认没被新桩改坏）───────────────────────────────
    out["aes_regression"] = "see tmp/aes_harness.py"

    passed = sum(1 for k in ("base64enc", "hmac_sha1")
                 for r in out.get(k, []) if r["match"])
    total = sum(len(out.get(k, [])) for k in ("base64enc", "hmac_sha1"))
    out["summary"] = {"pass": passed, "total": total}

    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
