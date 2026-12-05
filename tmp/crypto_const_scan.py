# -*- coding: utf-8 -*-
"""crypto-const-scan: 用密码学常量反查引用它的函数（按 eh_frame 函数边界遍历）。

为什么不能用整段反汇编：libsaasCorePlayer.so 的第一个 PT_LOAD 从 vaddr 0 开始、
带 X 权限，前 256 字节是 ELF 头 —— capstone 遇到非法编码就停，整段 0 条指令。
所以改为**按函数起点逐函数反汇编**：起点来自 dynsym + .eh_frame_hdr（15760 个），
这也是唯一能给出「哪个函数用了这个常量」的结构。

用法：
    python tmp/crypto_const_scan.py <so> [<so> ...] [--max-insn N]
"""
import io
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402
from capstone.arm64 import ARM64_OP_MEM, ARM64_OP_IMM  # noqa: E402

CONSTS = {
    "AES_SBOX": bytes([0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
                       0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76]),
    "AES_INV_SBOX": bytes([0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
                           0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb]),
    "AES_TE0": bytes([0xc6, 0x63, 0x63, 0xa5, 0xf8, 0x7c, 0x7c, 0x84,
                      0xee, 0x77, 0x77, 0x99, 0xf6, 0x7b, 0x7b, 0x8d]),
    "AES_RCON": bytes([0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]),
    "MD5_IV": bytes([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                     0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10]),
    "SHA256_K": bytes([0x42, 0x8a, 0x2f, 0x98, 0xd7, 0x28, 0xae, 0x22,
                       0x70, 0x38, 0x13, 0x44]),
    "SHA1_IV": bytes([0x67, 0x45, 0x23, 0x01, 0xef, 0xcd, 0xab, 0x89]),
    "SM4_SBOX": bytes([0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7,
                       0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05]),
    "B64_STD": b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef",
    "CHACHA_SIGMA": b"expand 32-byte k",
    "CRC32_TABLE": bytes([0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77,
                          0x2c, 0x61, 0x0e, 0xee]),
    "TEA_DELTA": bytes([0x09, 0x79, 0xb9, 0x9e]),
    "XXTEA_DELTA": bytes([0x9e, 0x37, 0x79, 0xb9]),
    "SM3_IV": bytes([0x73, 0x80, 0x16, 0x6f, 0x49, 0x14, 0xb2, 0xb9]),
    "SHA512_K": bytes([0x42, 0x8a, 0x2f, 0x98, 0xd7, 0x28, 0xae, 0x22]),
}


def all_offsets(data, needle, cap=64):
    out, start = [], 0
    while len(out) < cap:
        i = data.find(needle, start)
        if i < 0:
            break
        out.append(i)
        start = i + 1
    return out


def scan_one(path, max_insn=400, md=None):
    e = Elf(path)
    if not e.readable():
        return {"path": path, "skip": "not aarch64 (%s)" % e.machine}

    raw = io.open(path, "rb").read()

    # 文件偏移 -> vaddr
    loadmap = []
    for seg in e.elf.iter_segments():
        if seg["p_type"] != "PT_LOAD":
            continue
        loadmap.append((seg["p_offset"], seg["p_offset"] + seg["p_filesz"],
                        seg["p_vaddr"]))

    def off2va(off):
        for lo, hi, va in loadmap:
            if lo <= off < hi:
                return va + (off - lo)
        return None

    # 常量位置
    const_va = {}
    for name, needle in CONSTS.items():
        offs = all_offsets(raw, needle)
        vas = [v for v in (off2va(o) for o in offs) if v]
        if vas:
            const_va[name] = vas
    if not const_va:
        return {"path": path, "consts": {}, "hits": [],
                "sym": len(e.syms), "eh": len(e.recover_eh())}

    target2name = {}
    for nm, vas in const_va.items():
        for v in vas:
            target2name.setdefault(v, nm)

    # 函数边界
    starts = sorted(set(list(e.syms.values()) + e.recover_eh()))
    if not starts:
        return {"path": path, "consts": const_va, "hits": [],
                "error": "no function boundaries"}
    names = dict(e.names)

    # 可执行内存视图：vaddr -> bytes
    exec_segs = []
    for seg in e.elf.iter_segments():
        if seg["p_type"] != "PT_LOAD" or not (seg["p_flags"] & 1):
            continue
        try:
            exec_segs.append((seg["p_vaddr"], seg["p_vaddr"] + seg["p_filesz"],
                              seg.data()))
        except Exception:
            pass

    def slice_at(addr, want):
        for lo, hi, b in exec_segs:
            if lo <= addr < hi:
                end = min(hi, addr + want)
                return b[addr - lo:end - lo]
        return None

    if md is None:
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.detail = True

    hits = []
    for k, fstart in enumerate(starts):
        fend = starts[k + 1] if k + 1 < len(starts) else fstart + 0x2000
        span = min(fend - fstart, max_insn * 4)
        if span <= 0:
            continue
        blob = slice_at(fstart, span)
        if not blob:
            continue
        try:
            insns = list(md.disasm(blob, fstart))
        except Exception:
            continue
        for i in range(len(insns) - 1):
            a = insns[i]
            if a.mnemonic != "adrp" or len(a.operands) < 2:
                continue
            if a.operands[1].type != ARM64_OP_IMM:
                continue
            rd = a.reg_name(a.operands[0].reg)
            page = a.operands[1].imm
            nb = insns[i + 1]
            tgt = None
            if nb.mnemonic == "add" and len(nb.operands) >= 3:
                if nb.reg_name(nb.operands[1].reg) == rd and \
                        nb.operands[2].type == ARM64_OP_IMM:
                    tgt = page + nb.operands[2].imm
            elif nb.mnemonic == "ldr" and len(nb.operands) >= 2:
                mem = nb.operands[1].mem
                if mem is not None and nb.operands[1].type == ARM64_OP_MEM \
                        and nb.reg_name(mem.base) == rd:
                    tgt = page + mem.disp
            if tgt is None:
                continue
            nm = target2name.get(tgt)
            if nm:
                hits.append({"const": nm, "const_va": tgt,
                             "func": names.get(fstart) or ("sub_%X" % fstart),
                             "func_va": fstart,
                             "insn_va": a.address})
    # 去重（同函数同常量只留一条）
    seen = set()
    uniq = []
    for h in hits:
        key = (h["const"], h["func_va"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(h)
    uniq.sort(key=lambda x: (x["const"], x["func_va"]))
    return {"path": path,
            "consts": dict((k, len(v)) for k, v in const_va.items()),
            "sym": len(e.syms), "eh": len(e.recover_eh()),
            "funcs": len(starts), "hits": uniq}


def main():
    args = [a for a in sys.argv[1:]]
    max_insn = 400
    if "--max-insn" in args:
        i = args.index("--max-insn")
        max_insn = int(args[i + 1])
        del args[i:i + 2]
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    out = []
    for p in args:
        try:
            r = scan_one(p, max_insn, md)
        except Exception as ex:
            r = {"path": p, "error": "%s: %s" % (type(ex).__name__, str(ex)[:140])}
        out.append(r)
        print("[scan] %s -> %d hits" % (os.path.basename(p),
                                        len(r.get("hits") or [])))
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
