# -*- coding: utf-8 -*-
"""验证 sturb 混淆串的位移量：从紧跟其后的 add/sub/eor 立即数读出真值。

方法（不靠暴破）：对每个命中函数，
  1) 收集 sturb [x29,#off] 的字节；
  2) 在 sturb 之后 400 条指令内找 add/sub/eor 带立即数且立即数 <64 的那条；
  3) 用它解一遍，和暴破结果比对。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"

HITS = [
    ("checkPlugin",        0x14FA9C, 5),
    ("unknown_a",          0x11A524, 7),
    ("unknown_b",          0x11C388, 3),
    ("unknown_c",          0x11BD34, None),
    ("vod",                0x1E0360, 4),
    ("live",               0x1E146C, None),
    ("sls_track",          0x1F6B78, 2),
    ("alidns",             0x2F2764, 13),
    ("oss_player",         0x2F927C, 2),
]


def main():
    e = Elf(SO)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    out = []
    for tag, ea, delta in HITS:
        blob = e.read_at(ea, 0x2000)
        regs = {}
        slots = {}
        imms = []
        n = 0
        for ii in md.disasm(blob, ea):
            n += 1
            if n > 3000:
                break
            m = ii.mnemonic
            ops = [o.strip() for o in ii.op_str.split(",")]
            if m in ("mov", "movz") and len(ops) == 2 and ops[1].startswith("#"):
                try:
                    regs[ops[0]] = int(ops[1].lstrip("#"), 0) & 0xFF
                except Exception:
                    pass
                continue
            if m in ("add", "sub", "eor", "and", "adds", "subs") \
                    and len(ops) == 3 and ops[2].startswith("#"):
                try:
                    iv = int(ops[2].lstrip("#"), 0)
                except Exception:
                    continue
                if iv < 64:
                    imms.append([m, iv, hex(ii.address), ii.op_str])
                continue
            if m in ("sturb", "strb", "restrb") and len(ops) >= 2:
                src = ops[0]
                mem = ii.op_str[ii.op_str.find("["):]
                if "#" not in mem:
                    continue
                try:
                    off = int(mem.split("#")[1].split("]")[0].strip(), 0)
                except Exception:
                    continue
                if src in regs:
                    slots[off] = regs[src]
        keys = sorted(slots)
        run = bytearray()
        prev = None
        best = bytearray()
        for k in keys:
            if prev is None or k == prev + 1:
                run.append(slots[k])
            else:
                if len(run) > len(best):
                    best = run
                run = bytearray([slots[k]])
            prev = k
        if len(run) > len(best):
            best = run
        txt = None
        if delta is not None and best:
            txt = "".join(chr((b - delta) & 0x7F) if 32 <= (b - delta) & 0x7F < 127
                          else "\x00" for b in best)
        out.append({"tag": tag, "ea": hex(ea), "slots": len(slots),
                    "run": len(best), "brute_delta": delta,
                    "decoded": txt, "imm_ops": imms[:8]})
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
