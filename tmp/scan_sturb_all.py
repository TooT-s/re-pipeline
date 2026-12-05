# -*- coding: utf-8 -*-
"""全库扫描「mov 立即数 + sturb 逐字节」混淆串（按函数切片版）。

坑（已踩过一次）：libsaasCorePlayer.so 第一个 PT_LOAD 从 vaddr 0 起、带 X 权限，
前 256 字节是 ELF 头，对它一次性 md.disasm() 遇非法编码立刻停 → 0 条指令。
必须用 .eh_frame_hdr 的函数起点逐函数切片。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

SO = sys.argv[1] if len(sys.argv) > 1 else \
    r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"

WORDS = (" the ", " and ", " for ", " you ", " please ", " license ",
         " error ", " https://", "http://", " not ", " with ", " this ",
         " that ", " from ", " have ", " will ", " info ", " provide ",
         " correct ", " before ", " more ", " visit ", " api ", " sdk ",
         " key ", " video ", " player ", " failed ", " invalid ",
         " unsupported ", " missing ", " cannot ", " unable ", " file ",
         " path ", " your ", " is ", " are ", " to ", " of ", " in ",
         " on ", " be ", " or ", " please", " https")

MINLEN = 16
CAP_FUNC = 8192          # 单函数最多反汇编字节


def score(s):
    low = " " + s.lower() + " "
    n = 0
    for w in WORDS:
        n += low.count(w)
    if "https://" in low or "http://" in low:
        n += 3
    return n


def decode(b, delta):
    out = []
    for x in b:
        c = (x - delta) & 0x7F
        out.append(chr(c) if 32 <= c < 127 else "\x00")
    return "".join(out)


def best_decode(bs):
    cands = []
    for d in range(0, 26):
        t = decode(bs, d)
        cands.append((score(t), "rot+%d" % d, t))
    for k in range(1, 128):
        t = "".join(chr(x ^ k) if 32 <= (x ^ k) < 127 else "\x00" for x in bs)
        cands.append((score(t), "xor%02x" % k, t))
    cands.sort(key=lambda c: -c[0])
    return cands[0] if cands else (0, "-", "")


def runs_of(slots, minlen):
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


def main():
    e = Elf(SO)
    starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    found = []
    funcs_with_sturb = 0
    for i, a in enumerate(starts):
        nxt = starts[i + 1] if i + 1 < len(starts) else a + CAP_FUNC
        size = min(nxt - a, CAP_FUNC)
        if size < 8:
            continue
        try:
            blob = e.read_at(a, size)
        except Exception:
            continue
        regs = {}
        slots = {}
        for ii in md.disasm(blob, a):
            m = ii.mnemonic
            ops = [o.strip() for o in ii.op_str.split(",")]
            if m == "mov" and len(ops) == 2 and ops[1].startswith("#"):
                try:
                    regs[ops[0]] = int(ops[1].lstrip("#"), 0) & 0xFF
                except Exception:
                    pass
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
        if not slots:
            continue
        funcs_with_sturb += 1
        for r in runs_of(slots, MINLEN):
            sc, how, txt = best_decode(r)
            if sc >= 3:
                found.append({"ea": hex(a), "n": len(r), "score": sc,
                              "how": how, "text": txt})

    found.sort(key=lambda f: -f["score"])
    print(json.dumps({"so": SO, "funcs": len(starts),
                      "funcs_with_sturb": funcs_with_sturb,
                      "n": len(found), "found": found[:60]},
                     ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
