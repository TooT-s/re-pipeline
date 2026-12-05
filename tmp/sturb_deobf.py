# -*- coding: utf-8 -*-
"""确定性还原「mov 立即数 + sturb 逐字节」混淆串。

不再暴破位移量：在 sturb 段之后找解密循环
    ldrb  wN, [xM, #off]
    sub   wN, wN, #K        (或 add)
    sturb wN, [xM, #off]
K 就是位移量。IDA 对 0x1f6b78 / 0x11a524 / 0x14fa9c 反编译分别给出
`src[i] -= 2` / `-= 7` / `-= 5`，与本脚本从 sub 立即数读到的值一致。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

WORDS = (" the ", " and ", " for ", " you ", " please ", " license ",
         " error ", " https://", "http://", " not ", " with ", " this ",
         " that ", " from ", " have ", " will ", " info ", " provide ",
         " correct ", " before ", " more ", " visit ", " api ", " sdk ",
         " key ", " video ", " player ", " failed ", " invalid ",
         " unsupported ", " missing ", " cannot ", " unable ", " file ",
         " path ", " your ", " used ", " only ", " log ", " track ",
         " ali ", " aliyun ", " logstore ", " project ")

MINLEN = 12
CAP_FUNC = 8192


def score(s):
    low = " " + s.lower() + " "
    n = sum(low.count(w) for w in WORDS)
    if "https://" in low:
        n += 4
    return n


def decode(bs, delta):
    out = []
    for x in bs:
        c = (x - delta) & 0x7F
        out.append(chr(c) if 32 <= c < 127 else "\x00")
    return "".join(out)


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
                out.append((keys[0], bytes(cur)))
            cur = bytearray([slots[k]])
        prev = k
    if len(cur) >= minlen:
        out.append((keys[0], bytes(cur)))
    return out


def find_deltas(insns):
    """在指令流里找 ldrb/sub|add/store 循环，返回候选位移量(按出现序)。"""
    dels = []
    recent_ldrb = False
    for m, ops, addr in insns:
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
                if k not in dels:
                    dels.append(k if m.startswith("sub") else (256 - k) & 0x7F)
            recent_ldrb = False
            continue
        if m in ("sturb", "strb", "restrb", "stur", "str"):
            recent_ldrb = False
    return dels


def scan(so, verbose=False):
    e = Elf(so)
    starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    found = []
    n_run = 0
    for i, a in enumerate(starts):
        nxt = starts[i + 1] if i + 1 < len(starts) else a + CAP_FUNC
        size = min(nxt - a, CAP_FUNC)
        if size < 16:
            continue
        try:
            blob = e.read_at(a, size)
        except Exception:
            continue
        regs = {}
        slots = {}
        insns = []
        limit = 0
        for ii in md.disasm(blob, a):
            limit += 1
            if limit > 4000:
                break
            m = ii.mnemonic
            ops = [o.strip() for o in ii.op_str.split(",")]
            insns.append((m, ops, ii.address))
            if m in ("mov", "movz") and len(ops) == 2 and ops[1].startswith("#"):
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
        if len(slots) < MINLEN:
            continue
        n_run += 1
        dels = find_deltas(insns)
        for base_off, raw in runs_of(slots, MINLEN):
            best = None
            for d in dels:
                t = decode(raw, d)
                sc = score(t)
                if best is None or sc > best[0]:
                    best = (sc, d, t)
            if best is None:
                for d in range(0, 26):
                    t = decode(raw, d)
                    sc = score(t)
                    if best is None or sc > best[0]:
                        best = (sc, d, t)
            sc, d, txt = best
            if sc >= 3:
                found.append({"ea": hex(a), "off": hex(base_off), "n": len(raw),
                              "score": sc, "delta": d,
                              "deltas_seen": dels[:6], "text": txt})
    found.sort(key=lambda f: -f["score"])
    return {"so": so, "funcs": len(starts), "funcs_with_sturb": n_run,
            "n": len(found), "found": found}


if __name__ == "__main__":
    so = sys.argv[1] if len(sys.argv) > 1 else \
        r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
    out = sys.argv[2] if len(sys.argv) > 2 else None
    res = scan(so)
    txt = json.dumps(res, ensure_ascii=False, indent=1)
    if out:
        open(out, "w", encoding="utf-8").write(txt)
        print("wrote %s  funcs=%d with_sturb=%d n=%d"
              % (out, res["funcs"], res["funcs_with_sturb"], res["n"]))
    else:
        print(txt)
