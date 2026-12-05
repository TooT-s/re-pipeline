# -*- coding: utf-8 -*-
"""静态筛 + 动态验证：先用 capstone 给 .eh_frame_hdr 的每个函数打分
（xor 密度 / 小立即数密度 / 回边数 / 调用数），只把分数最高的 N 个交给
unicorn 模拟。这是「盲扫全军覆没」之后的正确工作流。

用法: python tmp/ue_sweep.py <elf> [topN] [max_insn]
"""
import io
import json
import struct
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile

sys.path.insert(0, r"ops")
import uc_batch_lib as U  # noqa: E402


def load(path):
    f = io.open(path, "rb")
    e = ELFFile(f)
    data = io.open(path, "rb").read()
    segs = [(s["p_vaddr"], s["p_offset"], s["p_filesz"])
            for s in e.iter_segments() if s["p_type"] == "PT_LOAD"]
    return e, data, segs


def off_of(segs, va):
    for a, o, n in segs:
        if a <= va < a + n:
            return o + (va - a)
    return None


def eh_starts(e):
    sec = e.get_section_by_name(".eh_frame_hdr")
    if sec is None:
        return []
    d = sec.data()
    if len(d) < 12 or d[0] != 1:
        return []
    base = sec["sh_addr"]
    cnt = struct.unpack_from("<I", d, 8)[0]
    out = []
    off = 12
    for _ in range(cnt):
        if off + 8 > len(d):
            break
        a, _b = struct.unpack_from("<ii", d, off)
        out.append(base + a)
        off += 8
    return sorted(set(out))


EORS = {"eor", "eon"}
CONSTOPS = {"mov", "movz", "movk", "and", "orr", "add", "sub", "cmp", "lsl",
            "lsr", "asr", "ubfx", "sbfx", "bfi", "bfxil"}


def score(md, code, base, size):
    """返回 (n_insn, eor, consts, back, calls)。"""
    n = eor = consts = back = calls = 0
    for i in md.disasm(code, base):
        n += 1
        m = i.mnemonic
        if n > size:
            break
        if m in EORS:
            eor += 1
        elif m in CONSTOPS:
            consts += 1
        if m.startswith("b") and m != "bic":
            if m in ("bl", "blr", "blraa", "blraaz", "blrab", "blrabz"):
                calls += 1
            else:
                try:
                    t = int(i.op_str.lstrip("#"), 0)
                    if t < i.address:
                        back += 1
                except Exception:
                    pass
    return n, eor, consts, back, calls


def main():
    path = sys.argv[1]
    topn = int(sys.argv[2]) if len(sys.argv) > 2 else 24
    max_insn = int(sys.argv[3]) if len(sys.argv) > 3 else 60000
    e, data, segs = load(path)
    starts = eh_starts(e)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    if not starts:
        print(json.dumps({"error": "no eh_frame_hdr"}))
        return 1

    rows = []
    for idx, va in enumerate(starts):
        nxt = starts[idx + 1] if idx + 1 < len(starts) else va + 512
        size = max(16, min(nxt - va, 20000))
        o = off_of(segs, va)
        if o is None or o + size > len(data):
            continue
        n, eor, consts, back, calls = score(md, data[o:o + size], va, size)
        if n < 30 or n > 20000:
            continue
        if calls > 3 and n < 40:
            continue
        rows.append({"a": va, "size": size, "n": n, "eor": eor,
                     "xor": round(float(eor) / n, 4),
                     "cst": round(float(consts) / n, 4),
                     "back": back, "calls": calls})

    rows.sort(key=lambda r: (-r["xor"], -r["back"], -r["n"]))
    top = rows[:topn]

    elf = U.Elf(path)
    results = []
    for r in top:
        try:
            res = U.emulate(elf, r["a"], [], max_insn)
        except Exception as ex:
            results.append({"a": "0x%x" % r["a"], "err": str(ex)[:80]})
            continue
        results.append({
            "a": "0x%x" % r["a"], "xor": r["xor"], "back": r["back"],
            "n": r["n"], "run": res.get("run"), "insn": res.get("insn"),
            "wc": res.get("write_count"),
            "strs": (res.get("strings") or [])[:10],
        })

    out = {"elf": path, "eh_total": len(starts), "scanned": len(rows),
           "top": topn, "results": results,
           "hits": [x for x in results if x.get("strs")]}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
