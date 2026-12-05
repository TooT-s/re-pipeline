# -*- coding: utf-8 -*-
"""gate：sturb_pure.scan_words 与生产 sturb_scan 的 capstone 取槽结果是否等价。

若不等价，fast-anything 那条 13.9x/17x 只能算"纯内核 microbench"，
不能作为生产优化证据 —— 必须诚实区分。
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402
import sturb_pure as P  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

BASE = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a")


def capstone_slots(blob, base, max_insn):
    """复刻 sturb_scan 的取槽逻辑，返回 {off: byte}。"""
    regs, slots, cnt = {}, {}, 0
    for ii in Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(blob, base):
        cnt += 1
        if cnt > max_insn:
            break
        m = ii.mnemonic
        ops = [o.strip() for o in ii.op_str.split(",")]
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
    return slots


def compare(so, cap_func=8192, max_insn=4000, limit=None):
    e = L.Elf(so)
    starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))
    if limit:
        starts = starts[:limit]
    same = diff = skipped = 0
    examples = []
    for i, a in enumerate(starts):
        nxt = starts[i + 1] if i + 1 < len(starts) else a + cap_func
        size = min(nxt - a, cap_func)
        if size < 16:
            skipped += 1
            continue
        try:
            blob = e.read_at(a, size)
        except Exception:
            skipped += 1
            continue
        C = capstone_slots(blob, a, max_insn)
        R = P.scan_words(blob, a, None, max_insn)
        R = dict(R)
        if C == R:
            same += 1
        else:
            diff += 1
            if len(examples) < 5:
                ck, rk = set(C), set(R)
                examples.append({
                    "ea": hex(a), "n_c": len(C), "n_r": len(R),
                    "only_c": sorted(ck - rk)[:5], "only_r": sorted(rk - ck)[:5],
                    "val_diff": [(k, C[k], R[k]) for k in sorted(ck & rk)
                                 if C[k] != R[k]][:5],
                })
    print("%-22s 一致=%d 不一致=%d 跳过=%d  (共 %d 函数)"
          % (os.path.basename(so), same, diff, skipped, len(starts)))
    for x in examples:
        print("   ", x)


for name, limit in (("libflutter.so", 300), ("libSmartPlayer.so", 200)):
    p = os.path.join(BASE, name)
    if os.path.exists(p):
        compare(p, limit=limit)
