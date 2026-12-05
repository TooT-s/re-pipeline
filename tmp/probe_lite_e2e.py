# -*- coding: utf-8 -*-
"""在真实 sturb 路径上比 disasm vs disasm_lite 的端到端差，确认是否值得改。"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

SO = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a",
                  "libflutter.so")
e = L.Elf(SO)


def scan_lite(e, minlen=8, cap_func=8192, max_insn=4000, min_score=3):
    """sturb_scan 的 disasm_lite 版本，逻辑逐行对应。"""
    starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))
    found = []
    n_run = 0
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for i, a in enumerate(starts):
        nxt = starts[i + 1] if i + 1 < len(starts) else a + cap_func
        size = min(nxt - a, cap_func)
        if size < 16:
            continue
        try:
            blob = e.read_at(a, size)
        except Exception:
            continue
        regs = {}
        slots = {}
        insns = []
        cnt = 0
        for (addr, isz, m, op_str) in md.disasm_lite(blob, a):
            cnt += 1
            if cnt > max_insn:
                break
            ops = [o.strip() for o in op_str.split(",")]
            insns.append((m, ops))
            if m in ("mov", "movz") and len(ops) == 2 and ops[1].startswith("#"):
                try:
                    regs[ops[0]] = int(ops[1].lstrip("#"), 0) & 0xFF
                except Exception:
                    pass
                continue
            if m in ("sturb", "strb", "restrb") and len(ops) >= 2:
                src = ops[0]
                mem = op_str[op_str.find("["):]
                if "#" not in mem:
                    continue
                try:
                    off = int(mem.split("#")[1].split("]")[0].strip(), 0)
                except Exception:
                    continue
                if src in regs:
                    slots[off] = regs[src]
        if len(slots) < minlen:
            continue
        n_run += 1
        dels = L._sturb_deltas(insns)
        cands = dels if dels else list(range(0, 26))
        for raw in L._sturb_runs(slots, minlen):
            best = None
            for d in cands:
                t = L._sturb_decode(raw, d)
                sc = L._sturb_score(t)
                if best is None or sc > best[0]:
                    best = (sc, d, t)
            sc, d, txt = best
            if sc >= min_score:
                found.append({"ea": L.fmt_addr(a), "n": len(raw), "score": sc,
                              "delta": d, "text": txt})
    found.sort(key=lambda f: -f["score"])
    return {"funcs": len(starts), "funcs_with_sturb": n_run,
            "n": len(found), "found": found}


t0 = time.perf_counter()
r0 = L.sturb_scan(e, minlen=8)
t_dis = time.perf_counter() - t0

t0 = time.perf_counter()
r1 = scan_lite(e, minlen=8)
t_lite = time.perf_counter() - t0

print("disasm      = %6.2f s  funcs=%s with=%s n=%s"
      % (t_dis, r0["funcs"], r0["funcs_with_sturb"], r0["n"]))
print("disasm_lite = %6.2f s  funcs=%s with=%s n=%s  (%.2fx)"
      % (t_lite, r1["funcs"], r1["funcs_with_sturb"], r1["n"], t_dis / t_lite))
print("found 完全一致 =", r0["found"] == r1["found"])
