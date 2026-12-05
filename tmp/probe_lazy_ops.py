# -*- coding: utf-8 -*-
"""sturb 热循环里 400 万次 str.strip / 178 万次 split 能不能省掉。

现在每条指令都做 operands 拆分，但后续只用到 12 个助记符的操作数。
先测"只对这 12 个拆"能省多少，并确认对 _sturb_deltas 的输入不变。
"""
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
starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))
CAP = 8192

# 真正需要操作数的助记符
NEED = frozenset(("mov", "movz", "sturb", "strb", "restrb",
                  "ldrb", "ldurb", "ldrsb",
                  "sub", "add", "subs", "adds"))

blobs = []
for i, a in enumerate(starts):
    nxt = starts[i + 1] if i + 1 < len(starts) else a + CAP
    size = min(nxt - a, CAP)
    if size < 16:
        continue
    try:
        blobs.append((a, e.read_at(a, size)))
    except Exception:
        pass
print("blobs = %d" % len(blobs))

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
N = 8000


def eager():
    """现状：每条都拆。"""
    acc = 0
    for a, blob in blobs[:N]:
        for (_ia, _isz, m, op_str) in md.disasm_lite(blob, a):
            ops = [o.strip() for o in op_str.split(",")]
            acc += len(ops)
    return acc


def lazy():
    """只对需要的助记符拆；其余给空 list（_sturb_deltas 里也没用）。"""
    acc = 0
    for a, blob in blobs[:N]:
        for (_ia, _isz, m, op_str) in md.disasm_lite(blob, a):
            if m in NEED:
                ops = [o.strip() for o in op_str.split(",")]
                acc += len(ops)
            else:
                ops = ()
    return acc


# 计数：两条路径下需要落槽的指令数应一致
def count_slots(eager_mode):
    slots_total = 0
    for a, blob in blobs[:2000]:
        regs = {}
        slots = 0
        for (_ia, _isz, m, op_str) in md.disasm_lite(blob, a):
            if eager_mode or m in NEED:
                ops = [o.strip() for o in op_str.split(",")]
            else:
                ops = ()
            if m in ("mov", "movz") and len(ops) == 2 and ops[1].startswith("#"):
                try:
                    regs[ops[0]] = int(ops[1].lstrip("#"), 0) & 0xFF
                except Exception:
                    pass
                continue
            if m in ("sturb", "strb", "restrb") and len(ops) >= 2:
                if ops[0] in regs:
                    slots += 1
        slots_total += slots
    return slots_total


best_e = best_l = 1e9
for _ in range(3):
    t0 = time.perf_counter(); eager(); best_e = min(best_e, time.perf_counter() - t0)
    t0 = time.perf_counter(); lazy();  best_l = min(best_l, time.perf_counter() - t0)
print("eager(每条拆) = %6.3f s" % best_e)
print("lazy(按需拆)  = %6.3f s  (%.2fx)" % (best_l, best_e / best_l))
print()
se, sl = count_slots(True), count_slots(False)
print("落槽数 eager=%d lazy=%d  一致=%s" % (se, sl, se == sl))
