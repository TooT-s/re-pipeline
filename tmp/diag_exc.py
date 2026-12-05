# -*- coding: utf-8 -*-
"""诊断 sweep 里剩余 UC_ERR_EXCEPTION 的成因：PC=0? 未映射? udf?

对一批 eh 函数逐个跑，捕获异常时的 PC 与最后执行的指令。
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import Elf, build_uc  # noqa: E402
from unicorn import UcError  # noqa: E402
from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_X0  # noqa: E402

path = sys.argv[1]
budget = int(sys.argv[2]) if len(sys.argv) > 2 else 60
max_insn = int(sys.argv[3]) if len(sys.argv) > 3 else 4000

e = Elf(path)
starts = sorted(set(list(e.syms.values()) + e.recover_eh()))
step = max(1, len(starts) // budget)
cands = starts[::step][:budget]

# 记录最后执行指令
last = {}
mu = build_uc(e, max_insn=max_insn)
lastinsn = {"pc": 0, "blob": b""}


def hook(uc, addr, size, ud):
    lastinsn["pc"] = addr
    try:
        lastinsn["blob"] = bytes(uc.mem_read(addr, 4))
    except UcError:
        lastinsn["blob"] = b""
    return True


mu.hook_add(0x01, hook, begin=0, end=0xFFFFFFFFFFFFFFFF)

reasons = {}
fails = []
for a in cands:
    sp = 0x7E100000
    mu.reg_write(UC_ARM64_REG_SP, sp)
    mu.reg_write(UC_ARM64_REG_LR, 0x9000000)
    for i in range(8):
        mu.reg_write(UC_ARM64_REG_X0 + i, 0)
    try:
        mu.emu_start(a, 0x9000000, count=max_insn)
    except UcError as ex:
        pc = mu.reg_read(UC_ARM64_REG_PC)
        blob = lastinsn.get("blob") or b""
        key = "%s pc=0x%x insn=%s" % (str(ex)[:28], pc, blob.hex() or "??")
        reasons[key] = reasons.get(key, 0) + 1
        fails.append({"entry": hex(a), "err": str(ex)[:40], "pc": hex(pc),
                      "last_insn": blob.hex()})
    except Exception as ex:
        key = "%s: %s" % (type(ex).__name__, str(ex)[:40])
        reasons[key] = reasons.get(key, 0) + 1

print("candidates", len(cands), "failed", len(fails))
for k, v in sorted(reasons.items(), key=lambda x: -x[1])[:15]:
    print("  %-70s x%d" % (k, v))
json.dump(fails[:30], open(r"tmp\err_cases.json", "w"), indent=1)
