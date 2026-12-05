# -*- coding: utf-8 -*-
import json, sys
BP = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
if BP not in sys.path:
    sys.path.insert(0, BP)
import binaryninja as bn

bv = bn.load(r"C:\Windows\System32\notepad.exe")
out = {}

# 选一个真干活的函数（非 thunk，有多条指令）
target = None
for f in bv.functions:
    try:
        if (f.mlil and len(list(f.mlil.instructions)) > 30
                and not f.name.startswith("sub_")
                and "j_" not in f.name):
            target = f; break
    except Exception:
        continue
if target is None:
    target = next(iter(bv.functions))
out["func"] = target.name[:60]
out["start"] = hex(target.start)
mlil = target.mlil
ins = list(mlil.instructions)
out["mlil_n"] = len(ins)

# 找一条有写寄存器的 MLIL 指令
probe = None
for i in ins:
    try:
        if list(i.regs_written):
            probe = i; break
    except Exception:
        continue
if probe is None:
    probe = ins[0]
out["probe_ea"] = hex(probe.address)
out["probe_text"] = str(probe)[:120]
try:
    out["regs_written"] = [str(r) for r in probe.regs_written]
except Exception as ex:
    out["regs_written"] = "ERR " + str(ex)[:80]
try:
    out["regs_read"] = [str(r) for r in probe.regs_read]
except Exception as ex:
    out["regs_read"] = "ERR " + str(ex)[:80]

# get_reg_value_at
for lab, fn in [
    ("reg_after_rax", lambda: str(target.get_reg_value_after(probe.address, "rax"))
        if hasattr(target, "get_reg_value_after") else "NO"),
    ("reg_at_rax", lambda: str(target.get_reg_value_at(probe.address, "rax"))),
    ("reg_at_rsp", lambda: str(target.get_reg_value_at(probe.address, "rsp"))),
]:
    try:
        out[lab] = fn()
    except Exception as ex:
        out[lab] = "ERR " + type(ex).__name__ + ": " + str(ex)[:150]

# RegisterValue 的属性
try:
    rv = target.get_reg_value_at(probe.address, "rsp")
    out["rv_cls"] = type(rv).__name__
    out["rv_attrs"] = {a: str(getattr(rv, a))[:80] for a in dir(rv)
                       if not a.startswith("_") and not callable(
                           getattr(rv, a, None))}
except Exception as ex:
    out["rv_err"] = str(ex)[:150]

# get_stack_contents_at(addr, offset, size)
for off in (0, 8, 0x10, -0x10):
    try:
        v = target.get_stack_contents_at(probe.address, off, 8)
        out["stack_%d" % off] = str(v)
    except Exception as ex:
        out["stack_%d" % off] = "ERR " + str(ex)[:100]

# get_constant_data(state, value, size)
try:
    out["cvt_types"] = [m for m in dir(bn.enums.RegisterValueType)]
except Exception as ex:
    out["cvt_err"] = str(ex)[:120]
print(json.dumps(out, indent=1, ensure_ascii=False))
