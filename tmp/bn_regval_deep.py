# -*- coding: utf-8 -*-
"""找一个真能传播出常量的点: 遍历 MLIL 指令, 对每条取 rsp/rax, 找 type=ConstantValue"""
import json, sys
BP = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
if BP not in sys.path: sys.path.insert(0, BP)
import binaryninja as bn

bv = bn.load(r"C:\Windows\System32\notepad.exe")
out = {"samples": [], "types_seen": {}}
# 选 ?NPInit 最大函数
f = None
for g in bv.functions:
    if "NPInit" in g.name:
        f = g; break
if f is None:
    f = max(bv.functions, key=lambda x: len(list(x.basic_blocks)))
out["func"] = f.name[:50]
out["bb"] = len(list(f.basic_blocks))

VALS = ["rsp", "rax", "rcx", "rdx", "r8"]
seen = {}
for ins in list(f.mlil.instructions)[:400]:
    ea = ins.address
    for rn in VALS:
        try:
            v = f.get_reg_value_at(ea, rn)
        except Exception:
            continue
        t = str(getattr(v, "type", "?"))
        tn = "?"
        try:
            import binaryninja as _b
            for nm in dir(_b.enums.RegisterValueType):
                if not nm.startswith("_") and \
                   getattr(_b.enums.RegisterValueType, nm) == v.type:
                    tn = nm; break
        except Exception:
            pass
        seen[tn] = seen.get(tn, 0) + 1
        s = str(v)
        # 只收"有信息量"的: 非常量入/非常量未定
        if tn not in ("EntryValue", "UndeterminedValue") and \
           not s.startswith("<entry"):
            if len(out["samples"]) < 14:
                out["samples"].append({"ea": hex(ea), "reg": rn,
                                       "repr": s, "type": tn,
                                       "ins": str(ins)[:70]})
out["types_seen"] = seen
print(json.dumps(out, indent=1, ensure_ascii=False)[:4000])
