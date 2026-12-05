# -*- coding: utf-8 -*-
"""验证 ida_domain.microcode 的高层封装是否真可用:
1) 枚举枚举值 (MicroOpcode / MicroOperandType / MicroMaturity)
2) MicroBlockArray 的图改写原语 (split/merge/remove_unreachable/replace_successor)
3) MicroOperand.value()/block_ref() 是否比裸 mop 可靠
4) MicroInstruction.is_conditional_jump() 是否真判据

这一层如果可用, deobf 就不该自己写 DCG, 而应建在它上面。
"""
import sys, os, io, json, shutil, tempfile, warnings
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_domain
from ida_domain import microcode as mc

out = {}

# ── 1) 枚举规模 ──
out["enums"] = {
    "MicroOpcode": len(list(mc.MicroOpcode)),
    "MicroOperandType": len(list(mc.MicroOperandType)),
    "MicroMaturity": len(list(mc.MicroMaturity)),
    "MicroBlockType": len(list(mc.MicroBlockType)),
    "MicroBlockFlags": len(list(mc.MicroBlockFlags)),
}
out["maturity_names"] = [(int(e), e.name) for e in mc.MicroMaturity]
JUMPS = [e.name for e in mc.MicroOpcode if "j" == e.name[2:3]]
out["jump_opcodes"] = JUMPS

# ── 2) Microcode / MicroBlockArray 入口签名 ──
out["microcode_class"] = [n for n in dir(mc.Microcode) if not n.startswith("_")][:30]
out["blockarray_methods"] = [n for n in dir(mc.MicroBlockArray) if not n.startswith("_")]

# ── 3) 真函数上跑 ──
src = os.path.abspath(r"bn_extract\plugins\windbg-installer.exe")
dst = os.path.join(tempfile.gettempdir(), "mc1.exe")
shutil.copyfile(src, dst)
db = ida_domain.Database.open(dst, save_on_close=False)
cands = sorted((x.size(), x.start_ea) for x in db.functions.get_all())
ea = cands[-1][1]
f = db.functions.get_by_address(ea) if hasattr(db.functions, "get_by_address") else None
out["func_api"] = [n for n in dir(db.functions) if "micro" in n.lower() or "decomp" in n.lower()]

# 找生成 microcode 的入口
gen = None
for attr in ("get_microcode", "microcode", "get_microcode_at"):
    if hasattr(db.functions, attr):
        gen = attr
        break
out["gen_attr"] = gen
raw = None
if gen:
    try:
        raw = getattr(db.functions, gen)(f.start_ea if hasattr(f, "start_ea") else ea)
        out["gen_ok"] = True
        out["gen_type"] = type(raw).__name__
    except Exception as e:
        out["gen_err"] = "%s: %s" % (type(e).__name__, str(e)[:140])

if raw is not None:
    # 若是 Microcode 包装再取 BlockArray
    arr = None
    for attr in ("block_array", "mba", "blocks", "microcode", "raw"):
        if hasattr(raw, attr):
            v = getattr(raw, attr)
            if v is not None and "BlockArray" in type(v).__name__:
                arr = v
                out["arr_attr"] = attr
                break
    out["raw_type_methods"] = [n for n in dir(raw) if not n.startswith("_")][:30]
    if arr is None and "BlockArray" in type(raw).__name__:
        arr = raw
        out["arr_attr"] = "self"
    if arr is not None:
        try:
            arr.build_graph()
            out["build_graph"] = "ok"
        except Exception as e:
            out["build_graph"] = "err: %s" % type(e).__name__
        # 块/边统计
        try:
            n = len(arr)
        except Exception:
            n = None
        out["block_count"] = n
        if n:
            b0 = arr[0] if hasattr(arr, "__getitem__") else None
            if b0 is not None:
                out["block0"] = {
                    "succ_count": b0.successor_count(),
                    "pred_count": b0.predecessor_count(),
                    "succ_serials": b0.successor_serials()[:8],
                }
            # 真判据测试: 用 is_conditional_jump 数跳转
            ncond = 0
            njump = 0
            nvar = 0
            samples = []
            for bi in range(n):
                b = arr[bi]
                insn = b.head if hasattr(b, "head") else None
                g = 0
                while insn is not None and g < 5000:
                    g += 1
                    try:
                        if insn.is_conditional_jump():
                            ncond += 1
                        elif insn.is_jump():
                            njump += 1
                    except Exception:
                        pass
                    insn = insn.next if hasattr(insn, "next") else None
            out["insn_stats"] = {"cond_jumps": ncond, "jumps": njump}
            # MicroOperand.value() 在真常数上
            b = arr[0]
            insn = getattr(b, "head", None)
            g = 0
            while insn is not None and g < 40:
                g += 1
                try:
                    for op, name in ((insn.l(), "l"), (insn.r(), "r"), (insn.d(), "d")):
                        if op is not None and op.is_number():
                            samples.append({"pos": name, "value": op.value(),
                                            "size": op.size(),
                                            "optype": int(op.type())})
                except Exception:
                    pass
                insn = insn.next if hasattr(insn, "next") else None
            out["operand_samples"] = samples[:12]
db.close()

io.open("tmp/mc1.json", "w", encoding="utf-8").write(json.dumps(out, indent=2, ensure_ascii=False))
print(json.dumps({k: v for k, v in out.items() if k not in ("microcode_class",)},
                 indent=2, ensure_ascii=False)[:3600])
