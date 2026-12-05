# -*- coding: utf-8 -*-
"""确认常数值/操作码/块图的最终读法, 一次性定稿。"""
import sys, os, io, json, shutil, tempfile
sys.path.insert(0, r"D:\Lib\site-packages")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx
import ida_domain, ida_name

_src = r"bn_extract\plugins\windbg-installer.exe"
SAMPLE = os.path.join(tempfile.gettempdir(), "mcprobe5.exe")
shutil.copyfile(_src, SAMPLE)
db = ida_domain.Database.open(SAMPLE, save_on_close=False)

cands = sorted((f.size(), f.start_ea) for f in db.functions.get_all())
# 取最大的函数
sz, ea = cands[-1]
cf = hx.decompile(ea)
mba = cf.mba
out = {"func": {"ea": hex(ea), "size": sz, "name": ida_name.get_name(ea)},
       "mba": {"qty": mba.qty, "maturity": int(mba.maturity),
               "natural": str(getattr(mba, "natural", None))[:60]}}

# 1) 常数读法
samples = []
for bi in range(mba.qty):
    ins = mba.get_mblock(bi).head
    k = 0
    while ins is not None and k < 200:
        k += 1
        for side in ("l", "r", "d"):
            mop = getattr(ins, side, None)
            if mop is None or int(mop.t) != hx.mop_n:
                continue
            row = {"side": side, "op": str(ins.opcode)}
            try:
                row["nnn.value"] = str(mop.nnn.value)
            except Exception as e:
                row["nnn.value"] = "<%s>" % type(e).__name__
            for fn in ("value", "signed_value", "unsigned_value"):
                try:
                    row[fn + "()"] = str(getattr(mop, fn)())
                except Exception as e:
                    row[fn + "()"] = "<%s>" % type(e).__name__
            try:
                row["is_constant()"] = str(mop.is_constant())
            except Exception as e:
                row["is_constant()"] = "<%s>" % type(e).__name__
            samples.append(row)
            if len(samples) >= 4:
                break
        if len(samples) >= 4:
            break
        ins = ins.next
    if len(samples) >= 4:
        break
out["const_samples"] = samples

# 2) minsn.opcode 是不是属性
ins0 = mba.get_mblock(0).head
out["insn_opcode"] = {"attr": str(getattr(ins0, "opcode", "<missing>")),
                      "callable": callable(getattr(ins0, "opcode", None)),
                      "has_op": hasattr(ins0, "op")}

# 3) 块图: 常数分支 / 远跳
flags = {}
for bi in range(mba.qty):
    b = mba.get_mblock(bi)
    succ = [int(x) for x in b.succset]
    pred = [int(x) for x in b.predset]
    tail = b.tail
    opc = int(tail.opcode) if tail is not None else -1
    if opc in (hx.m_jcnd, hx.m_jnz, hx.m_jz) and int(tail.l.t) == hx.mop_n:
        flags.setdefault("cond_on_const", []).append(
            {"block": bi, "opcode": opc, "const": str(tail.l.nnn.value), "succ": succ})
    if opc == hx.m_goto or opc == hx.m_jcnd:
        if int(tail.d.t) == hx.mop_b and len(succ) >= 1:
            tgt = int(tail.d.b)
            span = abs(tgt - bi)
            if span > 8:
                flags.setdefault("far_jump", []).append(
                    {"block": bi, "target": tgt, "span": span, "opcode": opc})
    if len(succ) > 2:
        flags.setdefault("multibranch", []).append({"block": bi, "nsucc": len(succ)})
out["flags"] = {k: v[:8] for k, v in flags.items()}
out["flag_counts"] = {k: len(v) for k, v in flags.items()}
# 4) 支配/循环信息
out["natural"] = str(mba.natural)[:200] if hasattr(mba, "natural") else "n/a"
db.close()
io.open("tmp/mc_api4.json", "w", encoding="utf-8").write(
    json.dumps(out, indent=2, ensure_ascii=False))
print("ok")
