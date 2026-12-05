# -*- coding: utf-8 -*-
"""microcode 操作数/控制流 API 形状 -> JSON (避开 stdout 过滤干扰)。"""
import sys, os, io, json, shutil, tempfile
sys.path.insert(0, r"D:\Lib\site-packages")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx
import ida_domain, ida_name

_src = r"bn_extract\plugins\windbg-installer.exe"
SAMPLE = os.path.join(tempfile.gettempdir(), "mcprobe3.exe")
shutil.copyfile(_src, SAMPLE)
db = ida_domain.Database.open(SAMPLE, save_on_close=False)

cands = []
for f in db.functions.get_all():
    try:
        sz = f.size()
    except TypeError:
        sz = f.size
    cands.append((sz, f.start_ea))
cands.sort()
sz, ea = cands[len(cands) // 2]
out = {"target": {"ea": hex(ea), "size": sz, "name": ida_name.get_name(ea)}}

cf = hx.decompile(ea)
mba = cf.mba
out["mba"] = {"qty": mba.qty, "maturity": int(mba.maturity)}

blk = mba.get_mblock(0)
blk_info = {}
for attr in ("nsucc", "npred", "succset", "predset", "serial", "start", "end", "type", "nextb", "prevb"):
    v = getattr(blk, attr, None)
    if v is None:
        blk_info[attr] = "missing"
        continue
    if callable(v):
        try:
            blk_info[attr] = {"kind": "callable", "value": str(v())[:80]}
        except Exception as e:
            blk_info[attr] = {"kind": "callable", "error": type(e).__name__}
    else:
        blk_info[attr] = {"kind": "attr", "value": str(v)[:80]}
out["mblock"] = blk_info

# 找一个有分支的块
br = None
for bi in range(mba.qty):
    b = mba.get_mblock(bi)
    try:
        ns = b.nsucc() if callable(b.nsucc) else b.nsucc
    except Exception:
        ns = 0
    if ns >= 2:
        br = (bi, b, ns)
        break
if br:
    bi, b, ns = br
    ins = b.tail
    info = {"block": bi, "nsucc": ns, "tail_dstr": ins.dstr()[:120]}
    try:
        info["succset"] = [int(x) for x in b.succset]
    except Exception as e:
        info["succset_err"] = type(e).__name__
    try:
        info["predset"] = [int(x) for x in b.predset]
    except Exception as e:
        info["predset_err"] = type(e).__name__
    # 条件跳转的操作数
    for side in ("l", "r", "d"):
        mop = getattr(ins, side, None)
        if mop is None:
            continue
        try:
            t = int(mop.t)
        except Exception:
            continue
        row = {"t": t}
        if t == hx.mop_n:
            for f in ("n", "nnn", "num", "val", "nval"):
                try:
                    x = getattr(mop, f, None)
                    if x is not None:
                        row[f] = str(getattr(x, "val", x))[:40]
                except Exception as e:
                    row[f + "_err"] = type(e).__name__
        if t == hx.mop_b:
            try:
                row["b"] = int(mop.b)
            except Exception as e:
                row["b_err"] = type(e).__name__
        info["op_" + side] = row
    out["branch_block"] = info

out["opcodes"] = {n: getattr(hx, n) for n in ("m_jnz", "m_jz", "m_goto", "m_jcnd",
                                              "m_xdu", "m_mov", "m_add")
                  if hasattr(hx, n)}
out["has_get_mcode_name"] = hasattr(hx, "get_mcode_name")
out["mop_consts"] = {n: getattr(hx, n) for n in dir(hx)
                     if n.startswith("mop_") and isinstance(getattr(hx, n), int)}
db.close()

io.open("tmp/mc_api2.json", "w", encoding="utf-8").write(
    json.dumps(out, indent=2, ensure_ascii=False))
print("wrote tmp/mc_api2.json")
