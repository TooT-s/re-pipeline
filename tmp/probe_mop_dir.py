# -*- coding: utf-8 -*-
"""列出 mop_t / minsn_t 实例的真实属性面, 目的是找出常数值的正确读法。"""
import sys, os, io, json, shutil, tempfile
sys.path.insert(0, r"D:\Lib\site-packages")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx
import ida_domain, ida_name

_src = r"bn_extract\plugins\windbg-installer.exe"
SAMPLE = os.path.join(tempfile.gettempdir(), "mcprobe4.exe")
shutil.copyfile(_src, SAMPLE)
db = ida_domain.Database.open(SAMPLE, save_on_close=False)

cands = []
for f in db.functions.get_all():
    sz = f.size()
    cands.append((sz, f.start_ea))
cands.sort()
out = {}

# 扫多个函数找 mop_n
found = None
for sz, ea in reversed(cands[-40:]):
    try:
        cf = hx.decompile(ea)
    except Exception:
        continue
    if cf is None:
        continue
    mba = cf.mba
    for bi in range(mba.qty):
        ins = mba.get_mblock(bi).head
        while ins is not None:
            for side in ("l", "r", "d"):
                mop = getattr(ins, side, None)
                if mop is not None and int(mop.t) == hx.mop_n:
                    found = (ea, bi, ins, side, mop)
                    break
            if found:
                break
            ins = ins.next
        if found:
            break
    if found:
        break

if found:
    ea, bi, ins, side, mop = found
    out["where"] = {"func": hex(ea), "name": ida_name.get_name(ea),
                    "block": bi, "side": side, "insn": ins.dstr()[:120]}
    out["mop_dir"] = [a for a in dir(mop) if not a.startswith("__")]
    out["minsn_dir"] = [a for a in dir(ins) if not a.startswith("__")]
    # 逐个试探常数载体
    probe = {}
    for name in out["mop_dir"]:
        try:
            v = getattr(mop, name)
        except Exception as e:
            probe[name] = "<err %s>" % type(e).__name__
            continue
        if callable(v):
            probe[name] = "<callable>"
        else:
            s = str(v)
            probe[name] = s[:60]
    out["mop_values"] = probe
db.close()
io.open("tmp/mc_api3.json", "w", encoding="utf-8").write(
    json.dumps(out, indent=2, ensure_ascii=False))
print("ok")
