# -*- coding: utf-8 -*-
"""probe gen_microcode 真实签名 + 成熟度差分可行性。"""
import sys, os, io, json, shutil, tempfile, inspect
sys.path.insert(0, r"D:\Lib\site-packages")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx
import ida_domain, ida_name

_src = r"bn_extract\plugins\windbg-installer.exe"
SAMPLE = os.path.join(tempfile.gettempdir(), "mcg.exe")
shutil.copyfile(_src, SAMPLE)
db = ida_domain.Database.open(SAMPLE, save_on_close=False)

out = {}
out["gen_microcode_doc"] = (hx.gen_microcode.__doc__ or "")
try:
    out["gen_microcode_sig"] = str(inspect.signature(hx.gen_microcode))
except Exception as e:
    out["gen_microcode_sig"] = "<%s>" % type(e).__name__

cands = sorted((f.size(), f.start_ea) for f in db.functions.get_all())
sz, ea = cands[-1]
out["func"] = {"ea": hex(ea), "size": sz, "name": ida_name.get_name(ea)}

# 试各种调用形式
attempts = []
for label, fn in [
    ("1 positional", lambda: hx.gen_microcode(ea)),
    ("off+0", lambda: hx.gen_microcode(ea, 0)),
    ("off+0+MMAT_LOCOPT", lambda: hx.gen_microcode(ea, 0, hx.MMAT_LOCOPT)),
    ("off+0+MMAT_PREOPTIMIZED", lambda: hx.gen_microcode(ea, 0, hx.MMAT_PREOPTIMIZED)),
    ("kw reqmat", lambda: hx.gen_microcode(ea, reqmat=hx.MMAT_PREOPTIMIZED)),
]:
    try:
        mba = fn()
        attempts.append({"form": label, "ok": True, "qty": mba.qty,
                         "maturity": int(mba.maturity)})
    except Exception as e:
        attempts.append({"form": label, "ok": False,
                         "err": "%s: %s" % (type(e).__name__, str(e)[:90])})
out["gen_attempts"] = attempts

# 若 PREOPTIMIZED 可用, 做成熟度差分: 同一函数在两个 maturity 下的块数/指令数
diff = {}
for name, mat in (("preoptimized", hx.MMAT_PREOPTIMIZED),
                  ("locopt", hx.MMAT_LOCOPT),
                  ("glbopt2", hx.MMAT_GLBOPT2),
                  ("lvars", hx.MMAT_LVARS)):
    try:
        mba = hx.gen_microcode(ea, 0, mat)
        nin = sum(1 for bi in range(mba.qty)
                  for _ in _iter_ins(mba.get_mblock(bi))) if False else None
        total = 0
        for bi in range(mba.qty):
            ins = mba.get_mblock(bi).head
            g = 0
            while ins is not None and g < 100000:
                g += 1; total += 1
                ins = ins.next
        diff[name] = {"qty": mba.qty, "insns": total, "maturity": int(mba.maturity)}
    except Exception as e:
        diff[name] = {"err": "%s: %s" % (type(e).__name__, str(e)[:70])}
out["maturity_diff"] = diff

out["maturity_consts"] = {n: int(getattr(hx, n)) for n in dir(hx)
                          if n.startswith("MMAT_") and isinstance(getattr(hx, n), int)}
db.close()
io.open("tmp/mc_gen.json", "w", encoding="utf-8").write(
    json.dumps(out, indent=2, ensure_ascii=False))
print("ok")
