# -*- coding: utf-8 -*-
"""探 decomp_ranges_t / mba_ranges_t 的构造方式, 打通 gen_microcode。"""
import sys, os, io, json, shutil, tempfile
sys.path.insert(0, r"D:\Lib\site-packages")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx
import ida_domain, ida_name, ida_funcs

_src = r"bn_extract\plugins\windbg-installer.exe"
SAMPLE = os.path.join(tempfile.gettempdir(), "mcr.exe")
shutil.copyfile(_src, SAMPLE)
db = ida_domain.Database.open(SAMPLE, save_on_close=False)

out = {}
cands = sorted((f.size(), f.start_ea) for f in db.functions.get_all())
sz, ea = cands[-1]
out["func"] = {"ea": hex(ea), "size": sz}
f = ida_funcs.get_func(ea)
out["func_range"] = {"start": hex(f.start_ea), "end": hex(f.end_ea)} if f else None

# decomp_ranges_t 是否存在
out["has_decomp_ranges_t"] = hasattr(hx, "decomp_ranges_t")
out["has_mba_ranges_t"] = hasattr(hx, "mba_ranges_t")
if hasattr(hx, "decomp_ranges_t"):
    out["decomp_ranges_dir"] = [a for a in dir(hx.decomp_ranges_t) if not a.startswith("__")]

attempts = []
def try_form(label, fn):
    try:
        r = fn()
        if r is None:
            attempts.append({"form": label, "ok": False, "err": "returned None"})
        else:
            total = 0
            for bi in range(r.qty):
                ins = r.get_mblock(bi).head
                g = 0
                while ins is not None and g < 100000:
                    g += 1; total += 1
                    ins = ins.next
            attempts.append({"form": label, "ok": True, "qty": r.qty,
                             "maturity": int(r.maturity), "insns": total})
    except Exception as e:
        attempts.append({"form": label, "ok": False,
                         "err": "%s: %s" % (type(e).__name__, str(e)[:110])})

if hasattr(hx, "decomp_ranges_t"):
    def mk(mat):
        def _f():
            dr = hx.decomp_ranges_t()
            dr.push_back(f.start_ea, f.end_ea)
            return hx.gen_microcode(dr, None, None, 0, mat)
        return _f
    for name, mat in (("PREOPTIMIZED", hx.MMAT_PREOPTIMIZED),
                      ("LOCOPT", hx.MMAT_LOCOPT),
                      ("CALLS", hx.MMAT_CALLS),
                      ("GLBOPT2", hx.MMAT_GLBOPT2),
                      ("LVARS", hx.MMAT_LVARS)):
        try_form("decomp_ranges+" + name, mk(mat))

if hasattr(hx, "mba_ranges_t"):
    def mk2(mat):
        def _f():
            mr = hx.mba_ranges_t()
            mr.ranges.push_back(f.start_ea, f.end_ea)
            return hx.gen_microcode(mr, None, None, 0, mat)
        return _f
    try_form("mba_ranges+LOCOPT", mk2(hx.MMAT_LOCOPT))

out["gen_attempts"] = attempts
db.close()
io.open("tmp/mc_ranges.json", "w", encoding="utf-8").write(
    json.dumps(out, indent=2, ensure_ascii=False))
print("ok")
