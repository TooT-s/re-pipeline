# -*- coding: utf-8 -*-
"""第 2 轮: range_t / decomp_ranges_t 构造。"""
import sys, os, io, json, shutil, tempfile
sys.path.insert(0, r"D:\Lib\site-packages")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx
import ida_domain, ida_name, ida_funcs, ida_range

_src = r"bn_extract\plugins\windbg-installer.exe"
SAMPLE = os.path.join(tempfile.gettempdir(), "mcr2.exe")
shutil.copyfile(_src, SAMPLE)
db = ida_domain.Database.open(SAMPLE, save_on_close=False)

out = {}
cands = sorted((f.size(), f.start_ea) for f in db.functions.get_all())
sz, ea = cands[-1]
f = ida_funcs.get_func(ea)
out["func"] = {"ea": hex(ea), "size": sz, "start": hex(f.start_ea), "end": hex(f.end_ea)}

out["decomp_ranges_doc"] = (hx.decomp_ranges_t.__doc__ or "")[:900]
out["mba_ranges_doc"] = (hx.mba_ranges_t.__doc__ or "")[:600]
out["range_t_dir"] = [a for a in dir(ida_range.range_t) if not a.startswith("__")]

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
                    g += 1; total += 1; ins = ins.next
            attempts.append({"form": label, "ok": True, "qty": r.qty,
                             "maturity": int(r.maturity), "insns": total})
    except Exception as e:
        attempts.append({"form": label, "ok": False,
                         "err": "%s: %s" % (type(e).__name__, str(e)[:110])})

rt = ida_range.range_t(f.start_ea, f.end_ea)
out["range_t"] = str(rt)

def mk_mba(mat):
    def _f():
        mr = hx.mba_ranges_t()
        mr.ranges.push_back(rt)
        return hx.gen_microcode(mr, None, None, 0, mat)
    return _f
for name, mat in (("PREOPTIMIZED", hx.MMAT_PREOPTIMIZED), ("LOCOPT", hx.MMAT_LOCOPT),
                  ("LVARS", hx.MMAT_LVARS)):
    try_form("mba_ranges(rt)+" + name, mk_mba(mat))

# decomp_ranges_t: 用构造参数
for label, fn in [
    ("decomp_ranges_t(func_ea, start, end)",
     lambda: hx.gen_microcode(hx.decomp_ranges_t(f.start_ea, f.start_ea, f.end_ea),
                              None, None, 0, hx.MMAT_LOCOPT)),
    ("decomp_ranges_t() + .start=.ranges?",
     lambda: hx.gen_microcode(hx.decomp_ranges_t(), None, None, 0, hx.MMAT_LOCOPT)),
]:
    try_form(label, fn)

out["gen_attempts"] = attempts
db.close()
io.open("tmp/mc_ranges2.json", "w", encoding="utf-8").write(
    json.dumps(out, indent=2, ensure_ascii=False))
print("ok")
