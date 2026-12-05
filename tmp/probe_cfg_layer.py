import sys, os, io, json, shutil, tempfile
sys.path.insert(0, r"D:\Lib\site-packages")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx, ida_domain, ida_funcs, ida_range

_src = r"bn_extract\plugins\windbg-installer.exe"
S = os.path.join(tempfile.gettempdir(), "cfgg.exe")
shutil.copyfile(_src, S)
db = ida_domain.Database.open(S, save_on_close=False)
cands = sorted((f.size(), f.start_ea) for f in db.functions.get_all())
sz, ea = cands[-1]
f0 = ida_funcs.get_func(ea)

def gen(mat):
    mr = hx.mba_ranges_t()
    mr.ranges.push_back(ida_range.range_t(f0.start_ea, f0.end_ea))
    return hx.gen_microcode(mr, None, None, 0, mat)

out = {}
for nm, mat in (("preoptimized", hx.MMAT_PREOPTIMIZED), ("locopt", hx.MMAT_LOCOPT),
                ("calls", hx.MMAT_CALLS), ("glbopt1", hx.MMAT_GLBOPT1),
                ("glbopt2", hx.MMAT_GLBOPT2), ("glbopt3", hx.MMAT_GLBOPT3),
                ("lvars", hx.MMAT_LVARS)):
    m = gen(mat)
    tot_s = tot_p = with_s = 0
    for bi in range(m.qty):
        b = m.get_mblock(bi)
        try:
            ns = len([int(x) for x in b.succset])
            npp = len([int(x) for x in b.predset])
        except Exception:
            ns = npp = -1
        tot_s += max(ns, 0); tot_p += max(npp, 0)
        if ns > 0: with_s += 1
    out[nm] = {"qty": m.qty, "sum_succ": tot_s, "sum_pred": tot_p,
               "blocks_with_succ": with_s}
print(json.dumps(out, indent=2))
db.close()
