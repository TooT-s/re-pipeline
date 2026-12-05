import sys, os, io, json, shutil, tempfile
sys.path.insert(0, r"D:\Lib\site-packages")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx, ida_domain, ida_funcs, ida_range

_src = r"bn_extract\plugins\windbg-installer.exe"
S = os.path.join(tempfile.gettempdir(), "cfgg2.exe")
shutil.copyfile(_src, S)
db = ida_domain.Database.open(S, save_on_close=False)
cands = sorted((f.size(), f.start_ea) for f in db.functions.get_all())
sz, ea = cands[-1]
f0 = ida_funcs.get_func(ea)

mr = hx.mba_ranges_t(); mr.ranges.push_back(ida_range.range_t(f0.start_ea, f0.end_ea))
m = hx.gen_microcode(mr, None, None, 0, hx.MMAT_PREOPTIMIZED)

print("mba_t methods with graph/flow:")
for n in dir(m):
    if any(k in n.lower() for k in ("graph", "flow", "stack", "prop", "opt", "analyz", "build")):
        print("   ", n)
db.close()
