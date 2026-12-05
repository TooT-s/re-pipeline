import sys, os, io, json, shutil, tempfile, warnings
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx, ida_domain, ida_funcs, ida_range

_src = r"bn_extract\plugins\windbg-installer.exe"
S = os.path.join(tempfile.gettempdir(), "cfgg3.exe")
shutil.copyfile(_src, S)
db = ida_domain.Database.open(S, save_on_close=False)
cands = sorted((f.size(), f.start_ea) for f in db.functions.get_all())
sz, ea = cands[-1]
f0 = ida_funcs.get_func(ea)

res = {}
def stat(m, label):
    tot_s = 0; with_s = 0
    for bi in range(m.qty):
        b = m.get_mblock(bi)
        try:
            ns = len([int(x) for x in b.succset])
        except Exception:
            ns = 0
        tot_s += ns
        if ns: with_s += 1
    res[label] = {"qty": m.qty, "sum_succ": tot_s, "blocks_with_succ": with_s}

mr = hx.mba_ranges_t(); mr.ranges.push_back(ida_range.range_t(f0.start_ea, f0.end_ea))
m = hx.gen_microcode(mr, None, None, 0, hx.MMAT_PREOPTIMIZED)
stat(m, "pre_before")
try:
    r = m.build_graph()
    res["build_graph_return"] = str(r)
    stat(m, "pre_after_build_graph")
except Exception as e:
    res["build_graph_err"] = "%s: %s" % (type(e).__name__, str(e)[:140])

g = None
try:
    g = m.get_graph()
    res["get_graph_ok"] = True
    res["graph_dir"] = [n for n in dir(g) if not n.startswith("_")][:25]
except Exception as e:
    res["get_graph_err"] = type(e).__name__

# 对照: locopt 层
m2 = hx.gen_microcode(mr, None, None, 0, hx.MMAT_LOCOPT)
stat(m2, "locopt")
print(json.dumps(res, indent=2, ensure_ascii=False))
db.close()
