import sys, os, io, json, shutil, tempfile, warnings
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx, ida_domain, ida_funcs, ida_range

_src = r"bn_extract\plugins\windbg-installer.exe"
S = os.path.join(tempfile.gettempdir(), "dg.exe")
shutil.copyfile(_src, S)
db = ida_domain.Database.open(S, save_on_close=False)
cands = sorted((f.size(), f.start_ea) for f in db.functions.get_all())
sz, ea = cands[-1]
f0 = ida_funcs.get_func(ea)
mr = hx.mba_ranges_t(); mr.ranges.push_back(ida_range.range_t(f0.start_ea, f0.end_ea))
m = hx.gen_microcode(mr, None, None, 0, hx.MMAT_PREOPTIMIZED)
m.build_graph()
g = m.get_graph()

out = {"graph_all": [n for n in dir(g) if not n.startswith("_")]}
# goup 语义
try:
    out["entry"] = int(g.entry)
    out["exit"] = int(g.exit)
except Exception as e:
    out["entry_err"] = type(e).__name__
try:
    out["goup_doc"] = (g.goup.__doc__ or "")[:300]
except Exception:
    pass
# 试算几个块的 idom
try:
    idom = {}
    for b in (0, 1, 5, 10, 50, 100, 300, 500):
        try:
            idom[str(b)] = int(g.goup(b))
        except Exception as e:
            idom[str(b)] = "<%s>" % type(e).__name__
    out["idom_samples"] = idom
except Exception as e:
    out["idom_err"] = type(e).__name__
# 支配全部块的那个
try:
    roots = {}
    for bi in range(m.qty):
        try:
            up = int(g.goup(bi))
        except Exception:
            continue
        roots[up] = roots.get(up, 0) + 1
    out["dominator_fanout_top"] = sorted(
        ({"block": k, "dominates": v} for k, v in roots.items()),
        key=lambda r: -r["dominates"])[:10]
except Exception as e:
    out["fanout_err"] = type(e).__name__
# depth_first_postorder 返回类型
for name in ("depth_first_postorder", "depth_first_preorder"):
    try:
        v = getattr(g, name)()
        out[name] = {"type": type(v).__name__, "len": len(v) if hasattr(v, "__len__") else "n/a",
                     "sample": str(v)[:120]}
    except Exception as e:
        out[name] = "<%s: %s>" % (type(e).__name__, str(e)[:80])
print(json.dumps(out, indent=2, ensure_ascii=False)[:4000])
db.close()
