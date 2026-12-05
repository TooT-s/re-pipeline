# -*- coding: utf-8 -*-
"""用支配树做扁平化判据 —— 理论上唯一的正确判据:
扁平化的定义就是"存在一个支配全部(或绝大多数)块的调度块",
而且该调度块的后继由状态变量决定。
先用真实数据验证 compute_dominators 能不能算出来。
"""
import sys, os, io, json, shutil, tempfile, warnings, collections
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx, ida_domain, ida_funcs, ida_range, ida_name

out = {}


def load(rel, tag):
    dst = os.path.join(tempfile.gettempdir(), tag)
    shutil.copyfile(os.path.abspath(rel), dst)
    return ida_domain.Database.open(dst, save_on_close=False)


def mba_of(f, mat=hx.MMAT_PREOPTIMIZED):
    mr = hx.mba_ranges_t()
    mr.ranges.push_back(ida_range.range_t(f.start_ea, f.end_ea))
    m = hx.gen_microcode(mr, None, None, 0, mat)
    if m is not None:
        try:
            m.build_graph()
        except Exception:
            pass
    return m


def domination_profile(m):
    """算支配树, 返回每个块的支配块数; 支配最多块的那个就是候选调度器。"""
    g = m.get_graph()
    res = {"methods": {}}
    # 试 compute_immediate_dominators
    for name in ("compute_dominators", "compute_immediate_dominators"):
        try:
            getattr(g, name)()
            res["methods"][name] = "ok"
        except Exception as e:
            res["methods"][name] = "%s: %s" % (type(e).__name__, str(e)[:90])

    # 用 goup 取直接支配者, 沿链数深度 —— 支配子树的根就是支配者
    fan = collections.Counter()
    depth_hist = collections.Counter()
    for bi in range(m.qty):
        cur = bi
        seen = set()
        d = 0
        while True:
            try:
                up = int(g.goup(cur))
            except Exception:
                break
            if up == cur or up in seen:
                break
            seen.add(up)
            cur = up
            d += 1
            if d > 500:
                break
        if d:
            fan[cur] += d
            depth_hist[d] += 1
    res["top_dominators"] = [
        {"block": k, "dominated_depth_sum": v} for k, v in fan.most_common(6)]
    res["depth_hist"] = dict(sorted(depth_hist.items())[:12])
    res["blocks_dominated_top"] = fan.most_common(1)[0][1] if fan else 0
    res["ratio"] = round(res["blocks_dominated_top"] / float(max(m.qty, 1)), 3)
    return res


# ── 对照 A: libflutter sub_6C3CC8 (indeg=35 的候选) ──
db = load(r"17sui\raw\lib_arm64-v8a_libflutter.so", "dom1.so")
f = ida_funcs.get_func(0x6C3CC8)
m = mba_of(f)
out["flutter_6C3CC8"] = {"qty": m.qty, "span": f.end_ea - f.start_ea,
                         "dom": domination_profile(m)}
db.close()

# ── 对照 B: libapp sub_86CC38 (indeg=3, 普通汇合) ──
db2 = load(r"17sui\raw\lib_arm64-v8a_libapp.so", "dom2.so")
f = ida_funcs.get_func(0x86CC38)
m = mba_of(f)
out["libapp_86CC38"] = {"qty": m.qty, "span": f.end_ea - f.start_ea,
                        "dom": domination_profile(m)}
db2.close()

# ── 对照 C: windbg-installer 最大函数 (上段判定 clean) ──
db3 = load(r"bn_extract\plugins\windbg-installer.exe", "dom3.exe")
cands = sorted((x.size(), x.start_ea) for x in db3.functions.get_all())
f = ida_funcs.get_func(cands[-1][1])
m = mba_of(f)
out["windbg_max"] = {"qty": m.qty, "span": f.end_ea - f.start_ea,
                     "dom": domination_profile(m)}
db3.close()

io.open("tmp/dom.json", "w", encoding="utf-8").write(json.dumps(out, indent=2, ensure_ascii=False))
for k, v in out.items():
    d = v["dom"]
    print("%-16s qty=%-5d span=%-7d  dom_methods=%s" %
          (k, v["qty"], v["span"], d["methods"]))
    print("                 top_dominators=%s  ratio=%s" %
          ([(r["block"], r["dominated_depth_sum"]) for r in d["top_dominators"][:4]], d["ratio"]))
    print("                 depth_hist=%s" % d["depth_hist"])
