# -*- coding: utf-8 -*-
"""钉准 ida_hexrays 操作码表:
1) 列出 dir(hx) 里全部 m_* 整数常数, 按值分组找别名(collision)
2) 在真函数上统计"实际出现在块尾"的操作码, 用无歧义名字标出
3) 用 succset 反查: 跳转目标的块号是否真在后继集合里
"""
import sys, os, io, json, shutil, tempfile, warnings, collections
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx, ida_domain, ida_funcs, ida_range

out = {}

# ── 1) 别名检测 ──
byval = collections.defaultdict(list)
for n in dir(hx):
    if n.startswith("m_"):
        v = getattr(hx, n)
        if isinstance(v, int):
            byval[v].append(n)
collisions = {v: ns for v, ns in byval.items() if len(ns) > 1}
out["m_const_total"] = len(byval)
out["collisions"] = {str(k): sorted(v) for k, v in sorted(collisions.items())}
# 所有 m_j* 前缀
jnames = sorted(n for v in byval.values() for n in v if n.startswith("m_j"))
out["j_prefixed"] = {n: getattr(hx, n) for n in jnames}

# ── 2/3) 真函数块尾操作码 ──
fpath = os.path.abspath(r"17sui\raw\lib_arm64-v8a_libflutter.so")
dst = os.path.join(tempfile.gettempdir(), "opmap.so")
shutil.copyfile(fpath, dst)
db = ida_domain.Database.open(dst, save_on_close=False)
f = ida_funcs.get_func(0x6C3CC8)
mr = hx.mba_ranges_t()
mr.ranges.push_back(ida_range.range_t(f.start_ea, f.end_ea))
m = hx.gen_microcode(mr, None, None, 0, hx.MMAT_PREOPTIMIZED)
m.build_graph()

tail_hist = collections.Counter()
succ_check = collections.Counter()
for bi in range(m.qty):
    b = m.get_mblock(bi)
    t = b.tail
    if t is None:
        continue
    opc = int(t.opcode)
    tail_hist[opc] += 1
    # 该块真后继
    succ = set()
    try:
        succ = set(int(x) for x in b.succset)
    except Exception:
        pass
    # tail.d 若是块引用, 它是否真在 succ 里
    try:
        if t.d is not None and int(t.d.t) == hx.mop_b:
            tb = int(t.d.b)
            succ_check["mop_b_tail"] += 1
            if tb in succ:
                succ_check["target_in_succset"] += 1
            else:
                succ_check["target_NOT_in_succset"] += 1
    except Exception:
        pass

out["tail_hist"] = [
    {"opc": k, "names": sorted(byval.get(k, [])), "count": v}
    for k, v in tail_hist.most_common()
]
out["succ_check"] = dict(succ_check)
# 后继数分布
ns = collections.Counter()
for bi in range(m.qty):
    b = m.get_mblock(bi)
    try:
        ns[len(list(b.succset))] += 1
    except Exception:
        pass
out["succ_count_dist"] = dict(sorted(ns.items()))
db.close()
io.open("tmp/opmap.json", "w", encoding="utf-8").write(json.dumps(out, indent=2, ensure_ascii=False))
print("m_const_total:", out["m_const_total"])
print("\ncollisions (同值多名的常数):")
for k, v in out["collisions"].items():
    print("  ", k, v)
print("\nm_j* 前缀常数:", json.dumps(out["j_prefixed"], ensure_ascii=False))
print("\ntail opcodes (真实块尾):")
for r in out["tail_hist"]:
    print("  opc=%-3d %-30s n=%d" % (r["opc"], ",".join(r["names"]), r["count"]))
print("\nsucc_check:", out["succ_check"])
print("succ_count_dist:", out["succ_count_dist"])
