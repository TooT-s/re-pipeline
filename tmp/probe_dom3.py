# -*- coding: utf-8 -*-
"""纯 Python 直接支配者 (Cooper-Harvey-Kennedy) —— 不依赖 IDA 的 domin API.
输入: 从 mblock.succset/predset 抽出的边. 输出: idom[block].
然后扁平化判据就只有一个: 某块支配的块数 / 总块数.
"""
import sys, os, io, json, shutil, tempfile, warnings, collections
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx, ida_domain, ida_funcs, ida_range, ida_name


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


def edges(m):
    succ = {}
    pred = collections.defaultdict(list)
    for bi in range(m.qty):
        b = m.get_mblock(bi)
        try:
            s = [int(x) for x in b.succset]
        except Exception:
            s = []
        succ[bi] = s
        for t in s:
            pred[t].append(bi)
    return succ, pred


def idoms(m):
    """Cooper-Harvey-Kennedy. 块 0 作入口."""
    succ, pred = edges(m)
    n = m.qty
    if n == 0:
        return {}, succ
    # 后序编号
    order = []
    visited = set()
    stack = [(0, iter(succ.get(0, [])))]
    visited.add(0)
    while stack:
        node, it = stack[-1]
        advanced = False
        for nxt in it:
            if nxt not in visited:
                visited.add(nxt)
                stack.append((nxt, iter(succ.get(nxt, []))))
                advanced = True
                break
        if not advanced:
            stack.pop()
            order.append(node)
    postnum = {b: i for i, b in enumerate(order)}
    idom = {0: 0}

    def intersect(a, b):
        while a != b:
            while postnum.get(a, 1 << 30) < postnum.get(b, 1 << 30):
                # 后序号大的先走 (后序号越大 = 越靠近入口)
                nb = idom.get(a)
                if nb is None or nb == a:
                    return b
                a = nb
            while postnum.get(b, 1 << 30) < postnum.get(a, 1 << 30):
                nb = idom.get(b)
                if nb is None or nb == b:
                    return a
                b = nb
        return a

    changed = True
    rounds = 0
    while changed and rounds < 200:
        changed = False
        rounds += 1
        for b in order:  # 后序: 入口最后
            if b == 0:
                continue
            new_id = None
            for p in pred.get(b, []):
                if p not in postnum or p not in idom:
                    continue
                new_id = p if new_id is None else intersect(new_id, p)
            if new_id is not None and idom.get(b) != new_id:
                idom[b] = new_id
                changed = True
    return idom, succ


def dom_profile(m):
    idom, succ = idoms(m)
    # 从 idom 反推支配计数
    fan = collections.Counter()
    for b in idom:
        cur = b
        seen = set()
        d = 0
        while True:
            up = idom.get(cur)
            if up is None or up == cur or up in seen:
                break
            seen.add(up)
            cur = up
            d += 1
            if d > 5000:
                break
        if d:
            fan[cur] += d
    top = fan.most_common(5)
    best = top[0][1] if top else 0
    return {
        "idom_computed": len(idom),
        "blocks": m.qty,
        "top_dominators": [{"block": k, "dominates": v} for k, v in top],
        "max_dominated": best,
        "ratio": round(best / float(max(m.qty, 1)), 3),
        # 扁平化: 单块支配 > 60% 块
        "verdict": "flat" if best / float(max(m.qty, 1)) > 0.60 else "normal",
        # 后支配/汇合: 入度>2 且不在支配树顶端的块
        "multi_pred_blocks": sum(1 for b in succ if len(succ[b]) > 1),
    }


CASES = [
    (r"17sui\raw\lib_arm64-v8a_libflutter.so", "f1.so", 0x6C3CC8, "flutter_6C3CC8"),
    (r"17sui\raw\lib_arm64-v8a_libflutter.so", "f2.so", 0x7482AC, "flutter_7482AC"),
    (r"17sui\raw\lib_arm64-v8a_libapp.so", "a1.so", 0x86CC38, "libapp_86CC38"),
    (r"17sui\raw\lib_arm64-v8a_libapp.so", "a2.so", 0x6F0118, "libapp_6F0118"),
    (r"bn_extract\plugins\windbg-installer.exe", "w1.exe", None, "windbg_max"),
]

out = {}
for rel, tag, ea, label in CASES:
    db = load(rel, tag)
    if ea is None:
        cands = sorted((x.size(), x.start_ea) for x in db.functions.get_all())
        ea = cands[-1][1]
    f = ida_funcs.get_func(ea)
    m = mba_of(f)
    prof = dom_profile(m)
    prof["ea"] = hex(f.start_ea)
    prof["size"] = f.end_ea - f.start_ea
    prof["name"] = ida_name.get_name(f.start_ea)
    out[label] = prof
    db.close()

io.open("tmp/dom2.json", "w", encoding="utf-8").write(json.dumps(out, indent=2, ensure_ascii=False))
print("%-16s %-9s %6s %6s %7s %-8s %s" % ("case", "ea", "blocks", "idom", "ratio", "verdict", "top"))
for k, v in out.items():
    print("%-16s %-9s %6d %6d %7.3f %-8s %s" % (
        k, v["ea"], v["blocks"], v["idom_computed"], v["ratio"], v["verdict"],
        [(r["block"], r["dominates"]) for r in v["top_dominators"][:3]]))
