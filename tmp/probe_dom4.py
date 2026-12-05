# -*- coding: utf-8 -*-
"""支配者实现 + 用 networkx 做真值对照.
先在小图上证明我的 idom 与 networkx 一致, 再上真函数.
"""
import sys, os, io, json, shutil, tempfile, warnings, collections
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx, ida_domain, ida_funcs, ida_range, ida_name

try:
    import networkx as nx
    HAS_NX = True
except Exception:
    HAS_NX = False


# ── 我的实现 (Cooper-Harvey-Kennedy, 严格按论文) ──
def chk_idom(succ, entry=0):
    # 1) 后序 DFS
    order = []
    seen = set([entry])
    stack = [(entry, iter(succ.get(entry, ())))]
    while stack:
        node, it = stack[-1]
        pushed = False
        for nxt in it:
            if nxt not in seen:
                seen.add(nxt)
                stack.append((nxt, iter(succ.get(nxt, ()))))
                pushed = True
                break
        if not pushed:
            stack.pop()
            order.append(node)
    postnum = {b: i for i, b in enumerate(order)}
    pred = collections.defaultdict(list)
    for u, vs in succ.items():
        for v in vs:
            pred[v].append(u)
    idom = {entry: entry}

    def intersect(a, b):
        while a != b:
            while postnum[a] < postnum[b]:
                a = idom[a]
            while postnum[b] < postnum[a]:
                b = idom[b]
        return a

    changed = True
    while changed:
        changed = False
        for b in order:
            if b == entry or b not in postnum:
                continue
            cand = None
            for p in pred.get(b, ()):
                if p not in postnum or p not in idom:
                    continue
                cand = p if cand is None else intersect(cand, p)
            if cand is not None and idom.get(b) != cand:
                idom[b] = cand
                changed = True
    return idom, postnum, pred


def dominated_counts(idom, entry=0):
    """每个块 (传递地) 支配多少块."""
    cnt = collections.Counter()
    for b in idom:
        cur = b
        guard = 0
        while cur != entry and guard < 100000:
            up = idom.get(cur)
            if up is None or up == cur:
                break
            cnt[up] += 1
            cur = up
            guard += 1
    return cnt


# ── 自检: 已知形状的小图 ──
def selfcheck():
    cases = {
        # diamond: 0 -> {1,2} -> 3 ; idom(3)=0, idom(1)=0, idom(2)=0
        "diamond": {0: [1, 2], 1: [3], 2: [3], 3: []},
        # chain: 0->1->2->3
        "chain": {0: [1], 1: [2], 2: [3], 3: []},
        # 扁平化形状: 0 是 dispatcher, 支配全部
        "flat": {0: [1, 2, 3], 1: [0], 2: [0], 3: [0]},
        # 嵌套: 0->1->{2,3}->4
        "nested": {0: [1], 1: [2, 3], 2: [4], 3: [4], 4: []},
    }
    res = {}
    for name, succ in cases.items():
        idom, postnum, pred = chk_idom(succ)
        mine = {k: v for k, v in sorted(idom.items())}
        ref = None
        if HAS_NX:
            G = nx.DiGraph()
            for u, vs in succ.items():
                G.add_node(u)
                for v in vs:
                    G.add_edge(u, v)
            ref = {k: v for k, v in sorted(nx.immediate_dominators(G, 0).items())}
        res[name] = {"mine": mine, "nx": ref, "match": mine == ref if ref else None,
                     "dom_counts": dict(dominated_counts(idom))}
    return res


# ── 真函数 ──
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


def succ_of(m):
    s = {}
    for bi in range(m.qty):
        b = m.get_mblock(bi)
        try:
            s[bi] = [int(x) for x in b.succset]
        except Exception:
            s[bi] = []
    return s


CASES = [
    (r"17sui\raw\lib_arm64-v8a_libflutter.so", "v1.so", 0x6C3CC8, "flutter_6C3CC8"),
    (r"17sui\raw\lib_arm64-v8a_libapp.so", "v2.so", 0x86CC38, "libapp_86CC38"),
    (r"bn_extract\plugins\windbg-installer.exe", "v3.exe", None, "windbg_max"),
]

out = {"selfcheck": selfcheck(), "has_networkx": HAS_NX, "cases": {}}
for rel, tag, ea, label in CASES:
    db = load(rel, tag)
    if ea is None:
        ea = sorted((x.size(), x.start_ea) for x in db.functions.get_all())[-1][1]
    f = ida_funcs.get_func(ea)
    m = mba_of(f)
    succ = succ_of(m)
    idom, postnum, pred = chk_idom(succ)
    cnt = dominated_counts(idom)
    best = cnt.most_common(1)[0] if cnt else (None, 0)
    # nx 真值对照 (真函数)
    nx_best = None
    nx_match = None
    if HAS_NX:
        G = nx.DiGraph()
        for u, vs in succ.items():
            G.add_node(u)
            for v in vs:
                G.add_edge(u, v)
        try:
            rid = nx.immediate_dominators(G, 0)
            nx_match = (rid == idom)
            ncnt = dominated_counts(rid)
            nx_best = ncnt.most_common(1)[0] if ncnt else None
        except Exception as e:
            nx_match = "err:%s" % type(e).__name__
    out["cases"][label] = {
        "ea": hex(f.start_ea), "blocks": m.qty, "reachable": len(idom),
        "unreachable": m.qty - len(idom),
        "max_dominated": best[1], "max_dominated_block": best[0],
        "ratio": round(best[1] / float(max(m.qty, 1)), 3),
        "nx_match": nx_match, "nx_max": nx_best,
    }
    db.close()

io.open("tmp/dom3.json", "w", encoding="utf-8").write(json.dumps(out, indent=2, ensure_ascii=False))
print("networkx:", HAS_NX)
print("\n=== selfcheck ===")
for k, v in out["selfcheck"].items():
    print("  %-9s match=%-5s mine=%s dom=%s" % (k, v["match"], v["mine"], v["dom_counts"]))
print("\n=== real functions ===")
print("%-16s %6s %6s %7s %-10s %-6s %s" % ("case", "blocks", "reach", "ratio", "maxdom", "nx==mine", "nx_max"))
for k, v in out["cases"].items():
    print("%-16s %6d %6d %7.3f %-10s %-6s %s" % (
        k, v["blocks"], v["reachable"], v["ratio"],
        "%s@%s" % (v["max_dominated"], v["max_dominated_block"]),
        v["nx_match"], v["nx_max"]))
