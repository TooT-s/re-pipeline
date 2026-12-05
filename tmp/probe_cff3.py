# -*- coding: utf-8 -*-
"""正确的 CFF 判据 (属性/方法已钉准).

判别量必须是**无量纲的** —— 我前面用"入口块支配比例"翻过车, 因为入口块支配
全部块是 CFG 的定义, 熵为 0.

真正的扁平化签名 (Carlini 2017 / 以及所有 CFF 都成立):
  * 所有 body 块的出口边**汇聚到极少数几个块**上。于是
        hub_coverage = sum(in-degree of top-k blocks) / total_edges
    在正常代码里 ~1-2%, 扁平化代码里 >20%。
  * 存在**状态变量**: 一个变量在大量块里被写, 且被 dispatcher 读。
  * 圈复杂度远低于块数 (每条边都通向中心, 不形成环)。

不透明谓词:
  * 条件跳转的条件操作数 is_constant()   <- 方法
  * 或 比较两侧 operand 相同 (x==x)
"""
import sys, os, io, json, shutil, tempfile, warnings, collections
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_domain, ida_funcs
from ida_domain import microcode as mc


def analyze(arr):
    blocks = list(arr.blocks())
    n = len(blocks)
    if n == 0:
        return {"error": "no blocks"}
    # 边
    edges = []
    indeg = collections.Counter()
    outdeg = {}
    for b in blocks:
        s = b.successor_serials          # property
        outdeg[b.serial] = len(s)
        for t in s:
            edges.append((b.serial, t))
            indeg[t] += 1
    ne = len(edges)
    top = indeg.most_common(3)
    hub_cov = (sum(v for _, v in top) / float(ne)) if ne else 0.0

    # 状态变量: 统计每个 local var 的写/读次数
    writes = collections.Counter()
    reads = collections.Counter()
    ncond = 0
    nopaque = 0
    opaque_samples = []
    insn_total = 0
    for b in blocks:
        insn = b.head
        guard = 0
        while insn is not None and guard < 100000:
            guard += 1
            insn_total += 1
            for op in (insn.l, insn.r):
                try:
                    if op.type == mc.MicroOperandType.LOCAL_VAR:
                        reads[op.to_text()] += 1
                except Exception:
                    pass
            try:
                dop = insn.d
                if dop is not None and dop.type == mc.MicroOperandType.LOCAL_VAR:
                    writes[dop.to_text()] += 1
            except Exception:
                pass
            # 不透明谓词
            try:
                if insn.is_conditional_jump():
                    ncond += 1
                    hit = False
                    l, r = insn.l, insn.r
                    try:
                        if l is not None and l.is_constant():
                            hit = True
                    except Exception:
                        pass
                    try:
                        if (not hit) and l is not None and r is not None \
                           and l.to_text() == r.to_text() and not l.is_number:
                            hit = True
                    except Exception:
                        pass
                    if hit:
                        nopaque += 1
                        if len(opaque_samples) < 6:
                            opaque_samples.append({"ea": hex(insn.ea),
                                                   "t": insn.to_text()[:110]})
            except Exception:
                pass
            insn = insn.next

    # 圈复杂度 = E - N + 2
    cyclo = ne - n + 2
    # 汇聚度: 有多少个块把边射进 top-1
    top1 = top[0][0] if top else None
    fans_in = sum(1 for (u, v) in edges if v == top1)

    return {
        "blocks": n, "edges": ne, "insns": insn_total,
        "cyclo": cyclo,
        "cyclo_per_block": round(cyclo / float(n), 3),
        "indeg_top": [{"block": k, "indeg": v} for k, v in top],
        "hub_coverage": round(hub_cov, 4),
        "fan_in_to_top1": fans_in,
        "multi_out_blocks": sum(1 for v in outdeg.values() if v > 1),
        "single_out_blocks": sum(1 for v in outdeg.values() if v == 1),
        "cond_jumps": ncond,
        "opaque_predicates": nopaque,
        "opaque_samples": opaque_samples,
        "state_var_candidates": [
            {"var": k, "writes": writes.get(k, 0), "reads": reads.get(k, 0)}
            for k in set(list(writes.keys()) + list(reads.keys()))
            if writes.get(k, 0) >= 3][:8],
        "verdict": ("flat" if hub_cov > 0.20 else "normal"),
    }


CASES = [
    (r"bn_extract\plugins\windbg-installer.exe", "c1.exe", None, "windbg_max(对照)"),
    (r"17sui\raw\lib_arm64-v8a_libflutter.so", "c2.so", 0x6C3CC8, "flutter_6C3CC8"),
    (r"17sui\raw\lib_arm64-v8a_libapp.so", "c3.so", 0x86CC38, "libapp_86CC38"),
    (r"17sui\raw\lib_arm64-v8a_libapp.so", "c4.so", 0x6F0118, "libapp_6F0118"),
]

out = {}
for rel, tag, ea, label in CASES:
    dst = os.path.join(tempfile.gettempdir(), tag)
    shutil.copyfile(os.path.abspath(rel), dst)
    db = ida_domain.Database.open(dst, save_on_close=False)
    if ea is None:
        ea = sorted((x.size(), x.start_ea) for x in db.functions.get_all())[-1][1]
    ft = ida_funcs.get_func(ea)
    try:
        arr = db.microcode.generate(ft, maturity=mc.MicroMaturity.PREOPTIMIZED, build_graph=True)
        r = analyze(arr)
    except Exception as e:
        r = {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}
    r["ea"] = hex(ea)
    out[label] = r
    db.close()

io.open("tmp/cff3.json", "w", encoding="utf-8").write(json.dumps(out, indent=2, ensure_ascii=False))
print("%-22s %6s %6s %7s %8s %8s %7s %6s" %
      ("case", "blocks", "edges", "cyclo", "hub_cov", "top1_ind", "opaque", "verdict"))
for k, v in out.items():
    if v.get("error"):
        print("%-22s ERROR %s" % (k, v["error"]))
        continue
    print("%-22s %6d %6d %7d %8.4f %8d %7d %6s" % (
        k, v["blocks"], v["edges"], v["cyclo"], v["hub_coverage"],
        v["indeg_top"][0]["indeg"] if v["indeg_top"] else -1,
        v["opaque_predicates"], v["verdict"]))
print("\n=== 细节 ===")
for k, v in out.items():
    if v.get("error"):
        continue
    print("\n## %s  %s" % (k, v["ea"]))
    print("   indeg_top   :", [(r["block"], r["indeg"]) for r in v["indeg_top"]])
    print("   fan_in_top1 :", v["fan_in_to_top1"], " cyclo/blk:", v["cyclo_per_block"])
    print("   out: single=%d multi=%d" % (v["single_out_blocks"], v["multi_out_blocks"]))
    print("   state vars  :", v["state_var_candidates"][:4])
    if v["opaque_samples"]:
        print("   opaque      :", v["opaque_samples"][:3])
