# -*- coding: utf-8 -*-
"""证明 ida_domain.microcode 的**图改写原语真能改图** —— 这才是未被暴露的能力.

前面的 hub_coverage 在 4~48 块的小函数上会给出 1.0 的假阳性 (1 条边 1 个入度),
必须改成自归一化且带最小规模的判据:
    hub_fan_in_ratio = 只指向 hub 的块数 / 总块数
真 CFF: 每个 case 尾声都是 goto dispatcher, 该比例 > 50%。
本段同时验证 merge_blocks / remove_empty_and_unreachable_blocks /
split_block / replace_successor 是否真生效 (块数变化 + verify())。
"""
import sys, os, io, json, shutil, tempfile, warnings, collections
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_domain, ida_funcs
from ida_domain import microcode as mc

M = mc.MicroMaturity
OT = mc.MicroOperandType


def stats(arr):
    blocks = list(arr.blocks())
    n = len(blocks)
    indeg = collections.Counter()
    outdeg = {}
    edges = []
    for b in blocks:
        s = b.successor_serials
        outdeg[b.serial] = s
        for t in s:
            edges.append((b.serial, t))
            indeg[t] += 1
    ne = len(edges)
    top = indeg.most_common(1)
    hub = top[0][0] if top else None
    # 只指向 hub 的块 (CFF 的 case 尾声)
    only_hub = sum(1 for b, s in outdeg.items() if len(s) == 1 and s[0] == hub)
    return {
        "blocks": n, "edges": ne, "cyclo": ne - n + 2,
        "hub": hub, "hub_indeg": top[0][1] if top else 0,
        "hub_fan_in_ratio": round(only_hub / float(n), 4) if n else 0.0,
        "only_hub_blocks": only_hub,
        "out_multi": sum(1 for s in outdeg.values() if len(s) > 1),
    }


def probe_rewrite(rel, tag, ea, label):
    dst = os.path.join(tempfile.gettempdir(), tag)
    shutil.copyfile(os.path.abspath(rel), dst)
    db = ida_domain.Database.open(dst, save_on_close=False)
    if ea is None:
        ea = sorted((x.size(), x.start_ea) for x in db.functions.get_all())[-1][1]
    ft = ida_funcs.get_func(ea)
    r = {"ea": hex(ea), "name": label}
    arr = db.microcode.generate(ft, maturity=M.PREOPTIMIZED, build_graph=True)
    r["before"] = stats(arr)
    # verify 基线
    try:
        r["verify_before"] = bool(arr.verify())
    except Exception as e:
        r["verify_before"] = "err:%s" % type(e).__name__

    # ① merge_blocks
    try:
        ok = arr.merge_blocks()
        r["merge_blocks"] = {"ret": bool(ok) if ok is not None else None,
                             "after": stats(arr)["blocks"]}
    except Exception as e:
        r["merge_blocks"] = "err: %s" % str(e)[:100]
    # ② remove_empty_and_unreachable_blocks
    try:
        ok2 = arr.remove_empty_and_unreachable_blocks()
        r["remove_unreach"] = {"ret": bool(ok2) if ok2 is not None else None,
                               "after": stats(arr)["blocks"]}
    except Exception as e:
        r["remove_unreach"] = "err: %s" % str(e)[:100]
    # ③ build_graph 重建 + verify
    try:
        arr.build_graph()
        r["verify_after"] = bool(arr.verify())
    except Exception as e:
        r["verify_after"] = "err: %s" % str(e)[:100]
    r["after"] = stats(arr)

    # ④ split_block: 在第一个多于 3 条指令的块上切
    try:
        target = None
        for b in arr.blocks():
            if b.instruction_count > 3:
                ins = b.first_regular_insn
                # 跳过第一条
                if ins is not None:
                    target = (b, ins.next if ins.next is not None else None)
                    break
        if target and target[1] is not None:
            nb = arr.split_block(target[0], target[1])
            r["split_block"] = {"ret_type": type(nb).__name__ if nb else None,
                                "after": stats(arr)["blocks"]}
        else:
            r["split_block"] = "no suitable block"
    except Exception as e:
        r["split_block"] = "err: %s" % str(e)[:120]

    # ⑤ optimize_local 在 PREOPTIMIZED 上
    try:
        arr2 = db.microcode.generate(ft, maturity=M.PREOPTIMIZED, build_graph=True)
        b0 = stats(arr2)
        arr2.optimize_local()
        r["optimize_local"] = {"before": b0["blocks"], "after": stats(arr2)["blocks"]}
    except Exception as e:
        r["optimize_local"] = "err: %s" % str(e)[:100]

    # ⑥ 成熟度链路: 逐层生成, 记录块/边
    chain = []
    for mat in (M.GENERATED, M.PREOPTIMIZED, M.LOCOPT, M.CALLS,
                M.GLBOPT1, M.GLBOPT2, M.GLBOPT3, M.LVARS):
        try:
            a2 = db.microcode.generate(ft, maturity=mat, build_graph=True)
            s2 = stats(a2)
            chain.append({"maturity": mat.name, "level": int(mat),
                          "blocks": s2["blocks"], "edges": s2["edges"]})
        except Exception as e:
            chain.append({"maturity": mat.name, "level": int(mat),
                          "error": type(e).__name__})
    r["maturity_chain"] = chain
    db.close()
    return r


CASES = [
    (r"bn_extract\plugins\windbg-installer.exe", "rw1.exe", None, "windbg_max"),
    (r"frax\phase3\decoded\lib\arm64-v8a\libSecShell.so", "rw2.so", 0x14a3ac, "SecShell_14a3ac"),
    (r"17sui\raw\lib_arm64-v8a_libapp.so", "rw3.so", 0x86CC38, "libapp_86CC38"),
]

out = {}
for rel, tag, ea, label in CASES:
    try:
        out[label] = probe_rewrite(rel, tag, ea, label)
    except Exception as e:
        out[label] = {"error": "%s: %s" % (type(e).__name__, str(e)[:160])}

io.open("tmp/rewrite.json", "w", encoding="utf-8").write(json.dumps(out, indent=2, ensure_ascii=False))
for k, v in out.items():
    print("\n===== %s =====" % k)
    if v.get("error"):
        print("  ERROR", v["error"])
        continue
    print("  ea=%s verify_before=%s" % (v["ea"], v.get("verify_before")))
    print("  before :", v["before"])
    for step in ("merge_blocks", "remove_unreach", "split_block", "optimize_local"):
        print("  %-14s %s" % (step, v.get(step)))
    print("  after  :", v["after"], "verify_after=", v.get("verify_after"))
    print("  maturity_chain:", [(c["maturity"], c.get("blocks"), c.get("edges")) for c in v["maturity_chain"]])
