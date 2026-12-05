# -*- coding: utf-8 -*-
"""为什么 sub_781B34 的 CFG 一条边都没有？

逐项排查:
  1. generate(build_graph=True) 之后 successor_serials 是否为空
  2. 显式再调一次 build_graph() 是否补出边
  3. raw mblock.succset 与 wrapper successor_serials 是否一致
  4. 各成熟度下的边数
"""
import json
import sys
import warnings

warnings.filterwarnings("ignore")
sys.path.insert(0, r"D:\Lib\site-packages")

import idapro  # noqa: F401
idapro.enable_console_messages(False)
from ida_domain import microcode as mc  # noqa: E402
import ida_domain  # noqa: E402

TARGET = sys.argv[1]
EA = int(sys.argv[2], 16)

db = ida_domain.Database.open(TARGET, save_on_close=False)
out = {"ea": hex(EA)}
try:
    f = None
    for cand in db.functions.get_all():
        if cand.start_ea == EA:
            f = cand
            break
    out["name"] = db.functions.get_name(f)

    def edges_wrapper(arr):
        n = e = 0
        multi = 0
        for b in arr.blocks():
            n += 1
            s = list(b.successor_serials or [])
            e += len(s)
            if len(s) > 1:
                multi += 1
        return {"blocks": n, "edges": e, "multi_out": multi}

    def edges_raw(arr):
        n = e = 0
        mba = arr.raw_mba
        for i in range(mba.qty):
            n += 1
            e += len(list(mba.get_mblock(i).succset))
        return {"raw_blocks": n, "raw_edges": e}

    # 1) generate 带 build_graph
    a = db.microcode.generate(f, maturity=mc.MicroMaturity.PREOPTIMIZED,
                              build_graph=True)
    out["gen_build_true"] = edges_wrapper(a)
    out["gen_build_true_raw"] = edges_raw(a)

    # 2) 显式再 build_graph
    try:
        r = a.build_graph()
        out["explicit_build"] = {"ret": str(r), **edges_wrapper(a), **edges_raw(a)}
    except Exception as exc:
        out["explicit_build"] = {"error": repr(exc)[:200]}

    # 3) 用 get_graph 看看
    try:
        g = a.get_graph()
        out["get_graph"] = {"type": type(g).__name__}
    except Exception as exc:
        out["get_graph"] = {"error": repr(exc)[:200]}

    # 4) 不带 build_graph 生成, 然后手动 build
    b = db.microcode.generate(f, maturity=mc.MicroMaturity.PREOPTIMIZED,
                              build_graph=False)
    out["gen_build_false"] = edges_wrapper(b)
    try:
        b.build_graph()
        out["gen_build_false_then_build"] = {**edges_wrapper(b), **edges_raw(b)}
    except Exception as exc:
        out["gen_build_false_then_build"] = {"error": repr(exc)[:200]}

    # 5) 各成熟度边数
    chain = []
    for nm in ("generated", "preoptimized", "locopt", "calls",
               "glbopt1", "lvars"):
        try:
            x = db.microcode.generate(f, maturity=getattr(mc.MicroMaturity, nm.upper()),
                                      build_graph=True)
            chain.append({"level": nm, **edges_wrapper(x)})
        except Exception as exc:
            chain.append({"level": nm, "error": repr(exc)[:120]})
    out["chain"] = chain

    # 6) 用 functions.get_microcode (另一条路径)
    try:
        y = db.functions.get_microcode(f)
        out["get_microcode"] = edges_wrapper(y)
    except Exception as exc:
        out["get_microcode"] = {"error": repr(exc)[:200]}
finally:
    db.close()

print(json.dumps(out, ensure_ascii=False, indent=1))
