# -*- coding: utf-8 -*-
"""验证 MicroBlockArray 是否按 (func,maturity) 缓存, 以及 build_graph 的时序。"""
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
out = {}
try:
    f = None
    for cand in db.functions.get_all():
        if cand.start_ea == EA:
            f = cand
            break

    def snap(arr):
        n = e = 0
        for b in arr.blocks():
            n += 1
            e += len(list(b.successor_serials or []))
        return (n, e)

    PRE = mc.MicroMaturity.PREOPTIMIZED

    # A) 第一次: build_graph=False, 立刻看
    a1 = db.microcode.generate(f, maturity=PRE, build_graph=False)
    out["A_gen_nofalse"] = snap(a1)
    out["A_id"] = id(a1)
    out["A_raw_id"] = id(a1.raw_mba)

    # B) 对同一个对象显式 build, 再轰第二次 build
    a1.build_graph()
    out["B_build1"] = snap(a1)
    a1.build_graph()
    out["B_build2"] = snap(a1)

    # C) 再 generate 一次同一成熟度 —— 是不是同一个对象?
    a2 = db.microcode.generate(f, maturity=PRE, build_graph=False)
    out["C_id"] = id(a2)
    out["C_same_object"] = (id(a2) == id(a1))
    out["C_same_raw"] = (id(a2.raw_mba) == id(a1.raw_mba))
    out["C_snap"] = snap(a2)

    # D) build_graph=True 的新对象(不同成熟度)是否拿到边
    for nm, mat in (("generated", mc.MicroMaturity.GENERATED),
                    ("locopt", mc.MicroMaturity.LOCOPT)):
        x = db.microcode.generate(f, maturity=mat, build_graph=True)
        out["D_%s_buildtrue" % nm] = snap(x)
        x.build_graph()
        out["D_%s_after_explicit" % nm] = snap(x)
finally:
    db.close()

print(json.dumps(out, ensure_ascii=False, indent=1))
