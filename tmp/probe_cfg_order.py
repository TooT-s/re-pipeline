# -*- coding: utf-8 -*-
"""在 PREOPTIMIZED 上稳定拿到 CFG 的正确时序是什么？

候选:
  P1 冷启动直接 generate(PRE) + build_graph
  P2 先 generate(LVARS) 完整跑一遍, 再 generate(PRE)
  P3 先 db.functions.get_pseudocode() 解编译, 再 generate(PRE)
  P4 generate(PRE) 后反复 build_graph 直到 edges>0 (最多 N 次)
每种都记录 blocks/edges, 并重复两轮看可复现性。
"""
import json
import sys
import warnings

warnings.filterwarnings("ignore")
sys.path.insert(0, r"D:\Lib\site-packages")

import idapro  # noqa: F401
idapro.enable_can_console = None
try:
    idapro.enable_console_messages(False)
except Exception:
    pass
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
    PRE = mc.MicroMaturity.PREOPTIMIZED
    LV = mc.MicroMaturity.LVARS

    def snap(arr):
        n = e = 0
        for b in arr.blocks():
            n += 1
            e += len(list(b.successor_serials or []))
        return [n, e]

    def pre_cold(tag):
        a = db.microcode.generate(f, maturity=PRE, build_graph=True)
        s1 = snap(a)
        a.build_graph()
        s2 = snap(a)
        out[tag] = {"after_gen": s1, "after_explicit": s2}
        return s2

    def pre_after_lvars(tag):
        db.microcode.generate(f, maturity=LV, build_graph=True)
        a = db.microcode.generate(f, maturity=PRE, build_graph=True)
        s1 = snap(a)
        a.build_graph()
        s2 = snap(a)
        out[tag] = {"after_gen": s1, "after_explicit": s2}
        return s2

    def pre_after_pcode(tag):
        try:
            pc = db.functions.get_pseudocode(f)
            out.setdefault(tag, {})["pcode_chars"] = len(str(pc))
        except Exception as exc:
            out.setdefault(tag, {})["pcode_error"] = repr(exc)[:120]
        a = db.microcode.generate(f, maturity=PRE, build_graph=True)
        s1 = snap(a)
        a.build_graph()
        s2 = snap(a)
        out[tag].update({"after_gen": s1, "after_explicit": s2})
        return s2

    def pre_retry(tag, tries=5):
        a = db.microcode.generate(f, maturity=PRE, build_graph=True)
        hist = [snap(a)]
        for _ in range(tries):
            if hist[-1][1] > 0:
                break
            a.build_graph()
            hist.append(snap(a))
        out[tag] = {"history": hist}
        return hist[-1]

    # 顺序执行, 注意彼此会互相影响 —— 这正是要观察的
    pre_cold("1_cold")
    pre_cold("2_cold_again")
    pre_after_lvars("3_after_lvars")
    pre_cold("4_cold_again2")
    pre_after_pcode("5_after_pcode")
    pre_retry("6_retry")
    pre_after_lvars("7_after_lvars2")
finally:
    db.close()

print(json.dumps(out, ensure_ascii=False, indent=1))
