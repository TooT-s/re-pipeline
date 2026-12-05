# -*- coding: utf-8 -*-
"""探测 IDA microcode 的真实 API 形状 (mop_t / minsn_t / mblock_t / mba_t)。

必须先 import idapro —— 它负责把 IDA 的 python 目录塞进 sys.path。
"""
import sys
sys.path.insert(0, r"D:\Lib\site-packages")
import idapro
import ida_hexrays as hx

print("== mop type constants ==")
for n in ("mop_r","mop_n","mop_S","mop_v","mop_b","mop_fp","mop_d","mop_a",
          "mop_h","mop_str","mop_c","mop_fn","mop_p","mop_sc"):
    print("  %-8s %s" % (n, getattr(hx, n, "N/A")))

def row(name, cls, fields):
    print("== %s ==" % name)
    print("  " + ", ".join("%s=%s" % (n, "Y" if hasattr(cls, n) else "N")
                           for n in fields))

row("mblock_t", hx.mblock_t,
    ("nsucc","npred","succset","predset","head","tail","serial","start","end",
     "type","flags","get_succ","get_pred","is_branch","is_ret","nextb","prevb"))
row("mba_t", hx.mba_t,
    ("qty","maturity","get_mblock","blocks","natural","argidx","vars","mbasic_blocks"))
row("minsn_t", hx.minsn_t,
    ("op","ea","l","r","d","next","prev","dstr","evals","is_unknown",
     "modifies_d","is_nop","get_opname"))
row("mop_t", hx.mop_t,
    ("t","n","r","s","v","b","d","size","dstr","is_constant","is_zero",
     "may_use","is_reg","is_mem"))

print("== mop_t methods ==")
print("  ", sorted(n for n in dir(hx.mop_t) if not n.startswith("_"))[:40])
print("== minsn_t methods ==")
print("  ", sorted(n for n in dir(hx.minsn_t) if not n.startswith("_"))[:40])
