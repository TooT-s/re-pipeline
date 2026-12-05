# -*- coding: utf-8 -*-
"""在真实样本上探测 microcode 的**实例**能力。

前面的 hasattr(cls) 探针对 swig 类型不可靠 —— 属性挂在实例上。
这里直接开样本、拿 mba、逐条看 mop_t 的真实类型与取值,
目标是回答: 能否识别「不透明谓词」与「控制流扁平化」这两个混淆特征?
"""
import sys, os
sys.path.insert(0, r"D:\Lib\site-packages")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx
import ida_domain, idc, ida_funcs, ida_name

import shutil
import tempfile
_src = r"bn_extract\plugins\windbg-installer.exe"
SAMPLE = os.path.join(tempfile.gettempdir(), "mcprobe.exe")
shutil.copyfile(_src, SAMPLE)

class _Q(idapro.__class__):
    pass

db = ida_domain.Database.open(SAMPLE, save_on_close=False)
print("opened:", SAMPLE)

# 找最大的函数
best = None
for f in db.functions.get_all():
    # 注意: ida_domain 的 Function.size 是**方法**不是属性(实测
    # TypeError: '>' not supported between instances of 'method' and 'method')
    try:
        sz = f.size()
    except TypeError:
        sz = f.size
    if best is None or sz > best[1]:
        best = (f, sz)
f, sz = best
ea = f.start_ea
print("target: 0x%x size=%d name=%s" % (ea, sz, ida_name.get_name(ea)))

cf = hx.decompile(ea)
mba = cf.mba
print("mba qty=%d maturity=%d" % (mba.qty, int(mba.maturity)))

# 逐块收集: 条件跳转的目标是否恒定 (不透明谓词的特征)
opaque = []
flatten = []
total_insn = 0
mop_types = {}
for bi in range(mba.qty):
    blk = mba.get_mblock(bi)
    ins = blk.head
    n = 0
    while ins is not None and n < 4000:
        n += 1
        total_insn += 1
        try:
            opname = hx.minsn_t.dstr(ins).split()[0] if ins.dstr() else "?"
        except Exception:
            opname = "?"
        # 操作数类型统计
        for side in ("l", "r", "d"):
            try:
                mop = getattr(ins, side)
            except Exception:
                continue
            if mop is None:
                continue
            try:
                t = int(mop.t)
            except Exception:
                continue
            mop_types[t] = mop_types.get(t, 0) + 1
        # 条件跳转: 看左操作数是否是常数(不透明谓词)
        try:
            if "jnz" in opname or "jz" in opname:
                try:
                    lt = int(ins.l.t)
                    lv = int(ins.l.n.val) if lt == hx.mop_n else None
                except Exception:
                    lt, lv = None, None
                if lv is not None:
                    opaque.append({"block": bi, "ea": int(getattr(ins, "ea", 0)),
                                   "op": opname, "const": lv})
                # 扁平化: 条件跳转指向的块序号差很大 = dispatcher
                try:
                    tgt = int(ins.d.b)
                    if abs(tgt - bi) > 8:
                        flatten.append({"block": bi, "target": tgt,
                                        "op": opname, "span": abs(tgt - bi)})
                except Exception:
                    pass
        except Exception:
            pass
        ins = ins.next
    print("  block %2d serial=%s start=0x%x insns=%d nsucc=%s npred=%s"
          % (bi, blk.serial, blk.start, n, blk.nsucc, blk.npred))

name_of = {v: k for k, v in vars(hx).items()
           if k.startswith("mop_") and isinstance(v, int)}
print("\nmop type histogram:")
for t, c in sorted(mop_types.items(), key=lambda x: -x[1]):
    print("   %-10s %d" % (name_of.get(t, "t=%d" % t), c))
print("\ntotal insns:", total_insn)
print("opaque-predicate candidates (branch on constant):", len(opaque))
for o in opaque[:6]:
    print("   ", o)
print("flattening candidates (far jump target):", len(flatten))
for o in flatten[:6]:
    print("   ", o)
db.close()
