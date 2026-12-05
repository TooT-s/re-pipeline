# -*- coding: utf-8 -*-
"""在 PREOPTIMIZED 层做真正的不透明谓词 + 控制流扁平化检测原型。"""
import sys, os, io, json, shutil, tempfile, collections
sys.path.insert(0, r"D:\Lib\site-packages")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx
import ida_domain, ida_name, ida_funcs, ida_range

_src = r"bn_extract\plugins\windbg-installer.exe"
SAMPLE = os.path.join(tempfile.gettempdir(), "mcd.exe")
shutil.copyfile(_src, SAMPLE)
db = ida_domain.Database.open(SAMPLE, save_on_close=False)

OPNAME = {}
for n in dir(hx):
    if n.startswith("m_") and isinstance(getattr(hx, n), int):
        OPNAME.setdefault(getattr(hx, n), n)

def mc(ea, mat):
    f = ida_funcs.get_func(ea)
    if f is None:
        return None
    mr = hx.mba_ranges_t()
    mr.ranges.push_back(ida_range.range_t(f.start_ea, f.end_ea))
    return hx.gen_microcode(mr, None, None, 0, mat)

def isnum(mop):
    try:
        return mop is not None and int(mop.t) == hx.mop_n
    except Exception:
        return False

def numval(mop):
    try:
        return int(mop.nnn.value)
    except Exception:
        return None

COND = tuple(v for k, v in sorted(
    ((n, getattr(hx, n)) for n in dir(hx)
     if n.startswith('m_j') and isinstance(getattr(hx, n, None), int)),
    key=lambda kv: kv[1]))
SETCC = tuple(v for k, v in sorted(
    ((n, getattr(hx, n)) for n in dir(hx)
     if (n.startswith('m_set') or n.startswith('m_j'))
     and isinstance(getattr(hx, n, None), int)),
    key=lambda kv: kv[1]))

cands = sorted((f.size(), f.start_ea) for f in db.functions.get_all())
sz, ea = cands[-1]
out = {"func": {"ea": hex(ea), "size": sz, "name": ida_name.get_name(ea)}}

pre = mc(ea, hx.MMAT_PREOPTIMIZED)
out["pre"] = {"qty": pre.qty}
n = 0
for bi in range(pre.qty):
    ins = pre.get_mblock(bi).head
    while ins is not None:
        n += 1; ins = ins.next
out["pre"]["insns"] = n

# ── 不透明谓词检测 ────────────────────────────────────────────
opaque, selfcmp, constprop = [], [], []
for bi in range(pre.qty):
    b = pre.get_mblock(bi)
    # A. 块内常量传播: 收集 mov 常数, 再看条件跳转用了它
    consts = {}
    ins = b.head
    while ins is not None:
        opc = int(ins.opcode)
        if opc == hx.m_mov and isnum(ins.r):
            try:
                consts[int(ins.d.r)] = numval(ins.r)
            except Exception:
                pass
        elif opc in COND:
            # 条件本身是常数
            if isnum(ins.l):
                opaque.append({"block": bi, "op": OPNAME.get(opc),
                               "kind": "cond_is_const", "value": numval(ins.l),
                               "ea": hex(ins.ea)})
            else:
                # 条件左边是寄存器/变量, 但刚才被赋了常数
                try:
                    if int(ins.l.t) == hx.mop_r and int(ins.l.r) in consts:
                        opaque.append({"block": bi, "op": OPNAME.get(opc),
                                       "kind": "cond_on_const_reg",
                                       "reg": int(ins.l.r),
                                       "value": consts[int(ins.l.r)],
                                       "ea": hex(ins.ea)})
                except Exception:
                    pass
        # B. 自比较: 无意义的 setcc / 减法自己
        ins = ins.next

# C. 跨块: 比较两个相同操作数 (microcode 里 x==x 会表现为 m_setz 两侧同一 mop)
for bi in range(pre.qty):
    b = pre.get_mblock(bi)
    ins = b.head
    while ins is not None:
        opc = int(ins.opcode)
        if opc in SETCC:
            try:
                same_lr = ins.l.equal_mops(ins.r, 0)
            except Exception:
                same_lr = False
            if same_lr:
                selfcmp.append({"block": bi, "op": OPNAME.get(opc),
                                "ea": hex(ins.ea), "text": ins.dstr()[:80]})
        ins = ins.next

out["opaque_predicates"] = {"count": len(opaque), "samples": opaque[:10]}
out["self_compare"] = {"count": len(selfcmp), "samples": selfcmp[:10]}

# ── 控制流扁平化: 分发块 = 高入度 goto 目标 ──────────────────
indeg = collections.Counter()
goto_targets = collections.Counter()
tail_hist = collections.Counter()
for bi in range(pre.qty):
    b = pre.get_mblock(bi)
    for p in b.predset:
        indeg[int(p)] += 1
    t = b.tail
    if t is None:
        continue
    opc = int(t.opcode)
    tail_hist[OPNAME.get(opc, str(opc))] += 1
    if opc in COND or opc == hx.m_goto:
        try:
            if int(t.d.t) == hx.mop_b:
                goto_targets[int(t.d.b)] += 1
        except Exception:
            pass

out["tail_hist_pre"] = dict(tail_hist.most_common(12))
out["top_dispatch_blocks"] = [{"block": k, "inrefs": v, "total_pred": indeg[k]}
                              for k, v in goto_targets.most_common(10)]
out["high_indegree"] = [{"block": k, "pred": v} for k, v in indeg.most_common(10)]

# ── 成熟度差分: 哪些块在优化后消失 ──────────────────────────
lv = mc(ea, hx.MMAT_LVARS)
pre_addrs = set()
for bi in range(pre.qty):
    pre_addrs.add(int(pre.get_mblock(bi).start))
lv_addrs = set()
for bi in range(lv.qty):
    lv_addrs.add(int(lv.get_mblock(bi).start))
out["diff"] = {"pre_blocks": pre.qty, "lvars_blocks": lv.qty,
               "only_in_pre": len(pre_addrs - lv_addrs),
               "only_in_lvars": len(lv_addrs - pre_addrs),
               "sample_removed": [hex(x) for x in list(pre_addrs - lv_addrs)[:6]]}
db.close()
io.open("tmp/mc_deob.json", "w", encoding="utf-8").write(
    json.dumps(out, indent=2, ensure_ascii=False))
print("ok")
