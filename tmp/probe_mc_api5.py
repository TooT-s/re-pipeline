# -*- coding: utf-8 -*-
"""定稿探针: tail 操作码直方图 + goto/jcnd 的块引用读法。"""
import sys, os, io, json, shutil, tempfile, collections
sys.path.insert(0, r"D:\Lib\site-packages")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx
import ida_domain, ida_name

_src = r"bn_extract\plugins\windbg-installer.exe"
SAMPLE = os.path.join(tempfile.gettempdir(), "mcprobe6.exe")
shutil.copyfile(_src, SAMPLE)
db = ida_domain.Database.open(SAMPLE, save_on_close=False)

cands = sorted((f.size(), f.start_ea) for f in db.functions.get_all())
sz, ea = cands[-1]
cf = hx.decompile(ea)
mba = cf.mba

OPNAME = {}
for n in dir(hx):
    if n.startswith("m_") and isinstance(getattr(hx, n, None), int):
        OPNAME.setdefault(getattr(hx, n), n)

out = {"func": {"ea": hex(ea), "size": sz, "name": ida_name.get_name(ea)}, "qty": mba.qty}
hist = collections.Counter()
tail_none = 0
goto_rows, far_rows, const_rows = [], [], []

for bi in range(mba.qty):
    b = mba.get_mblock(bi)
    tail = b.tail
    if tail is None:
        tail_none += 1
        continue
    opc = int(tail.opcode)
    hist[OPNAME.get(opc, str(opc))] += 1
    succ = [int(x) for x in b.succset]
    if opc in (hx.m_goto, hx.m_jcnd, hx.m_jnz, hx.m_jz):
        dt = int(tail.d.t) if tail.d is not None else -1
        row = {"block": bi, "op": OPNAME.get(opc), "d.t": dt,
               "d.t_name": ("mop_b" if dt == hx.mop_b else
                            "mop_z" if dt == hx.mop_z else str(dt)),
               "succ": succ}
        if dt == hx.mop_b:
            try:
                row["d.b"] = int(tail.d.b)
            except Exception as e:
                row["d.b"] = "<%s>" % type(e).__name__
        if len(goto_rows) < 6:
            goto_rows.append(row)
        span = abs(row.get("d.b", bi) - bi) if isinstance(row.get("d.b"), int) else 0
        if span > 8:
            far_rows.append({"block": bi, "target": row.get("d.b"), "span": span,
                             "op": row["op"]})
        if int(tail.l.t) == hx.mop_n:
            const_rows.append({"block": bi, "op": row["op"],
                               "const": str(tail.l.nnn.value), "succ": succ})

out["tail_hist"] = dict(hist.most_common(15))
out["tail_none"] = tail_none
out["goto_samples"] = goto_rows
out["far_jump_count"] = len(far_rows)
out["far_jump_samples"] = far_rows[:8]
out["cond_on_const_count"] = len(const_rows)
out["cond_on_const_samples"] = const_rows[:8]

# 块 0 head 是否为 None
b0 = mba.get_mblock(0)
out["block0"] = {"head_is_none": b0.head is None, "tail_is_none": b0.tail is None,
                 "type": int(b0.type), "nsucc": b0.nsucc()}
# mba.natural 是否可索引
try:
    nat = mba.natural
    out["natural_len"] = len(nat)
    out["natural_0"] = str(nat[0])[:40]
except Exception as e:
    out["natural_err"] = type(e).__name__ + ": " + str(e)[:80]
db.close()
io.open("tmp/mc_api5.json", "w", encoding="utf-8").write(
    json.dumps(out, indent=2, ensure_ascii=False))
print("ok")
