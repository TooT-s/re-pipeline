# -*- coding: utf-8 -*-
"""ida_domain.microcode 全链路实测:
生成 -> maturity 切换 -> 图 -> 统计 -> 改写原语 -> verify
对照裸 gen_microcode 的结果, 确认这一层是真封装而不是空壳。
"""
import sys, os, io, json, shutil, tempfile, warnings
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_domain
from ida_domain import microcode as mc

out = {}
src = os.path.abspath(r"bn_extract\plugins\windbg-installer.exe")
dst = os.path.join(tempfile.gettempdir(), "mc2.exe")
shutil.copyfile(src, dst)
db = ida_domain.Database.open(dst, save_on_close=False)

cands = sorted((x.size(), x.start_ea) for x in db.functions.get_all())
ea = cands[-1][1]
out["target"] = hex(ea)
out["size"] = cands[-1][0]

# get_microcode 签名
import inspect
try:
    out["get_microcode_sig"] = str(inspect.signature(db.functions.get_microcode))
except Exception as e:
    out["sig_err"] = str(e)[:100]

# Microcode.create 签名
try:
    out["microcode_create_sig"] = str(inspect.signature(mc.Microcode.create))
except Exception as e:
    out["create_err"] = str(e)[:100]

md = None
for kwargs in ({}, {"maturity": mc.MicroMaturity.PREOPTIMIZED}):
    try:
        md = db.functions.get_microcode(ea, **kwargs) if kwargs else db.functions.get_microcode(ea)
        out["gen_ok"] = bool(md)
        out["gen_kwargs"] = list(kwargs)
        break
    except TypeError as e:
        out.setdefault("gen_terr", []).append(str(e)[:120])
    except Exception as e:
        out["gen_err"] = "%s: %s" % (type(e).__name__, str(e)[:140])
        break

if md is not None:
    out["type"] = type(md).__name__
    out["maturity"] = int(md.maturity)
    out["block_count"] = md.block_count
    # 图
    try:
        md.build_graph()
        out["build_graph"] = "ok"
    except Exception as e:
        out["build_graph"] = "err %s" % type(e).__name__
    # 边统计 (封装层)
    nsucc = 0
    ncond = 0
    njmp = 0
    msamples = []
    for b in md.blocks:
        nsucc += b.successor_count()
        insn = b.head
        g = 0
        while insn is not None and g < 20000:
            g += 1
            try:
                if insn.is_conditional_jump():
                    ncond += 1
                    if len(msamples) < 4:
                        msamples.append({"ea": hex(insn.ea), "txt": insn.to_text()[:90]})
                elif insn.is_jump():
                    njmp += 1
            except Exception:
                pass
            insn = insn.next
    out["edges"] = nsucc
    out["cond_jumps"] = ncond
    out["jumps"] = njmp
    out["jump_samples"] = msamples
    # 常数操作数
    ops = []
    for b in list(md.blocks)[:40]:
        insn = b.head
        g = 0
        while insn is not None and g < 200:
            g += 1
            for op in (insn.l, insn.r, insn.d):
                try:
                    if op.is_number() and len(ops) < 8:
                        ops.append({"v": op.value(), "size": op.size(),
                                    "t": int(op.type()), "txt": op.to_text()[:40]})
                except Exception:
                    pass
            insn = insn.next
    out["operand_numbers"] = ops
    # verify
    try:
        out["verify"] = bool(md.verify())
    except Exception as e:
        out["verify"] = "err %s" % type(e).__name__
    # set_maturity
    try:
        md.set_maturity(mc.MicroMaturity.LVARS)
        out["set_maturity_after"] = int(md.maturity)
    except Exception as e:
        out["set_maturity"] = "err %s: %s" % (type(e).__name__, str(e)[:80])
    # 序列化
    try:
        s = md.serialize()
        out["serialize_len"] = len(s) if s else 0
    except Exception as e:
        out["serialize"] = "err %s" % type(e).__name__
db.close()
io.open("tmp/mc2.json", "w", encoding="utf-8").write(json.dumps(out, indent=2, ensure_ascii=False))
print(json.dumps(out, indent=2, ensure_ascii=False)[:3200])
