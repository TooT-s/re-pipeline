import sys, os, io, json, shutil, tempfile, warnings
sys.path.insert(0, r"D:\Lib\site-packages"); warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_domain, ida_funcs
from ida_domain import microcode as mc
out = {}
src = os.path.abspath(r"bn_extract\plugins\windbg-installer.exe")
dst = os.path.join(tempfile.gettempdir(), "mc3.exe"); shutil.copyfile(src, dst)
db = ida_domain.Database.open(dst, save_on_close=False)
cands = sorted((x.size(), x.start_ea) for x in db.functions.get_all())
ea = cands[-1][1]; out["target"] = hex(ea); out["size"] = cands[-1][0]
ft = ida_funcs.get_func(ea)
arr = db.functions.get_microcode(ft)
out["type"] = type(arr).__name__
out["maturity"] = int(arr.maturity)
out["block_count"] = arr.block_count
try:
    arr.build_graph(); out["build_graph"] = "ok"
except Exception as e:
    out["build_graph"] = "err %s" % type(e).__name__
nsucc = ncond = njmp = nops = 0
samples = []
for b in arr.blocks:
    nsucc += b.successor_count()
    insn = b.head; g = 0
    while insn is not None and g < 20000:
        g += 1
        try:
            if insn.is_conditional_jump():
                ncond += 1
                if len(samples) < 5: samples.append({"ea": hex(insn.ea), "t": insn.to_text()[:100]})
            elif insn.is_jump():
                njmp += 1
        except Exception: pass
        insn = insn.next
out["edges"] = nsucc; out["cond_jumps"] = ncond; out["jumps"] = njmp; out["samples"] = samples
ops = []
for b in list(arr.blocks)[:60]:
    insn = b.head; g = 0
    while insn is not None and g < 300:
        g += 1
        for op in (insn.l, insn.r, insn.d):
            try:
                if op.is_number() and len(ops) < 8:
                    ops.append({"v": op.value(), "size": op.size(), "t": int(op.type()), "txt": op.to_text()[:36]})
            except Exception: pass
        insn = insn.next
out["numbers"] = ops
try: out["verify"] = bool(arr.verify())
except Exception as e: out["verify"] = "err %s: %s" % (type(e).__name__, str(e)[:80])
try:
    arr.set_maturity(mc.MicroMaturity.LVARS); out["after_setmat"] = int(arr.maturity)
    out["after_blockcount"] = arr.block_count
except Exception as e: out["setmat_err"] = "%s: %s" % (type(e).__name__, str(e)[:100])
try:
    arr.optimize_local(); out["optimize_local"] = "ok"
except Exception as e: out["optimize_local"] = "err %s" % type(e).__name__
try:
    arr.merge_blocks(); out["merge_blocks"] = "ok"; out["merged_blockcount"] = arr.block_count
except Exception as e: out["merge_blocks"] = "err %s" % type(e).__name__
db.close()
io.open("tmp/mc3.json","w",encoding="utf-8").write(json.dumps(out, indent=2, ensure_ascii=False))
print(json.dumps(out, indent=2, ensure_ascii=False)[:3000])
