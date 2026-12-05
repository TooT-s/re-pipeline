import sys, os, io, json, shutil, tempfile, warnings, inspect
sys.path.insert(0, r"D:\Lib\site-packages"); warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_domain, ida_funcs
from ida_domain import microcode as mc
out = {}
src = os.path.abspath(r"bn_extract\plugins\windbg-installer.exe")
dst = os.path.join(tempfile.gettempdir(), "mc4.exe"); shutil.copyfile(src, dst)
db = ida_domain.Database.open(dst, save_on_close=False)
cands = sorted((x.size(), x.start_ea) for x in db.functions.get_all()); ea = cands[-1][1]
ft = ida_funcs.get_func(ea)
arr = db.functions.get_microcode(ft)
out["type"] = type(arr).__name__
# 钉准 method vs property
shape = {}
for n in ("blocks","block_count","maturity","entry_block","vars","instructions","raw_mba"):
    if hasattr(arr, n):
        v = getattr(arr, n)
        shape[n] = "property:"+type(v).__name__ if not callable(v) else "method"
out["shape"] = shape
out["maturity"] = int(arr.maturity) if not callable(arr.maturity) else int(arr.maturity())
bc = arr.block_count if not callable(arr.block_count) else arr.block_count()
out["block_count"] = bc
try: arr.build_graph(); out["build_graph"]="ok"
except Exception as e: out["build_graph"]="err %s"%type(e).__name__
blks = arr.blocks() if callable(arr.blocks) else arr.blocks
blks = list(blks)
out["n_blocks_iter"] = len(blks)
nsucc = ncond = njmp = 0; samples=[]
for b in blks:
    try: nsucc += b.successor_count()
    except Exception: pass
    insn = b.head; g=0
    while insn is not None and g < 20000:
        g += 1
        try:
            if insn.is_conditional_jump():
                ncond += 1
                if len(samples)<5: samples.append({"ea":hex(insn.ea),"t":insn.to_text()[:100]})
            elif insn.is_jump(): njmp += 1
        except Exception: pass
        insn = insn.next
out.update({"edges":nsucc,"cond_jumps":ncond,"jumps":njmp,"samples":samples})
ops=[]
for b in blks[:60]:
    insn=b.head; g=0
    while insn is not None and g<300:
        g+=1
        for op in (insn.l, insn.r, insn.d):
            try:
                if op.is_number() and len(ops)<8:
                    ops.append({"v":op.value(),"size":op.size(),"t":int(op.type()),"txt":op.to_text()[:36]})
            except Exception: pass
        insn=insn.next
out["numbers"]=ops
try: out["verify"]=bool(arr.verify())
except Exception as e: out["verify"]="err %s: %s"%(type(e).__name__,str(e)[:80])
try:
    arr.set_maturity(mc.MicroMaturity.LVARS)
    out["after_setmat"]=int(arr.maturity)
    out["after_bc"]=arr.block_count if not callable(arr.block_count) else arr.block_count()
except Exception as e: out["setmat_err"]="%s: %s"%(type(e).__name__,str(e)[:100])
db.close()
io.open("tmp/mc4.json","w",encoding="utf-8").write(json.dumps(out,indent=2,ensure_ascii=False))
print(json.dumps(out,indent=2,ensure_ascii=False)[:2800])
