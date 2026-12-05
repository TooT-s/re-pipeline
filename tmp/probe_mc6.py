import sys, os, io, json, shutil, tempfile, warnings, inspect
sys.path.insert(0, r"D:\Lib\site-packages"); warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_domain, ida_funcs, ida_hexrays as hx, ida_range
from ida_domain import microcode as mc
out = {}
out["init_sig"] = str(inspect.signature(mc.MicroBlockArray.__init__))
out["Microcode_methods"] = [n for n in dir(mc.Microcode) if not n.startswith("_")]
src = os.path.abspath(r"bn_extract\plugins\windbg-installer.exe")
dst = os.path.join(tempfile.gettempdir(), "mc6.exe"); shutil.copyfile(src, dst)
db = ida_domain.Database.open(dst, save_on_close=False)
cands = sorted((x.size(), x.start_ea) for x in db.functions.get_all()); ea = cands[-1][1]
ft = ida_funcs.get_func(ea)
arr = db.functions.get_microcode(ft); arr.build_graph()
blks = list(arr.blocks())
nsc = [getattr(b, "successor_count") for b in blks]
sv = nsc[0] if not callable(nsc[0]) else nsc[0]()
out["A"] = {"blocks": len(blks), "maturity": int(arr.maturity),
            "sum_succ": sum(int(x) if not callable(x) else int(x()) for x in nsc),
            "sum_serials": sum(len(getattr(b,"successor_serials") if not callable(getattr(b,"successor_serials")) else b.successor_serials()) for b in blks)}
nums = []
for b in blks[:80]:
    insn = b.head; g=0
    while insn is not None and g<300:
        g+=1
        for op in (insn.l, insn.r, insn.d):
            try:
                if op.is_number() and len(nums)<6:
                    nums.append({"v":op.value(),"size":op.size(),"t":int(op.type())})
            except Exception: pass
        insn = insn.next
out["A_numbers"]=nums
mr = hx.mba_ranges_t(); mr.ranges.push_back(ida_range.range_t(ft.start_ea, ft.end_ea))
raw = hx.gen_microcode(mr, None, None, 0, hx.MMAT_PREOPTIMIZED); raw.build_graph()
out["B_raw"] = {"qty": raw.qty, "sum_succ": sum(len(list(raw.get_mblock(b).succset)) for b in range(raw.qty))}
w = None
for label, ctor in (("positional", lambda: mc.MicroBlockArray(raw)), ("kw_mba", lambda: mc.MicroBlockArray(mba=raw))):
    try: w = ctor(); out["B_wrap"]=label+" ok"; break
    except Exception as e: out.setdefault("B_wrap_err",[]).append("%s: %s"%(label,str(e)[:80]))
if w is not None:
    wb = list(w.blocks())
    out["B_wrapped"]={"blocks":len(wb),"maturity":int(w.maturity),
                      "sum_serials":sum(len(x) for x in (b.successor_serials for b in wb))}
db.close()
io.open("tmp/mc6.json","w",encoding="utf-8").write(json.dumps(out,indent=2,ensure_ascii=False))
print(json.dumps(out,indent=2,ensure_ascii=False)[:2600])
