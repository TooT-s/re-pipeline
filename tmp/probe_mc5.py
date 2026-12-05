import sys, os, io, json, shutil, tempfile, warnings, inspect
sys.path.insert(0, r"D:\Lib\site-packages"); warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_domain, ida_funcs, ida_hexrays as hx, ida_range
from ida_domain import microcode as mc
out = {}
out["MicroBlockArray_init"] = str(inspect.signature(mc.MicroBlockArray.__init__))
out["Microcode_methods"] = [n for n in dir(mc.Microcode) if not n.startswith("_")]
src = os.path.abspath(r"bn_extract\plugins\windbg-installer.exe")
dst = os.path.join(tempfile.gettempdir(), "mc5.exe"); shutil.copyfile(src, dst)
db = ida_domain.Database.open(dst, save_on_close=False)
cands = sorted((x.size(), x.start_ea) for x in db.functions.get_all()); ea = cands[-1][1]
ft = ida_funcs.get_func(ea)
arr = db.functions.get_microcode(ft); arr.build_graph()
blks = list(arr.blocks())
s = sum(b.successor_count() for b in blks)
s_ser = sum(len(b.successor_serials()) for b in blks)
out["A_generated"] = {"blocks": len(blks), "sum_nsucc": s, "sum_serials": s_ser,
                       "maturity": int(arr.maturity)}
# is_number / value 在 GENERATED 层
nums = []
for b in blks[:80]:
    insn = b.head; g = 0
    while insn is not None and g < 300:
        g += 1
        for op in (insn.l, insn.r, insn.d):
            try:
                if op.is_number() and len(nums) < 6:
                    nums.append({"v": op.value(), "size": op.size(), "t": int(op.type())})
            except Exception: pass
        insn = insn.next
out["A_numbers"] = nums
mr = hx.mba_ranges_t(); mr.ranges.push_back(ida_range.range_t(ft.start_ea, ft.end_ea))
raw = hx.gen_microcode(mr, None, None, 0, hx.MMAT_PREOPTIMIZED); raw.build_graph()
out["B_raw"] = {"qty": raw.qty, "sum_succ": sum(len(list(raw.get_mblock(b).succset)) for b in range(raw.qty))}
wrapped = None
for label, ctor in (("positional", lambda: mc.MicroBlockArray(raw)),
                    ("kw_mba", lambda: mc.MicroBlockArray(mba=raw)),
                    ("kw_raw", lambda: mc.MicroBlockArray(_raw=raw))):
    try:
        wrapped = ctor(); out["B_wrap"] = label + " ok"; break
    except Exception as e:
        out.setdefault("B_wrap_err", []).append("%s: %s" % (label, str(e)[:80]))
if wrapped is not None:
    wb = list(wrapped.blocks())
    out["B_wrapped"] = {"blocks": len(wb), "maturity": int(wrapped.maturity),
                        "sum_nsucc": sum(b.successor_count() for b in wb),
                        "sum_serials": sum(len(b.successor_serials()) for b in wb)}
db.close()
io.open("tmp/mc5.json","w",encoding="utf-8").write(json.dumps(out,indent=2,ensure_ascii=False))
print(json.dumps(out,indent=2,ensure_ascii=False)[:2800])
