import sys, os, io, json, shutil, tempfile, warnings, inspect
sys.path.insert(0, r"D:\Lib\site-packages"); warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_domain, ida_funcs
from ida_domain import microcode as mc
M = mc.MicroMaturity
out = {}
dst = os.path.join(tempfile.gettempdir(), "vf.exe")
shutil.copyfile(os.path.abspath(r"bn_extract\plugins\windbg-installer.exe"), dst)
db = ida_domain.Database.open(dst, save_on_close=False)
ea = sorted((x.size(), x.start_ea) for x in db.functions.get_all())[-1][1]
ft = ida_funcs.get_func(ea)
# verify 在各成熟度
v = {}
for mat in (M.GENERATED, M.PREOPTIMIZED, M.LOCOPT, M.LVARS):
    try:
        a = db.microcode.generate(ft, maturity=mat, build_graph=True)
        try: r = a.verify()
        except Exception as e: r = "raise:%s:%s" % (type(e).__name__, str(e)[:60])
        v[mat.name] = {"verify": r, "blocks": a.block_count}
    except Exception as e:
        v[mat.name] = {"gen_err": type(e).__name__}
out["verify_by_maturity"] = v
# verify 源码
src = io.open(r"D:\Lib\site-packages\ida_domain\microcode.py", encoding="utf-8").read()
i = src.find("    def verify(")
out["verify_src"] = src[i:i+520] if i>0 else "not found"
# def_use chains
a = db.microcode.generate(ft, maturity=M.PREOPTIMIZED, build_graph=True)
try:
    g = a.get_graph()
    out["graph_type"] = type(g).__name__
    duc = g.get_def_use_chains(0)
    out["duc_type"] = type(duc).__name__
except Exception as e:
    out["duc_err"] = "%s: %s" % (type(e).__name__, str(e)[:100])
try:
    out["graph_methods"] = [n for n in dir(g) if not n.startswith("_")]
except Exception: pass
# 自由度: 是否有 replace_successor / insert_block 生效验证
b0 = list(a.blocks())[3]
out["block_sample"] = {"serial": b0.serial, "type": int(b0.block_type),
                       "succ": b0.successor_serials, "dups": b0.successor_count,
                       "is_branch": b0.is_branch, "is_simple_goto": b0.is_simple_goto,
                       "jump_target": b0.jump_target, "fall_through": b0.fall_through}
db.close()
io.open("tmp/verify.json","w",encoding="utf-8").write(json.dumps(out,indent=2,ensure_ascii=False))
print(json.dumps({k:v for k,v in out.items() if k!="verify_src"},indent=2,ensure_ascii=False)[:2200])
print("\n--- verify src ---\n", out["verify_src"][:420])
