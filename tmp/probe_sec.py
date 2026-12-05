import sys, os, io, json, shutil, tempfile, warnings, collections
sys.path.insert(0, r"D:\Lib\site-packages"); warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_domain, ida_funcs
from ida_domain import microcode as mc

def analyze(arr):
    blocks = list(arr.blocks()); n = len(blocks)
    if n == 0: return {"error":"no blocks"}
    indeg = collections.Counter(); outdeg = {}; edges = []
    for b in blocks:
        s = b.successor_serials
        outdeg[b.serial] = len(s)
        for t in s: edges.append((b.serial, t)); indeg[t] += 1
    ne = len(edges); top = indeg.most_common(3)
    hub = (sum(v for _,v in top)/float(ne)) if ne else 0.0
    ncond = nop = 0; samples=[]; ninsn=0
    writes = collections.Counter(); reads = collections.Counter()
    for b in blocks:
        insn = b.head; g=0
        while insn is not None and g < 100000:
            g += 1; ninsn += 1
            try:
                for op in (insn.l, insn.r):
                    if op is not None and op.type == mc.MicroOperandType.LOCAL_VAR:
                        reads[op.to_text()] += 1
                dop = insn.d
                if dop is not None and dop.type == mc.MicroOperandType.LOCAL_VAR:
                    writes[dop.to_text()] += 1
            except Exception: pass
            try:
                if insn.is_conditional_jump():
                    ncond += 1; hit=False
                    l, r = insn.l, insn.r
                    try:
                        if l is not None and l.is_constant(): hit=True
                    except Exception: pass
                    try:
                        if not hit and l is not None and r is not None:
                            if l.to_text()==r.to_text() and not l.is_number: hit=True
                    except Exception: pass
                    if hit:
                        nop += 1
                        if len(samples)<6: samples.append({"ea":hex(insn.ea),"t":insn.to_text()[:110]})
            except Exception: pass
            insn = insn.next
    top1 = top[0][0] if top else None
    return {"blocks":n,"edges":ne,"insns":ninsn,"cyclo":ne-n+2,
            "cyclo_per_block":round((ne-n+2)/float(n),3),
            "indeg_top":[{"block":k,"indeg":v} for k,v in top],
            "hub_coverage":round(hub,4),"fan_in_top1":sum(1 for (u,v) in edges if v==top1),
            "out_single":sum(1 for v in outdeg.values() if v==1),
            "out_multi":sum(1 for v in outdeg.values() if v>1),
            "cond_jumps":ncond,"opaque":nop,"opaque_samples":samples,
            "state_vars":[{"v":k,"w":writes.get(k,0),"r":reads.get(k,0)}
                          for k in set(list(writes)+list(reads)) if writes.get(k,0)>=3][:6],
            "verdict":("flat" if hub>0.20 else "normal")}

def scan(rel, tag, topn=10):
    dst = os.path.join(tempfile.gettempdir(), tag)
    shutil.copyfile(os.path.abspath(rel), dst)
    db = ida_domain.Database.open(dst, save_on_close=False)
    funcs = []
    for f in db.functions.get_all():
        try: funcs.append((f.size(), f.start_ea))
        except Exception: pass
    funcs.sort(reverse=True)
    out = []
    for sz, ea in funcs[:topn]:
        ft = ida_funcs.get_func(ea)
        try:
            arr = db.microcode.generate(ft, maturity=mc.MicroMaturity.PREOPTIMIZED, build_graph=True)
            r = analyze(arr)
        except Exception as e:
            r = {"error":"%s: %s"%(type(e).__name__,str(e)[:110])}
        r.update({"ea":hex(ea),"size":sz}); out.append(r)
    db.close()
    return {"func_total":len(funcs),"rows":out}

res = scan(r"frax\phase3\decoded\lib\arm64-v8a\libSecShell.so", "sec.so")
io.open("tmp/secshell.json","w",encoding="utf-8").write(json.dumps(res,indent=2,ensure_ascii=False))
print("func_total:", res["func_total"])
print("%-12s %7s %6s %6s %8s %8s %7s %5s %s"%("ea","size","blk","edge","cyclo/blk","hub_cov","opaque","top1","verdict"))
for r in res["rows"]:
    if r.get("error"): print(" ", r["ea"], "ERR", r["error"]); continue
    print("%-12s %7d %6d %6d %8.3f %8.4f %7d %5d %s"%(r["ea"],r["size"],r["blocks"],r["edges"],
        r["cyclo_per_block"],r["hub_coverage"],r["opaque"],
        r["indeg_top"][0]["indeg"] if r["indeg_top"] else -1, r["verdict"]))
print()
for r in res["rows"][:4]:
    if r.get("error"): continue
    print("## %s hub=%s state_vars=%s"%(r["ea"],r["indeg_top"][:2],r["state_vars"][:3]))
    if r["opaque_samples"]: print("   opaque:", r["opaque_samples"][:3])
