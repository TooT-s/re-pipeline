# -*- coding: utf-8 -*-
"""1) 验证 8 个 30308 字节函数是否逐字节相同
2) 打开 sub_6C3CC8 的 disp=24 分发块, 判断它是跳转表(正常)还是扁平化分发器"""
import sys, os, io, json, shutil, tempfile, warnings, hashlib, collections
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx, ida_domain, ida_funcs, ida_range, ida_name, ida_bytes

_OPNAME = {}
for _n in dir(hx):
    if _n.startswith("m_") and isinstance(getattr(hx, _n, None), int):
        _OPNAME.setdefault(getattr(hx, _n), _n)
_JUMPS = tuple(sorted(getattr(hx, _n) for _n in dir(hx)
                      if _n.startswith("m_j") and isinstance(getattr(hx, _n), None.__class__) is False
                      and isinstance(getattr(hx, _n), int)))


def opn(op):
    return _OPNAME.get(int(op), "m_%d" % int(op))


out = {}

# ── 1) 逐字节比较 8 个重复函数 ──
src = os.path.abspath(r"17sui\raw\lib_arm64-v8a_libapp.so")
dst = os.path.join(tempfile.gettempdir(), "dup8.so")
shutil.copyfile(src, dst)
db = ida_domain.Database.open(dst, save_on_close=False)
eas = [0x838F7C, 0x8405E0, 0x847C44, 0x84F2A8, 0x85690C, 0x85DF70, 0x8655D4, 0x86CC38]
digests = []
for ea in eas:
    b = ida_bytes.get_bytes(ea, 30308)
    digests.append(hashlib.sha256(b).hexdigest()[:16] if b else None)
out["dup8"] = {
    "eas": [hex(e) for e in eas],
    "deltas": [hex(eas[i + 1] - eas[i]) for i in range(len(eas) - 1)],
    "sha256_prefix": digests,
    "all_identical": len(set(digests)) == 1,
}
db.close()

# ── 2) sub_6C3CC8 分发块 ──
fpath = os.path.abspath(r"17sui\raw\lib_arm64-v8a_libflutter.so")
dst2 = os.path.join(tempfile.gettempdir(), "disp24.so")
shutil.copyfile(fpath, dst2)
db2 = ida_domain.Database.open(dst2, save_on_close=False)
f = ida_funcs.get_func(0x6C3CC8)
mr = hx.mba_ranges_t()
mr.ranges.push_back(ida_range.range_t(f.start_ea, f.end_ea))
m = hx.gen_microcode(mr, None, None, 0, hx.MMAT_PREOPTIMIZED)
m.build_graph()

jt = collections.Counter()
for bi in range(m.qty):
    b = m.get_mblock(bi)
    t = b.tail
    if t is None:
        continue
    if int(t.opcode) in _JUMPS:
        try:
            if t.d is not None and int(t.d.t) == hx.mop_b:
                jt[int(t.d.b)] += 1
        except Exception:
            pass

top = jt.most_common(5)
out["func"] = {"ea": hex(f.start_ea), "qty": m.qty, "named": ida_name.get_name(f.start_ea),
               "jtarget_top": [{"block": k, "refs": v} for k, v in top]}

# 展开分发块的指令
details = []
for blk_no, refs in top[:3]:
    b = m.get_mblock(blk_no)
    insns = []
    ins = b.head
    g = 0
    while ins is not None and g < 40:
        g += 1
        try:
            txt = ins.dstr()
        except Exception:
            txt = "?"
        insns.append({"op": opn(ins.opcode),
                      "ea": hex(ins.ea) if ins.ea else None,
                      "dstr": str(txt)[:160]})
        ins = ins.next
    tailop = opn(b.tail.opcode) if b.tail is not None else None
    # 后继块号
    succ = []
    try:
        succ = [int(x) for x in b.succset]
    except Exception:
        pass
    details.append({"block": blk_no, "refs": refs, "insn_count": len(insns),
                    "tail_op": tailop, "succ": succ[:24], "insns": insns[:14]})
out["dispatchers"] = details

# 该函数里 mop_n(常数) 落在条件上的情况 —— 再确认无不透明谓词
nconst = 0
nsamples = []
for bi in range(m.qty):
    b = m.get_mblock(bi)
    ins = b.head
    g = 0
    while ins is not None and g < 20000:
        g += 1
        if int(ins.opcode) in _JUMPS and ins.l is not None:
            try:
                if int(ins.l.t) == hx.mop_n:
                    nconst += 1
                    if len(nsamples) < 5:
                        nsamples.append({"ea": hex(ins.ea), "op": opn(ins.opcode),
                                         "val": ins.l.nnn.value})
            except Exception:
                pass
        ins = ins.next
out["const_cond"] = {"count": nconst, "samples": nsamples}
db2.close()

io.open("tmp/disp24.json", "w", encoding="utf-8").write(json.dumps(out, indent=2, ensure_ascii=False))
print(json.dumps({k: v for k, v in out.items() if k != "dispatchers"}, indent=2, ensure_ascii=False)[:2200])
print("\n--- dispatchers ---")
for d in out["dispatchers"]:
    print("block %d refs=%d tail=%s succ=%s" % (d["block"], d["refs"], d["tail_op"], d["succ"][:8]))
    for i in d["insns"][:6]:
        print("    ", i["op"], i["dstr"][:120])
