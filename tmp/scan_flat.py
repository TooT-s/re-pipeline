# -*- coding: utf-8 -*-
"""对 libapp.so / libflutter.so 的大函数跑 deobf 判据, 找真正的扁平化/不透明谓词。

判据不是"看起来像", 而是可数的量:
  * dispatcher 集中度: 单个块被多少个跳转指向 (真扁平化器会造出支配全局的分发块)
  * 平均块指令数: 扁平化会把一个函数切成大量小块
  * 块数/函数字节数比
  * 条件跳转里落在常数上的比例
"""
import sys, os, io, json, shutil, tempfile, warnings, collections
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx, ida_domain, ida_funcs, ida_range, ida_name

_OPNAME = {}
for _n in dir(hx):
    if _n.startswith("m_") and isinstance(getattr(hx, _n, None), int):
        _OPNAME.setdefault(getattr(hx, _n), _n)
_JUMPS = tuple(sorted(
    getattr(hx, _n) for _n in dir(hx)
    if _n.startswith("m_j") and isinstance(getattr(hx, _n, None), int)))


def gen(f, mat):
    mr = hx.mba_ranges_t()
    mr.ranges.push_back(ida_range.range_t(f.start_ea, f.end_ea))
    return hx.gen_microcode(mr, None, None, 0, mat)


def isnum(m):
    try:
        return m is not None and int(m.t) == hx.mop_n
    except Exception:
        return False


def numval(m):
    try:
        return int(m.nnn.value)
    except Exception:
        return None


def analyze(f, level=hx.MMAT_PREOPTIMIZED):
    m = gen(f, level)
    if m is None:
        return None
    # 补建 CFG (PREOPTIMIZED 没有)
    try:
        m.build_graph()
    except Exception:
        pass
    nins = 0
    ncond = 0
    nconstcond = 0
    jtargets = collections.Counter()
    indeg = collections.Counter()
    for bi in range(m.qty):
        b = m.get_mblock(bi)
        try:
            for p in b.predset:
                indeg[int(p)] += 1
        except Exception:
            pass
        ins = b.head
        g = 0
        while ins is not None and g < 100000:
            g += 1
            nins += 1
            opc = int(ins.opcode)
            if opc in _JUMPS:
                ncond += 1
                if isnum(ins.l):
                    nconstcond += 1
            ins = ins.next
        t = b.tail
        if t is not None:
            try:
                if int(t.opcode) in _JUMPS or int(t.opcode) == hx.m_goto:
                    if t.d is not None and int(t.d.t) == hx.mop_b:
                        jtargets[int(t.d.b)] += 1
            except Exception:
                pass
    top = jtargets.most_common(1)
    return {
        "qty": m.qty,
        "insns": nins,
        "insns_per_block": round(nins / float(m.qty), 2) if m.qty else 0,
        "cond": ncond,
        "const_cond": nconstcond,
        "max_dispatch": top[0][1] if top else 0,
        "max_dispatch_block": top[0][0] if top else -1,
        "max_indeg": max(indeg.values()) if indeg else 0,
        "multi_pred_blocks": sum(1 for v in indeg.values() if v > 1),
    }


def run(rel, label, topn=12):
    src = os.path.abspath(rel)
    dst = os.path.join(tempfile.gettempdir(), "flat_" + label + ".so")
    shutil.copyfile(src, dst)
    db = ida_domain.Database.open(dst, save_on_close=False)
    funcs = []
    for f in db.functions.get_all():
        try:
            funcs.append((f.size(), f.start_ea))
        except Exception:
            pass
    funcs.sort(reverse=True)
    rows = []
    for sz, ea in funcs[:topn]:
        f = ida_funcs.get_func(ea)
        if f is None:
            continue
        try:
            r = analyze(f)
        except Exception as e:
            r = {"error": "%s: %s" % (type(e).__name__, str(e)[:90])}
        if r:
            r.update({"ea": hex(ea), "name": ida_name.get_name(ea), "size": sz})
            rows.append(r)
    db.close()
    return {"label": label, "func_total": len(funcs), "rows": rows}


res = []
for rel, label in ((r"17sui\raw\lib_arm64-v8a_libapp.so", "libapp"),
                   (r"17sui\raw\lib_arm64-v8a_libflutter.so", "libflutter")):
    try:
        res.append(run(rel, label))
    except Exception as e:
        res.append({"label": label, "error": "%s: %s" % (type(e).__name__, str(e)[:140])})

io.open("tmp/flat_scan.json", "w", encoding="utf-8").write(
    json.dumps(res, indent=2, ensure_ascii=False))
print("=== summary ===")
for blk in res:
    if blk.get("error"):
        print(blk["label"], "ERROR", blk["error"])
        continue
    print("\n##", blk["label"], "funcs=", blk["func_total"])
    print("%-34s %8s %6s %6s %8s %6s %6s %5s" %
          ("name", "size", "blk", "insn", "ins/blk", "cond", "cstc", "disp"))
    for r in blk["rows"]:
        if r.get("error"):
            print("  ", r["name"], r["error"])
            continue
        print("%-34s %8d %6d %6d %8.2f %6d %6d %5d" %
              (r["name"][:34], r["size"], r["qty"], r["insns"],
               r["insns_per_block"], r["cond"], r["const_cond"], r["max_dispatch"]))
