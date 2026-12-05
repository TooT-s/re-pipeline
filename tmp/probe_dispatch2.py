# -*- coding: utf-8 -*-
"""修正后的分发器判据:
不再猜"块尾操作码是不是跳转", 而是直接看 CFG 形状:
  分发器 = 入度高的块 AND 它的前驱来自互不相邻的远距离块
真正的扁平化分发器还有第二个特征: 前驱块的 tail 是 m_jtbl / m_goto 且源地址跨度大。
对照基线: 普通 if-else 汇合点入度通常是 2, 且前驱地址相邻。

同时验证 8 个 30308 函数到底差在哪(是否只差重定位)。
"""
import sys, os, io, json, shutil, tempfile, warnings, hashlib, collections
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx, ida_domain, ida_funcs, ida_range, ida_name, ida_bytes

out = {}


def load(rel, tag):
    dst = os.path.join(tempfile.gettempdir(), tag)
    shutil.copyfile(os.path.abspath(rel), dst)
    return ida_domain.Database.open(dst, save_on_close=False)


def mba_of(f, mat=hx.MMAT_PREOPTIMIZED):
    mr = hx.mba_ranges_t()
    mr.ranges.push_back(ida_range.range_t(f.start_ea, f.end_ea))
    m = hx.gen_microcode(mr, None, None, 0, mat)
    if m is not None:
        try:
            m.build_graph()
        except Exception:
            pass
    return m


def dispatch_profile(m, f):
    """入度>2 的块, 并检查其前驱的地址跨度"""
    rows = []
    for bi in range(m.qty):
        b = m.get_mblock(bi)
        try:
            preds = [int(x) for x in b.predset]
        except Exception:
            continue
        if len(preds) < 3:
            continue
        # 前驱块的真实地址
        addrs = []
        for p in preds[:40]:
            pb = m.get_mblock(p)
            for a in (getattr(pb, "start", 0), getattr(pb, "end", 0)):
                try:
                    if a and a < 0xFFFFFFFFFFFF:
                        addrs.append(int(a))
                except Exception:
                    pass
        span = (max(addrs) - min(addrs)) if len(addrs) >= 2 else 0
        rows.append({"block": bi, "indeg": len(preds), "addr_span": span,
                     "n_addrs": len(addrs)})
    rows.sort(key=lambda r: (-r["indeg"], -r["addr_span"]))
    return rows[:10]


# ── A) libflutter sub_6C3CC8: 修正判据 ──
db = load(r"17sui\raw\lib_arm64-v8a_libflutter.so", "d2.so")
f = ida_funcs.get_func(0x6C3CC8)
m = mba_of(f)
out["flutter_6C3CC8"] = {
    "qty": m.qty, "func_span": f.end_ea - f.start_ea,
    "dispatch_profile": dispatch_profile(m, f),
}
db.close()

# ── B) 8 个 30308 函数差在哪 ──
db2 = load(r"17sui\raw\lib_arm64-v8a_libapp.so", "d3.so")
eas = [0x838F7C, 0x8405E0, 0x847C44, 0x84F2A8, 0x85690C, 0x85DF70, 0x8655D4, 0x86CC38]
blobs = []
for ea in eas:
    blobs.append(ida_bytes.get_bytes(ea, 30308))
diffstat = []
base = blobs[0]
for i, b in enumerate(blobs):
    if b is None:
        diffstat.append({"idx": i, "error": "no bytes"})
        continue
    ndiff = sum(1 for x, y in zip(base, b) if x != y)
    # 差异位置聚集度: 前 100 个差异字节的偏移
    offs = [j for j, (x, y) in enumerate(zip(base, b)) if x != y][:40]
    diffstat.append({"idx": i, "ea": hex(eas[i]), "diff_bytes": ndiff,
                     "first_offsets": offs[:20]})
out["dup8_diff"] = diffstat
# 前 64 字节 hex 对照
out["dup8_head"] = {"ea_%x" % eas[i]: blobs[i][:32].hex() if blobs[i] else None
                    for i in range(len(eas))}

# ── C) 对 libapp 里重复函数不同 offset 位置跑 deobf 判据 (看是否同一逻辑) ──
f = ida_funcs.get_func(0x86CC38)
m = mba_of(f)
out["libapp_86CC38"] = {"qty": m.qty, "dispatch_profile": dispatch_profile(m, f)}
db2.close()

io.open("tmp/dispatch2.json", "w", encoding="utf-8").write(json.dumps(out, indent=2, ensure_ascii=False))
print(json.dumps(out, indent=2, ensure_ascii=False)[:3500])
