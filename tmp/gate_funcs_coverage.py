"""gate: funcs 的 total 对「自定义可执行段」是否诚实 / 函数表是否内部自洽

2026-12-07 在 ACE-BASE.sys (腾讯 ACE 反作弊内核驱动) 上发现。
该 PE 有 3 MB 的 .tvm0 段 —— TVM = Tencent Virtual Machine, 代码保护/虚拟化段。

已知事实（不依赖任何推断）:
    ghidra total=3348  段分布 .text 3033 / .tvm0 279 / PAGE 34 / INIT 2
    ida    total=3545  段分布 .text 3092 / .tvm0 417 / PAGE 34 / INIT 2
    两者都报 truncated=False, 差异 5.9%
    only_ghidra=50 (43 在 .tvm0) / only_ida=247 (181 在 .tvm0) / 交集 3298

判据:
  C1 后端 total 一致性 —— 「确定的总数」若互相矛盾就不是确定
  C2 funcs 是否让消费者看得出有段没扫干净（段归属 / confidence）
  C3 **内部自洽**: 后端报的函数 F 直接调用的目标 G, 是否也在它自己的函数表里。
    这条不需要另一个后端 —— 它测的是「你报的函数调用了你没报的函数」。
  C4 差异密度按段归一化（不是看绝对数占比 —— .tvm0 只有 3 MB 却占 75% 的差异）

C3 的 ground truth 用 capstone 线性反汇编每个已知函数体，只收对齐到指令边界的
call/jmp 目标。**不要逐字节扫 e8/e9** —— 4.3 MB 可执行数据里随机字节撞上 0xE8
的概率约 1/256, 会造出上万条假目标（第一版 gate 就是这样错的）。
"""
import sys, json, os
sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')

ROOT = r"C:/Users/20484/Documents/Default Project"
SAMPLE = r"D:/Wuthering Waves/Wuthering Waves Game/Client/Binaries/Win64/AntiCheatExpert/ACE-BASE.sys"
CACHE = {"ghidra": "tmp/_gh_funcs.json", "ida": "tmp/_ida_funcs_all.json"}

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

PASS, FAIL = [], []
def check(name, cond, detail=""):
    (PASS if cond else FAIL).append((name, detail))
    print("  [%s] %-50s %s" % ("PASS" if cond else "FAIL", name, detail))

pe = pefile.PE(SAMPLE, fast_load=True)
IB  = pe.OPTIONAL_HEADER.ImageBase
img = pe.OPTIONAL_HEADER.SizeOfImage
raw = open(SAMPLE, "rb").read()

SECTS = []
for s in pe.sections:
    if not (s.Characteristics & 0x20000000):   # 只要可执行段
        continue
    SECTS.append({"name": s.Name.rstrip(b"\x00").decode(),
                  "lo": IB + s.VirtualAddress,
                  "hi": IB + s.VirtualAddress + s.SizeOfRawData,
                  "rawptr": s.PointerToRawData, "rawsz": s.SizeOfRawData})
def sect_of(va):
    for s in SECTS:
        if s["lo"] <= va < s["hi"]: return s["name"]
    return None
def va2bytes(va, n):
    for s in SECTS:
        if s["lo"] <= va < s["hi"]:
            off = s["rawptr"] + (va - s["lo"])
            return raw[off:off+n]
    return b""

STD = {".text", "PAGE", "INIT"}
custom = [s["name"] for s in SECTS if s["name"] not in STD]

print("\n== PE 事实 (pefile) ==")
print("  ImageBase 0x%x  SizeOfImage 0x%x" % (IB, img))
print("  可执行段: %s" % [(s["name"], "%d KB" % (s["rawsz"]//1024)) for s in SECTS])
print("  非常规执行段: %s" % custom)

def load(which):
    p = os.path.join(ROOT, CACHE[which])
    if not os.path.isfile(p): return None
    d = json.load(open(p, encoding="utf-8")); j = d.get("json") or {}
    pl = j.get("payload") or {}
    return {"total": pl.get("total"), "funcs": pl.get("functions") or [],
            "caps": j.get("caps")}
res = {w: load(w) for w in CACHE}
res = {k: v for k, v in res.items() if v}
from collections import Counter
for k, v in res.items():
    c = Counter(sect_of(f["ea"]) for f in v["funcs"])
    print("  %-6s total=%-5s %s" % (k, v["total"], dict(c.most_common())))

print("\n== C1: 后端 total 一致性 ==")
totals = {k: v["total"] for k, v in res.items() if v["total"]}
if len(totals) >= 2:
    lo, hi = min(totals.values()), max(totals.values())
    sp = (hi - lo) / float(lo)
    check("C1 total 差异 < 5%", sp < 0.05, "%s spread=%.1f%%" % (totals, sp*100))
else:
    check("C1 total 差异 < 5%", False, "后端不足")

print("\n== C2: funcs 是否暴露「有段没扫干净」 ==")
fields = set()
for v in res.values():
    for f in v["funcs"][:1]: fields |= set(f.keys())
print("  单条函数字段: %s" % sorted(fields))
check("C2a 输出带段归属", bool(fields & {"section","seg","seg_name","region"}), "")
check("C2b 输出带 confidence/coverage 字段",
      bool(fields & {"confidence","coverage","complete"}), "")

print("\n== C3: 内部自洽 —— 报的函数调用了没报的函数? ==")
md = Cs(CS_ARCH_X86, CS_MODE_64)
for name, v in res.items():
    known = {f["ea"] for f in v["funcs"]}
    missing = Counter(); n_calls = 0; n_miss = 0
    for f in v["funcs"]:
        ea, sz = f["ea"], f.get("size") or 0
        if not sz or sz > 200000: continue
        blob = va2bytes(ea, sz)
        if not blob: continue
        for ins in md.disasm(blob, ea):
            if ins.mnemonic not in ("call", "jmp"): continue
            op = ins.op_str
            if not op.startswith("0x"): continue
            try: tgt = int(op, 16)
            except ValueError: continue
            if not (IB <= tgt < IB + img): continue
            if sect_of(tgt) is None: continue
            n_calls += 1
            if tgt not in known:
                n_miss += 1
                missing[sect_of(tgt)] += 1
    pct = 100.0 * n_miss / max(1, n_calls)
    print("  %-6s 函数体内 call/jmp 目标 %d 个, 其中未在自己的函数表里 %d (%.1f%%)"
          % (name, n_calls, n_miss, pct))
    print("         未报目标落在: %s" % dict(missing.most_common()))
    # 阈值: 内部不自洽超过 10% 就说明函数表不可信
    check("C3 %s 函数表内部自洽 (缺失<10%%)" % name, pct < 10.0, "%.1f%% 缺失" % pct)

print("\n== C4: 差异密度按段归一化 ==")
if "ghidra" in res and "ida" in res:
    G = {f["ea"] for f in res["ghidra"]["funcs"]}
    I = {f["ea"] for f in res["ida"]["funcs"]}
    diff = G ^ I
    by = Counter(sect_of(x) for x in diff)
    sizes = {s["name"]: s["rawsz"] for s in SECTS}
    print("  %-8s %-10s %-12s %-14s %s" % ("section","size_KB","diff_cnt","diff_per_MB","diff_pct_of_section_funcs"))
    for nm in sizes:
        n = by.get(nm, 0)
        dens = n / (sizes[nm] / 1048576.0)
        nfunc = sum(1 for r in res.values() for f in r["funcs"] if sect_of(f["ea"]) == nm)
        print("  %-8s %-10d %-12d %-14.1f %.1f%%" % (
            nm, sizes[nm]//1024, n, dens, 100.0*n/max(1,nfunc)/2))
    tc = sum(by.get(s, 0) for s in custom)
    tot = len(diff)
    check("C4 差异在非常规段密度更高", tc > 0 and (tc/float(max(1,tot))) > 0.5,
          "%d/%d=%.1f%% 的差异在 %s (仅占 %.0f%% 代码体积)" % (
            tc, tot, 100.0*tc/max(1,tot), custom,
            100.0*sum(sizes[s] for s in custom)/sum(sizes.values())))
else:
    check("C4 差异密度", False, "需要两份缓存")

print("\n" + "="*72)
print("PASS %d   FAIL %d" % (len(PASS), len(FAIL)))
for n, d in FAIL: print("  FAIL: %-48s %s" % (n, d))
sys.exit(0 if not FAIL else 1)
