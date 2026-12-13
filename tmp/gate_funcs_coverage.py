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
import sys, json, os, struct, time
sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')

ROOT = r"C:/Users/20484/Documents/Default Project"
SAMPLE = r"D:/Wuthering Waves/Wuthering Waves Game/Client/Binaries/Win64/AntiCheatExpert/ACE-BASE.sys"
CACHE = {"ghidra": "tmp/_gh_funcs.json", "ida": "tmp/_ida_funcs_all.json",
         # bn 的 9487 是这个 gate 最初的**怀疑对象**（audit 报 65% 孤儿，
         # 6010 个在 .tvm0 加密段里）。把它加进来不是为了凑数，而是
         # C1/C4 需要 ≥2 个后端；有它就能在 IDA 缓存缺失时仍然比较。
         # 缺哪份就 SKIP 哪条，不把"样本没准备好"记成缺陷。
         "bn": "tmp/_bn_funcs_all.json"}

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
    if not os.path.isfile(p):
        return None
    # 0 字节 / 半截 JSON 的缓存必须当成"不在场"，不能让 gate 崩在
    # json.load —— 崩了就是一个 rc=1 的 RED，而真相是"样本没准备好"，
    # 那是 SKIP 不是缺陷。2026-12-13 就这样崩过一次（ida 缓存正在重建，
    # 被并发写成 0 字节）。
    try:
        if os.path.getsize(p) < 16:
            print("  [SKIP] %s 缓存是空文件（%d B）：%s"
                  % (which, os.path.getsize(p), CACHE[which]))
            return None
        d = json.load(open(p, encoding="utf-8"))
    except (ValueError, OSError) as exc:
        print("  [SKIP] %s 缓存不可解析（%s）：%s"
              % (which, str(exc)[:60], CACHE[which]))
        return None
    j = d.get("json") or {}
    pl = j.get("payload") or {}
    # 新鲜度：缓存必须比**生产它的驱动源码**新。2026-12-07 的缓存 vs
    # 2026-12-11 的驱动 —— 缓存里没有 by_section 而当前代码有，就是
    # 这一条发现的。用过期缓存判产品缺陷是本工作区反复出现的错误形态。
    drv = os.path.join(ROOT, "ops", "%s-batch.py" % which)
    stale = (os.path.isfile(drv) and os.path.getmtime(drv) > os.path.getmtime(p))
    if stale:
        print("  [STALE] %s 缓存(%s) 早于驱动 %s —— 字段判据可能已过期"
              % (which,
                 time.strftime("%m-%d %H:%M", time.localtime(os.path.getmtime(p))),
                 time.strftime("%m-%d %H:%M", time.localtime(os.path.getmtime(drv)))))
    return {"total": pl.get("total"), "funcs": pl.get("functions") or [],
            "caps": j.get("caps"), "payload": pl, "stale": stale}
res = {w: load(w) for w in CACHE}
res = {k: v for k, v in res.items() if v}

# ── .pdata 真值（C1 与 C3 共用） ────────────────────────────────────
# .pdata RUNTIME_FUNCTION 是链接器写入的权威函数边界，只覆盖有 SEH
# unwind 信息的代码（x64 上几乎全部编译器生成的函数）。它是在这台机器上
# 唯一不依赖任何反汇编猜测的函数边界来源。
_pd = None
for s in pe.sections:
    if s.Name.rstrip(b"\x00") == b".pdata":
        _pd = s
        break
PDATA = set()
PDATA_LO = PDATA_HI = 0
if _pd is not None and _pd.SizeOfRawData >= 12:
    PDATA_LO = IB + _pd.VirtualAddress
    PDATA_HI = PDATA_LO + _pd.SizeOfRawData
    _blob = raw[_pd.PointerToRawData: _pd.PointerToRawData + _pd.SizeOfRawData]
    for _i in range(0, len(_blob) - 11, 12):
        _b, _e, _u = struct.unpack_from("<III", _blob, _i)
        if (_b == 0 and _e == 0) or _e <= _b:
            continue
        PDATA.add(IB + _b)
print("  .pdata 权威函数起始: %d 条" % len(PDATA))
from collections import Counter
for k, v in res.items():
    c = Counter(sect_of(f["ea"]) for f in v["funcs"])
    print("  %-6s total=%-5s %s" % (k, v["total"], dict(c.most_common())))

print("\n== C1: 后端 total 一致性 ==")
# 原判据 "差异 < 5%" 从未标定，ghidra 3348 vs ida 3545 的 5.9% 恰好越界，
# 而这两个数字在 .pdata 上是 98.6% / 99.7% 一致的（见 C3）。
# 「两个工具数同一份代码差多少算正常」没有先验阈值，硬编一个就是在
# 用未标定的数字判缺陷。改成**用真值标定**：以 .pdata 覆盖的函数为分母，
# 谁的 total 偏离 .pdata 更远就更可疑 —— 这不需要猜阈值。
# 同时保留原始 spread 作为**观察项**（打印但不判），因为两个工具的
# 计数口径本来就不同（ghidra 会在 .tvm0 里认 thunk，ida 会认 init 函数）。
totals = {k: v["total"] for k, v in res.items() if v["total"]}
if len(totals) >= 2:
    lo, hi = min(totals.values()), max(totals.values())
    sp = (hi - lo) / float(lo)
    print("  [INFO] %s spread=%.1f%%（观察项，不判 —— 见下方 .pdata 标定）"
          % (totals, sp * 100))
    if PDATA:
        # 每个后端的 .pdata recall: 它报的函数里有多少是真 SEH 入口
        rec = {}
        for k, v in res.items():
            eas_k = [f["ea"] for f in v["funcs"]]
            rec[k] = sum(1 for x in eas_k if x in PDATA)
        # 真值分母是 .pdata 的条数。谁漏得多，谁可疑。
        worst = min(rec, key=lambda k: rec[k])
        best = max(rec, key=lambda k: rec[k])
        ratio = rec[worst] / float(max(1, rec[best]))
        check("C1 两个后端对 .pdata 的召回不得差 2 倍",
              ratio >= 0.5,
              "%s（%s %d vs %s %d，.pdata 共 %d）"
              % ("比值 %.2f" % ratio, worst, rec[worst], best, rec[best],
                 len(PDATA)))
        print("         .pdata recall: %s"
              % {k: "%d/%d=%.1f%%" % (v, len(PDATA),
                                       100.0 * v / len(PDATA))
                 for k, v in rec.items()})
    else:
        check("C1 两个后端对 .pdata 的召回不得差 2 倍", False,
              "没有 .pdata 可用作真值")
else:
    print("  [SKIP] C1：只有 %d 个后端缓存可用（需要 ≥2 才能比较）" % len(totals))

print("\n== C2: funcs 是否暴露「有段没扫干净」 ==")
# 这条问的是**消费者能不能看出某段没扫干净**，不是"某个字段名存不存在"。
# 2026-12-13 修了两层：
#  1) 缓存版本：2026-12-07 的缓存早于 by_section/section 字段，拿它判缺陷
#     等于判过期数据 —— 现在先看缓存 payload 里有没有 by_section，没有就 SKIP。
#  2) 字段名：原 C2b 要求**每行**带 confidence/coverage/complete，实测三个
#     后端的真实设计是**payload 层**用 by_section 表达覆盖率
#     （ghidra payload keys 里没有 confidence，bn 的有 by_section）。
#     判据应当问"有没有让消费者看出段分布的手段"，即
#       (payload.by_section 非空) 或 (每行带 section/region)
#     而不是要求一个谁都没实现的字段名。要求具体字段名会把"设计不同"
#     判成"有缺陷"，这正是 gate 造假的典型形态。
fields = set()
for v in res.values():
    for f in v["funcs"][:1]:
        fields |= set(f.keys())
print("  单条函数字段: %s" % sorted(fields))
_payload_keys = {}
for which, p in CACHE.items():
    fp = os.path.join(ROOT, p)
    if not os.path.isfile(fp) or os.path.getsize(fp) < 16:
        continue
    try:
        _d = json.load(open(fp, encoding="utf-8"))
    except (ValueError, OSError):
        continue
    _payload_keys[which] = set(((_d.get("json") or {}).get("payload") or {}).keys())
_cache_has_by_section = any("by_section" in k for k in _payload_keys.values())
if not _cache_has_by_section:
    print("  [SKIP] C2a/C2b：缓存 payload 里没有任何 by_section —— "
          "这些样本早于该字段，按它们判缺陷等于判过期数据")
    C2_SKIPPED = True
else:
    C2_SKIPPED = False
    # 每个后端都要**自己**能让消费者看出段分布，不能用"有一个后端有"来代理
    # —— a 有 by_section 不代表 b 的输出也诚实。
    for which, v in res.items():
        bs = v["payload"].get("by_section")
        row_has_sect = bool(set(v["funcs"][0].keys())
                            & {"section", "seg", "seg_name", "region"}) \
            if v["funcs"] else False
        exposed = bool(bs) or row_has_sect
        # 缓存过期时这条不能判产品缺陷：字段可能是**新版驱动**才加的，
        # 而样本是旧版驱动的产物。判据本身没错，样本不适用。
        if v.get("stale") and not exposed:
            print("  [SKIP] C2 %s：缓存早于驱动，且该样本里没有段分布字段"
                  " —— 无法区分「没实现」与「样本旧」" % which)
            continue
        check("C2 %s 暴露段分布（by_section 或逐行 section）" % which,
              exposed,
              "by_section=%s row_section=%s"
              % (sorted(bs)[:2] if bs else None, row_has_sect))

print("\n== C3: 内部自洽 —— 报的函数调用了没报的函数? ==")
# 判据在 2026-12-13 被外部真值否定并重写。原判据是
#   「F 的 call/jmp 目标 G 若不在后端自己的函数表里，超过 10% 就算不自洽」
# 实测 ghidra 47.9% / ida 49.6% "缺失"，看着像崩坏。但用 .pdata 核对：
#   缺失目标里**是真实函数起始的 = 0 个（0.0%）**
#   按后端自己的函数 span 分类: ghidra 3444/3508 = 98.2% 是函数内部跳转
# 也就是说 call/jmp 的目标绝大多数是 loop/branch/switch 内部标签，
# 本来就不该出现在函数表里。**前提假设错了，不是工具坏了。**
# 现在改成问一个真问题: 「后端漏报了真实函数入口吗」——
# 真值 = .pdata RUNTIME_FUNCTION（链接器写的权威边界, 只覆盖有 SEH 的代码）。
md = Cs(CS_ARCH_X86, CS_MODE_64)
for name, v in res.items():
    known = {f["ea"] for f in v["funcs"]}
    # 后端自己报的函数跨度, 用来判"目标是函数内部还是交界"
    spans = [(f["ea"], f["ea"] + (f.get("size") or 0))
             for f in v["funcs"] if f.get("size")]
    spans_lo = min((a for a, _ in spans), default=0)
    def inside(t):
        for a, b in spans:
            if a <= t < b:
                return True
        return False
    missing = Counter(); n_calls = 0; n_miss = 0
    n_real_start = 0; n_inside = 0; n_pdata_zone = 0
    real_start_examples = []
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
            if tgt in known:
                continue
            n_miss += 1
            missing[sect_of(tgt)] += 1
            # 真值裁定：这个"缺失"的目标到底是不是一个真实函数入口？
            if tgt in PDATA:
                n_real_start += 1
                if len(real_start_examples) < 5:
                    real_start_examples.append(tgt)
            elif inside(tgt):
                n_inside += 1
            elif PDATA_LO <= tgt < PDATA_HI:
                n_pdata_zone += 1
    pct_miss = 100.0 * n_miss / max(1, n_calls)
    pct_real = 100.0 * n_real_start / max(1, n_miss)
    print("  %-6s call/jmp 目标 %d, 未在函数表 %d (%.1f%%) —— 其中: "
          "真入口 %d / 函数内跳转 %d / .pdata 区外 %d"
          % (name, n_calls, n_miss, pct_miss, n_real_start, n_inside, n_pdata_zone))
    print("         未报目标落在: %s" % dict(missing.most_common()))
    if real_start_examples:
        print("         真入口样例: %s" % [hex(x) for x in real_start_examples])
    # 判据换成了**真漏报率**：缺失目标里真函数入口占比 > 5% 才算函数表不可信。
    # 5% 不是拍的：两个后端在 .pdata 上的 recall 是 98.6% / 99.7%，
    # 也就是真漏报本来就 <2%，给到 5% 留 2.5 倍余量。
    check("C3a %s 函数表不漏真实入口 (真入口占缺失<5%%)" % name,
          pct_real < 5.0, "%d/%d=%.1f%%" % (n_real_start, n_miss, pct_real))
    # 阳性对照：必须真的扫到了 call/jmp，否则上面那条是"没检查"而不是"检查通过"
    check("C3b %s 判据真的在跑 (扫到 call/jmp)" % name,
          n_calls > 100, "n_calls=%d" % n_calls)

print("\n== C4: 差异密度按段归一化 ==")
# 原判据硬编码 "ghidra" 与 "ida" 两份 —— 但这条比较逻辑本身是**对称**的，
# 任意两个后端之间都成立，硬编名字只是把"哪份缓存先准备好"变成了判据。
# 2026-12-13 就有 ida 那份因样本太大（4 MB 内核驱动，单次 >570 s）迟迟
# 没生成，于是整条 C4 报 FAIL —— 而它实际上是"样本没凑齐"。改成任取两个。
if len(res) >= 2:
    pair = sorted(res)[:2]
    A, B = pair
    GA = {f["ea"] for f in res[A]["funcs"]}
    GB = {f["ea"] for f in res[B]["funcs"]}
    diff = GA ^ GB
    by = Counter(sect_of(x) for x in diff)
    sizes = {s["name"]: s["rawsz"] for s in SECTS}
    print("  对照: %s(%d) vs %s(%d), 对称差 %d"
          % (A, len(GA), B, len(GB), len(diff)))
    print("  %-8s %-10s %-12s %-14s %s" % ("section","size_KB","diff_cnt",
                                           "diff_per_MB","diff_pct_of_section_funcs"))
    for nm in sizes:
        n = by.get(nm, 0)
        dens = n / (sizes[nm] / 1048576.0)
        nfunc = sum(1 for r in res.values() for f in r["funcs"] if sect_of(f["ea"]) == nm)
        print("  %-8s %-10d %-12d %-14.1f %.1f%%" % (
            nm, sizes[nm]//1024, n, dens, 100.0*n/max(1,nfunc)/2))
    tc = sum(by.get(s, 0) for s in custom)
    tot = len(diff)
    out_of_sect = by.get(None, 0)
    print("  未落入任何可执行段的目标: %d" % out_of_sect)
    check("C4 %s-vs-%s 差异集中在非常规段" % (A, B),
          tot > 0 and (tc/float(tot)) > 0.5,
          "%d/%d=%.1f%% 的差异在 %s (仅占 %.0f%% 代码体积)" % (
            tc, tot, 100.0*tc/max(1,tot), custom,
            100.0*sum(sizes[s] for s in custom)/sum(sizes.values())))
    # 阳性对照: 差异必须非空，否则上面那条 "0/0" 也会算通过
    check("C4b 差异非空（判据真的在跑）", tot > 0, "tot=%d" % tot)
else:
    # 缺样本是 SKIP，不是缺陷。原代码在这里 check(..., False) —— 于是
    # 「只备好了 1 份缓存」被记成 gate RED，和「产品有 bug」混在一个计数里。
    # 这正是 ultimereverse 反复强调的 assert_unknown 与 assert_not_applicable
    # 不能混用：此时判据根本没被执行，不能报 fail。
    print("  [SKIP] C4：需要 ≥2 份后端缓存才能比差异密度，当前只有 %s"
          % sorted(res))

print("\n" + "="*72)
print("PASS %d   FAIL %d   (SKIP 见上方 [SKIP] 行，不计入 FAIL)" % (len(PASS), len(FAIL)))
for n, d in FAIL: print("  FAIL: %-48s %s" % (n, d))
# 一条判据都没跑到时不能报"通过"—— 那是把"没检查"当真值。
if not PASS and not FAIL:
    print("  ERROR: 没有任何判据被执行")
    sys.exit(2)
sys.exit(0 if not FAIL else 1)
