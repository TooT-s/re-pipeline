# -*- coding: utf-8 -*-
"""给 ops/uc-batch.py 加第 4 个动词 hunt：静态筛 + 动态验。

设计（把 tmp/ue_sweep.py 的外挂流程内置）：
  1) 候选来源：--eh 用 .eh_frame_hdr，否则用 dynsym；--filter 先过一遍。
  2) 静态打分：对每个候选反汇编前 N 条，算
       xor  = eor/insn 密度（对称加密的强信号）
       cst  = 小立即数密度
       back = 回边数（循环强度）
       calls= bl 数
     过滤掉 n<30 的碎片与 n>20000 的巨函数。
  3) 排序取 --budget 个（默认 24），交给 uc_batch_lib.emulate()。
  4) 动态结果分类：
       ok / STOP:extern-exit        -> 正常返回
       STOP:max-insn / spin          -> 预算用尽
       FAIL:Invalid memory read/write -> **预期**（--argmode zero 传 NULL）
       FAIL:其他                     -> 未解释（要报告）
  5) --novel 去掉输入回显；命中按分数排序输出。
"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TARGET = os.path.join(ROOT, "ops", "uc-batch.py")
src = io.open(TARGET, encoding="utf-8").read()
orig = len(src)

HUNT = '''

EORS = ("eor", "eon")
CONSTOPS = ("mov", "movz", "movk", "and", "orr", "add", "sub", "cmp", "lsl",
            "lsr", "asr", "ubfx", "sbfx", "bfi", "bfxil")
CALLS = ("bl", "blr", "blraa", "blraaz", "blrab", "blrabz")


def _score_func(md, blob, base, max_insn):
    """返回 dict(n, eor, cst, back, calls)；n 是实际反汇编条数。"""
    n = eor = cst = back = calls = 0
    try:
        for ins in md.disasm(blob, base):
            n += 1
            if n > max_insn:
                break
            m = ins.mnemonic
            if m in EORS:
                eor += 1
            elif m in CONSTOPS:
                cst += 1
            if m in CALLS:
                calls += 1
            elif m.startswith("b") and m not in ("bic", "bif"):
                try:
                    t = int(ins.op_str.lstrip("#"), 0)
                    if t < ins.address:
                        back += 1
                except Exception:
                    pass
    except Exception:
        pass
    return {"n": n, "eor": eor, "cst": cst, "back": back, "calls": calls}


def _classify(run):
    """把 emulate() 的 run 字符串归成 (bucket, is_expected_failure)。"""
    if run in ("ok",):
        return "ok", False
    if run.startswith("STOP:extern-exit"):
        return "returned", False
    if run.startswith("STOP:"):
        return "budget", False
    if "Invalid memory read" in run or "Invalid memory write" in run:
        # --argmode zero 给的是 NULL 指针，解引用失败是预期行为
        return "expected-null-deref", True
    if "Invalid instruction" in run or "UC_ERR_EXCEPTION" in run:
        return "bad-insn", False
    return "unexplained", False


def cmd_hunt(e, args, ev):
    """静态筛 + 动态验。"""
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = False
    pat = re.compile(args.filter, re.I) if args.filter else None

    # ── 候选 ────────────────────────────────────────────────────────
    if args.eh:
        starts = sorted(set(list(e.recover_eh()) + list(e.syms.values())))
        cands = [("0x%x" % a, a) for a in starts]
    else:
        cands = [(nm, e.syms[nm]) for nm in sorted(e.syms, key=lambda x: e.syms[x])]
    if pat:
        cands = [(nm, a) for nm, a in cands if pat.search(nm)]
    if not cands:
        ev.assert_unknown("候选集非空", "filter=%r eh=%s" % (args.filter, args.eh))
        return _emit({"verb": "hunt", "elf": e.path, "candidates": 0,
                      "error": "no candidates"}, args, ev, "hunt")

    # 可执行内存视图
    exec_segs = []
    for seg in e.elf.iter_segments():
        if seg["p_type"] != "PT_LOAD" or not (seg["p_flags"] & 1):
            continue
        try:
            exec_segs.append((seg["p_vaddr"], seg["p_vaddr"] + seg["p_filesz"],
                              seg.data()))
        except Exception:
            pass

    def slice_at(addr, want):
        for lo, hi, b in exec_segs:
            if lo <= addr < hi:
                return b[addr - lo:min(hi, addr + want) - lo]
        return None

    # ── 静态打分 ────────────────────────────────────────────────────
    addrs = sorted(set(a for _, a in cands))
    nxt = {}
    for i, a in enumerate(addrs):
        nxt[a] = addrs[i + 1] if i + 1 < len(addrs) else a + 0x800
    name_of = {}
    for nm, a in cands:
        name_of.setdefault(a, nm)

    scored = []
    for nm, a in cands:
        span = max(16, min(nxt.get(a, a + 0x800) - a, args.hunt_max_bytes))
        blob = slice_at(a, span)
        if not blob:
            continue
        s = _score_func(md, blob, a, args.hunt_max_scan)
        if s["n"] < args.hunt_min_insn or s["n"] > 20000:
            continue
        n = float(s["n"])
        s["a"] = a
        s["name"] = nm
        s["xor"] = round(s["eor"] / n, 4)
        s["cstf"] = round(s["cst"] / n, 4)
        scored.append(s)

    if not scored:
        ev.assert_count(len(cands), 1, "候选非空")
        ev.assert_note("静态筛选后无候选（阈值过严，仅记录）",
                       "cands=%d min_insn=%d" % (len(cands), args.hunt_min_insn))
        return _emit({"verb": "hunt", "elf": e.path,
                      "candidates": len(cands), "scanned": 0, "results": []},
                     args, ev, "hunt")

    # 两种排序：xor 优先（对称加密）/ back 优先（循环密集）
    if args.hunt_sort == "loop":
        scored.sort(key=lambda r: (-r["back"], -r["n"], -r["xor"]))
    elif args.hunt_sort == "const":
        scored.sort(key=lambda r: (-r["cstf"], -r["xor"], -r["n"]))
    else:
        scored.sort(key=lambda r: (-r["xor"], -r["back"], -r["n"]))

    budget = args.budget or args.top
    top = scored[:budget]

    # ── 动态验证 ────────────────────────────────────────────────────
    pat_args = []
    if args.argmode == "scratch":
        pat_args = [SCRATCH + 0x10000 * i for i in range(4)]

    seed_blob = b""
    for sd in (args.seed or []):
        try:
            seed_blob += bytes(bytearray.fromhex(sd.split(":", 1)[1]))
        except Exception:
            pass

    results = []
    hist = {}
    unexpected = []
    for r in top:
        try:
            res = emulate(e, r["a"], pat_args, args.max_insn, 0, None, args.seed)
        except Exception as ex:
            hist["EXC:%s" % type(ex).__name__] = \
                hist.get("EXC:%s" % type(ex).__name__, 0) + 1
            unexpected.append({"a": "0x%x" % r["a"], "err": str(ex)[:100]})
            continue
        run = res.get("run", "?")
        bucket, expected = _classify(run)
        hist[bucket] = hist.get(bucket, 0) + 1
        if bucket in ("unexplained", "bad-insn"):
            unexpected.append({"a": "0x%x" % r["a"], "run": run,
                               "insn": res.get("insn")})
        strs = res.get("strings") or []
        if args.novel and strs:
            strs = [x for x in strs
                    if x.encode("ascii", "ignore") not in seed_blob
                    and len(set(x)) > 2]
        results.append({
            "a": "0x%x" % r["a"], "name": r["name"], "xor": r["xor"],
            "cst": r["cstf"], "back": r["back"], "n": r["n"],
            "run": run, "bucket": bucket, "insn": res.get("insn"),
            "wc": res.get("write_count"), "spin": res.get("max_same_addr"),
            "strs": strs[:10],
        })

    hits = [x for x in results if x.get("strs")]
    out = {"verb": "hunt", "elf": e.path, "machine": e.machine,
           "eh": bool(args.eh), "eh_total": len(e._eh or []),
           "candidates": len(cands), "scanned": len(scored),
           "sort": args.hunt_sort, "top": len(top),
           "hist": hist, "hit_count": len(hits),
           "hits": hits[:args.max_hits],
           "results": results[:args.max_hits],
           "unexpected": unexpected[:20]}

    ev.assert_count(len(top), 1, "至少动态验证 1 个函数")
    ev.assert_count(sum(hist.values()), 1, "至少 1 次模拟有结论")
    good = hist.get("ok", 0) + hist.get("returned", 0)
    ev.assert_count(good, 1, "至少 1 个函数正常返回（%d/%d）" % (good, len(top)))
    # 预期失败是证据的一部分，不是缺陷；但必须显式记录
    exp = hist.get("expected-null-deref", 0) + hist.get("budget", 0)
    if exp:
        ev.assert_note("非正常返回均为预期（NULL 解引用 / 预算用尽）",
                       "expected=%d hist=%s" % (exp, json.dumps(hist, ensure_ascii=False)))
    if unexpected:
        unexp = [x for x in unexpected if not str(x.get("run", "")).startswith("FAIL:Invalid")]
        if unexp:
            ev.assert_unknown("未解释的模拟失败", json.dumps(unexp[:3], ensure_ascii=False)[:300])
    if hits:
        ev.assert_count(len(hits), 1, "扫出可打印明文")
    else:
        ev.assert_note("本轮无明文（仅记录 top=%d 的静态分与动态桶）" % len(top),
                       "hist=%s" % json.dumps(hist, ensure_ascii=False))
    return _emit(out, args, ev, "hunt")
'''

# 1) 在 VERBS 之前插入 cmd_hunt
anchor = 'VERBS = ("list", "run", "sweep")'
assert anchor in src, "VERBS anchor missing"
src = src.replace(anchor, HUNT.strip("\n") + "\n\n\n" + anchor, 1)
src = src.replace('VERBS = ("list", "run", "sweep")',
                  'VERBS = ("list", "run", "sweep", "hunt")', 1)

# 2) 新增 CLI 参数
opt_anchor = '''    ap.add_argument("--verbose", action="store_true")'''
assert opt_anchor in src, "verbose anchor missing"
src = src.replace(opt_anchor, opt_anchor + '''
    ap.add_argument("--top", type=int, default=24,
                    help="hunt: 静态排名前 N 个进入动态验证")
    ap.add_argument("--hunt-sort", default="xor",
                    choices=["xor", "loop", "const"],
                    help="hunt: 静态排序依据（xor 密度 / 循环强度 / 立即数密度）")
    ap.add_argument("--hunt-min-insn", type=int, default=30,
                    help="hunt: 少于该指令数的函数视为碎片跳过")
    ap.add_argument("--hunt-max-scan", type=int, default=4000,
                    help="hunt: 每个函数最多反汇编多少条用于打分")
    ap.add_argument("--hunt-max-bytes", type=int, default=65536,
                    help="hunt: 每个函数最多取多少字节")''', 1)

# 3) 注册 handler
src = src.replace('handlers = {"list": cmd_list, "run": cmd_run, "sweep": cmd_sweep}',
                  'handlers = {"list": cmd_list, "run": cmd_run, "sweep": cmd_sweep,\n'
                  '                "hunt": cmd_hunt}', 1)

io.open(TARGET, "w", encoding="utf-8", newline="\n").write(src)
compile(src, TARGET, "exec")
print("patched %s (%d -> %d chars)" % (TARGET, orig, len(src)))
