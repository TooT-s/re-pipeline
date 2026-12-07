# -*- coding: utf-8 -*-
"""unicorn arm64 批量模拟器（CLI）。核心实现在 ops/uc_batch_lib.py。"""
import argparse
import io
import json
import os
import re
import sys
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recli import (  # noqa: E402
    Evidence, require_input, EXIT_USAGE, AUTHORITY_ARTIFACT, UsageParser)
from uc_batch_lib import (  # noqa: E402
    Elf, emulate, printable_runs, fmt_addr, align_down, align_up,
    SCRATCH, STACK_BASE, STACK_SIZE, PAGE, Cs, ELFFile,
    CS_ARCH_ARM64, CS_MODE_ARM, sturb_scan, _sturb_score)


def _ensure_parent(path):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)


def _emit(res, args, ev, verb):
    """按 recli 证据契约输出。"""
    if args.out:
        _ensure_parent(args.out)
        with io.open(args.out, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(res, ensure_ascii=False, indent=2))
        sys.stderr.write("wrote %s\n" % args.out)

    if not args.envelope:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if not (res.get("error") or res.get("fatal")) else 4

    return ev.emit(res, raw=args.raw)


def cmd_list(e, args, ev):
    rows = []
    pat = re.compile(args.filter, re.I) if args.filter else None
    for name in sorted(e.syms):
        if pat and not pat.search(name):
            continue
        rows.append({"name": name, "addr": fmt_addr(e.syms[name])})

    ev.assert_count(len(e.syms), 1, "符号表至少 1 个函数")
    ev.assert_count(len(rows), 1, "过滤后仍有符号（filter=%r）" % args.filter)
    if len(rows) > args.limit:
        ev.assert_note("符号被 limit 截断（仅记录）",
                       "%d -> %d" % (len(rows), args.limit))

    res = {"verb": "list", "elf": e.path, "machine": e.machine,
           "syms_total": len(e.syms), "count": len(rows),
           "syms": rows[:args.limit]}
    return _emit(res, args, ev, "list")


def resolve(e, target):
    if target.startswith("0x") or target.startswith("0X"):
        return int(target, 16)
    if target in e.syms:
        return e.syms[target]
    low = target.lower()
    for k, v in e.syms.items():
        if low in k.lower():
            return v
    return None


def cmd_run(e, args, ev):
    addr = resolve(e, args.func)
    if addr is None:
        res = {"verb": "run", "elf": e.path, "func": args.func,
               "error": "function not found: " + args.func}
        ev.assert_unknown("目标函数可解析", res["error"])
        return _emit(res, args, ev, "run")

    maps = []
    for mm in args.map:
        k, v = mm.split(":", 1)
        maps.append((k, v))
    argv = [int(x, 0) for x in args.args.split(",") if x.strip()]

    res = emulate(e, addr, argv, args.max_insn, args.trace, maps,
                  args.seed, args.dump)
    res["verb"] = "run"
    res["elf"] = e.path
    res["func"] = args.func
    res["entry"] = fmt_addr(addr)
    res["args"] = [fmt_addr(a) for a in argv]

    insn = res.get("insn") or 0
    ev.assert_count(insn, 1, "至少执行 1 条指令（insn=%s）" % insn)
    run = res.get("run") or "?"
    if run == "ok":
        ev.assert_eq(res.get("returned"), True, "函数执行到 ret / 正常返回")
    elif run == "STOP:extern-exit":
        ev.assert_note("在未重定位的外部调用处收尾（仅记录）",
                       "ext_calls=%s" % res.get("ext_calls"))
    elif run == "STOP:max-insn":
        # 预算用尽不是失败: 函数在循环里推进, 内存写与抽到的串仍有效
        ev.assert_note("预算内未跑完（仅记录）",
                       "%s insn / %s 次写" % (insn, res.get("write_count")))
    else:
        ev.assert_unknown("模拟完整跑完", "%s（pc=%s）" % (run, res.get("pc")))

    if res.get("ext_calls"):
        ev.assert_note("被兜底的外部调用次数（仅记录）", res["ext_calls"])
    if res.get("strings"):
        ev.assert_count(len(res["strings"]), 1, "解出可打印明文")
    else:
        ev.assert_note("内存写里没有可打印段（仅记录）",
                       "%d 条写" % len(res.get("writes") or []))
    return _emit(res, args, ev, "run")


def cmd_sweep(e, args, ev):
    pat = re.compile(args.filter, re.I) if args.filter else None
    cands = []
    if args.eh:
        # 被 strip 的库靠 .eh_frame_hdr 拿函数边界, 没有名字
        starts = e.recover_eh()
        for a in starts:
            nm = "0x%x" % a
            if pat and not pat.search(nm):
                continue
            cands.append((nm, a))
        if args.budget and len(cands) > args.budget:
            # 均匀抽样, 避免只看到 .text 开头那一段
            step = max(1, len(cands) // args.budget)
            cands = cands[::step][:args.budget]
    else:
        for name in sorted(e.syms, key=lambda n: e.syms[n]):
            if pat and not pat.search(name):
                continue
            cands.append((name, e.syms[name]))
    if args.budget and len(cands) > args.budget:
        cands = cands[:args.budget]

    hits = []
    hist = {}
    errors = []
    tried = 0
    seed_blob = b""
    for sd in (args.seed or []):
        try:
            seed_blob += bytes(bytearray.fromhex(sd.split(":", 1)[1]))
        except Exception:
            pass
    pat_args = []
    if args.argmode == "scratch":
        # 前 4 个参数指向 0x12000000 起、每 0x10000 一个槽
        pat_args = [SCRATCH + 0x10000 * i for i in range(4)]
    for name, addr in cands:
        tried += 1
        # 每 gc_every 个候选清一次：emulate() 每次 build_uc 都会把 7 MB 样本
        # 全量拷进新的 Uc；不主动收，几百个候选后 C 侧堆直接吃满，
        # 表现为 0xC0000005 硬崩（Python 层接不住）。
        if args.gc_every and tried % args.gc_every == 0:
            import gc as _gc
            _gc.collect()
        try:
            res = emulate(e, addr, pat_args, args.max_insn, 0, None,
                          args.seed)
        except Exception as ex:
            if len(errors) < 20:
                errors.append({"f": name, "e": str(ex)[:120]})
            continue
        key = res.get("run", "?")
        hist[key] = hist.get(key, 0) + 1
        strs = res.get("strings") or []
        if args.novel and strs:
            blob = seed_blob
            # 只留不在种子里出现过的串, 且排除纯重复字符（AAAA / 000000）
            strs = [x for x in strs
                    if x.encode("ascii", "ignore") not in blob
                    and len(set(x)) > 2]
        if strs:
            hits.append({"f": name, "a": fmt_addr(addr),
                         "insn": res.get("insn"),
                         "run": res.get("run"),
                         "strings": strs[:12]})
        if args.verbose and tried % 50 == 0:
            sys.stderr.write("  ... %d/%d hits=%d\n"
                             % (tried, len(cands), len(hits)))

    res = {"verb": "sweep", "elf": e.path, "machine": e.machine,
           "argmode": args.argmode, "seeds": len(args.seed or []),
           "novel": bool(args.novel),
           "eh": bool(args.eh),
           "eh_total": len(e._eh or []),
           "candidates": len(cands), "tried": tried,
           "hits": len(hits), "hist": hist,
           "hit_rows": hits[:args.max_hits], "errors": errors}

    ev.assert_count(tried, 1, "至少尝试 1 个函数")
    ev.assert_count(sum(hist.values()), 1, "至少 1 次模拟有结论")
    ok = hist.get("ok", 0) + hist.get("STOP:extern-exit", 0)
    ev.assert_count(ok, 1, "至少 1 个函数跑到返回（ok=%d）" % ok)
    if hits:
        ev.assert_count(len(hits), 1, "扫出可打印明文")
    else:
        ev.assert_note("本轮没有函数产出可打印串（仅记录）",
                       "hist=%s" % json.dumps(hist, ensure_ascii=False))
    return _emit(res, args, ev, "sweep")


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
        # 2026-12-06 真实样本翻出: corpus 里有 138 个真实 .so, 其中一个
        # (libtorexec.so, 4120 B) 只有 284 B .text、0 个符号 —— 它是 ET_DYN
        # 但结构上就没有可 hunt 的函数。旧代码把这种情况当成 `error: no candidates`
        # 且 rc=4, 于是调用方**无法区分**「这文件本来就没有函数」与「hunt 坏了」。
        # 这和 12-05 修的 assert_unknown/assert_not_applicable 混用是同一个错误:
        # 前提已建立(查了, 答案是它不属于这一类) ≠ 前提没建立。
        #
        # 分流: 符号表为空 + 文件小 -> 结构上不适用(not_applicable, pass);
        #       符号表非空但被 --filter 筛空 / --eh 也没恢复出来 -> 真的没候选(unknown)。
        ev_syms = len(e.syms or {})
        if ev_syms == 0 and not args.eh and not args.filter:
            ev.assert_not_applicable(
                "hunt 候选集",
                "符号表为空且未启用 --eh / --filter：该 ELF 结构上没有可枚举函数"
                "（%d B，.text 极短）" % os.path.getsize(e.path))
            return _emit({"verb": "hunt", "elf": e.path, "machine": e.machine,
                          "candidates": 0, "scanned": 0, "hist": {},
                          "hit_count": 0, "hits": [], "results": [],
                          "note": "no enumable functions (empty symtab); "
                                  "not a failure"},
                         args, ev, "hunt")
        ev.assert_unknown("候选集非空",
                          "filter=%r eh=%s syms=%d" % (args.filter, args.eh, ev_syms))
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
            hist["EXC:%s" % type(ex).__name__] =                 hist.get("EXC:%s" % type(ex).__name__, 0) + 1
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

    # ── 命中判据 ────────────────────────────────────────────────────
    #
    # 原来是 `hits = [x for x in results if x.get("strs")]` —— 只要解出过
    # 一串可打印字节就算「藏着明文」。真实样本证明这个判据的误报率是 100%:
    #
    #   de.php_tech.piggybudget__libgnustl_shared.so
    #   _ZNSt23mersenne_twister_engineImLm32ELm624ELm397... (std::mt19937)
    #   -> strs=['F^"4']
    #
    # 一个伪随机数发生器被报成「藏着明文」, 检出的是随机字节恰好落在可打印
    # 区间。按可打印字节占比 0.375 算, minlen=4 时单次概率 1.98e-2 ——
    # 每 1 MB 检视字节期望 ~7400 个假阳性。所以 `strs` 非空**根本不能**当命中判据。
    #
    # 现在的判据分两步, 都来自已经被压测校准过的 _sturb_score
    # (那套判据在 libsaasCorePlayer.so 的金标准上 7/7, 全库误报 1 个唯一串):
    #
    #   1. 长度门槛: 太短的串没有语言信息, 无法判定, 不当命中。
    #   2. 语言结构: _sturb_score >= min_score (词表 / URL 方案 / 语言结构三选一)。
    #
    # 实测 'F^"4' -> 0 分, 而 'https://api.example.com' -> 5, 'libc.so' -> 3,
    # 'SELECT password FROM users' -> 3。误报串和真串在这个判据上不重叠。
    #
    # 注意「换 seed 跑两遍」那条建议**不成立**: 实测同一函数两次运行的
    # strs 完全相同 —— unicorn 是确定性的, 随机字节也是确定性的,
    # 换 seed 只会换掉一批确定性字节, 不会让它们变得「不一致」。
    # 报告第 4 节建议 #2 已被这条实测否掉。
    def _hit_score(x):
        return max([_sturb_score(s) for s in (x.get("strs") or [])] or [0])

    scored_hits = []
    for x in results:
        strs = x.get("strs") or []
        if not strs:
            continue
        # 长度门槛用 hunt 自己的 --hunt-min-str-len, **不能**复用 --min-len:
        # --min-len 的语义是「sturb 还原串最小长度」, 默认 12, 而 hunt 解出的
        # 串普遍更短(libc.so / oss://x 这类)。复用会让 --hunt-min-score 0 也
        # 看不到短串 —— 实测就是这个坑: min-score=0 时 hit_count 仍是 0,
        # 静默遮蔽了证据。两个动词各有各的长度语义。
        kept = [s for s in strs if len(s) >= args.hunt_min_str_len]
        if not kept:
            continue
        best = max(_sturb_score(s) for s in kept)
        # 只留住通过判据的串 —— 否则命中的 strs 里会混进同函数的噪声串
        # (实测 libsodium 的 crypto_core_salsa20: 真串 'expand 32-byte kQs'
        #  旁边躺着 4 字节噪声 '7?NF', 一起留在 hits 里会稀释证据)。
        # 完整原始列表仍在 results[].strs 里, 判据拒绝不等于掩盖。
        good_strs = [s for s in kept if _sturb_score(s) >= args.hunt_min_score]
        if best >= args.hunt_min_score:
            x = dict(x, strs=good_strs, score=best)
            scored_hits.append(x)
    hits = scored_hits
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


def cmd_sturb(e, args, ev):
    """逐字节 sturb 字符串混淆还原。

    静态扫描（strings / grep / .rodata）对这一类**必然 0 命中**，因为密文
    被展开成逐字节 `mov` 立即数，文件里不存在明文或密文字节。
    """
    r = sturb_scan(e, minlen=args.min_len or 12,
                   min_score=args.sturb_min_score,
                   only_func=(int(args.func, 0) if args.func else None),
                   exhaustive=getattr(args, "sturb_exhaustive", False))
    # 过滤前先记住原始命中数：`--filter` 把它减到 0 是「没匹配上」，
    # 不是「判据漏判」。2026-12-06 实测这个区分缺失会把
    # `--filter ZZZ_NOMATCH` 报成 partial/exit 2。
    n_raw = r["n"]
    if args.filter:
        import re as _re
        try:
            rx = _re.compile(args.filter, _re.I)
        except Exception:
            rx = None
        if rx is not None:
            r["found"] = [f for f in r["found"] if rx.search(f["text"])]
            r["n"] = len(r["found"])
    if args.limit:
        r["found"] = r["found"][:args.limit]
    r["returned"] = len(r["found"])
    r["n_raw"] = n_raw
    ev.assert_count(r["funcs"], 1, "函数数 >= 1")

    # 「这个库没有这类混淆」是正确结论，不是失败。
    #
    # 2026-12-06 实测：138 个真实 .so 里 137 个没有 sturb 混淆（逐字节
    # `mov`+`strb` 是 libsaasCorePlayer 这类定向使用的手法，不是编译器共性），
    # 旧代码对它们一律 `[fail] 解出至少 1 条字符串 observed=0` -> verdict=fail
    # -> exit 1。按退出码门控的调用方会把 99% 样本的阴性结论读成「扫描失败」。
    # 与 hunt 空符号表（com.greenart7c3.nostrsigner__libtorexec.so）同一族缺陷。
    #
    # 但「扫描没看到任何 sturb 段」和「看到了 sturb 段却没解出串」必须分开：
    # 前者是结构上不适用，后者是判据可疑（该出结果却没出）。
    #
    # 再细一层：只看 funcs_with_sturb 不够。2026-12-06 在干净的
    # libandroidndkgif.so 上实测 funcs_with_sturb=6、runs=12，但那些是
    # `NETSCAPE2.0` 与调色板表这类**数据表复制**，不是混淆 —— 真混淆必须有
    # `ldrb -> sub wN,wN,#K` 的解密循环。该库 n_delta=0，金标准 n_delta=13。
    if r["funcs_with_sturb"] == 0:
        ev.assert_not_applicable(
            "sturb 混淆",
            "扫了 %d 个函数，没有任何逐字节 mov+strb 写内存的序列"
            "（该 ELF 未使用这种混淆）" % r["funcs"])
    elif not r.get("funcs_with_runs"):
        ev.assert_not_applicable(
            "sturb 混淆",
            "%d 个函数有 mov+strb 槽位（>=%s 个），但没有一处是**连续**写入"
            " —— 散点写入是真实编译器的常见产物，不是逐字节拼串"
            % (r["funcs_with_sturb"], args.min_len or 12))
    elif not r.get("n_delta"):
        ev.assert_not_applicable(
            "sturb 混淆",
            "%d 个函数有连续槽位（共 %s 段），但没有一处 ldrb->sub 解密循环"
            " —— 这些是数据表复制（NETSCAPE2.0 / 调色板这类），不是混淆"
            % (r.get("funcs_with_runs"), r.get("runs")))
    elif n_raw == 0 and getattr(args, "sturb_exhaustive", False):
        # 穷举 256 个 delta 仍 0 命中 = 已经证明「这里没有可还原的明文」，
        # 不是「判据不知道」。2026-12-06 对 12 个含 ldrb->sub 环的库穷举，
        # 最高分仍是 0 或 3（这种环在 base64/CRC/哈希里遍地都是，
        # 它只能当嫌疑信号，不能当混淆证据）。
        ev.assert_not_applicable(
            "sturb 还原",
            "%d 个函数含 ldrb->sub 环、%d 段连续槽位，穷举 256 个 delta 后"
            "最高分仅 %d（阈值 %d）——这些环不是 sturb 解密"
            % (r.get("n_delta"), r.get("runs"), r.get("best_score"),
               args.sturb_min_score))
    elif n_raw == 0:
        ev.assert_unknown(
            "sturb 还原",
            "有 %d 个函数含解密循环却未解出串（min_score=%s minlen=%s）；"
            "判据可能漏判，可加 --sturb-exhaustive 复核"
            % (r.get("n_delta"), args.sturb_min_score,
               args.min_len or 12))
    elif r["n"] == 0:
        ev.assert_not_applicable(
            "--filter 匹配",
            "解出 %d 条，但 --filter %r 一条都没匹配上"
            % (n_raw, args.filter))
    else:
        ev.assert_count(r["n"], 1, "解出至少 1 条字符串")
    for f in r["found"][:5]:
        ev.assert_note("样例 %s" % f["ea"], f["text"][:110])
    return _emit(r, args, ev, "sturb")

VERBS = ("list", "run", "sweep", "hunt", "plt", "sturb")
NEEDS_TARGET = ("run",)


def cmd_plt(e, args, ev):
    """PLT/GOT 反查：地址 -> 外部符号名。"""
    import struct as _struct
    R_JS = 1026
    A = AUTHORITY_ARTIFACT

    dynsym = {}
    for sec in e.elf.iter_sections():
        if sec.name == ".dynsym":
            for i, s in enumerate(sec.iter_symbols()):
                dynsym[i] = s.name

    got2name = {}
    rela_plt = e.elf.get_section_by_name(".rela.plt")
    if rela_plt is not None:
        for r in rela_plt.iter_relocations():
            if r["r_info_type"] == R_JS:
                got2name[r["r_offset"]] = dynsym.get(r["r_info_sym"], "?")

    plt = {}
    for sec in e.elf.iter_sections():
        if sec.name != ".plt":
            continue
        base, size = sec.header.sh_addr, sec.header.sh_size
        blob = e.read_at(base, size)
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.detail = True
        for off in range(0, size, 16):
            a = base + off
            chunk = blob[off:off + 16]
            if len(chunk) < 16:
                break
            ins = list(md.disasm(chunk, a))
            if len(ins) != 4:
                continue
            m = [i.mnemonic for i in ins]
            if m != ["adrp", "ldr", "add", "br"]:
                continue
            try:
                page = ins[0].operands[1].imm
                disp = ins[1].operands[1].mem.disp
            except Exception:
                continue
            slot = page + disp
            plt[a] = {"plt": a, "got": slot, "name": got2name.get(slot, "?")}

    # 多种查询模式
    if args.plt_grep:
        pat = args.plt_grep.lower()
        rows = [v for k, v in sorted(plt.items()) if pat in (v["name"] or "").lower()]
    elif args.at:
        rows = []
        for s in args.at:
            v = int(s, 0)
            if v in plt:
                rows.append(plt[v])
            elif v in got2name:
                rows.append({"plt": None, "got": v, "name": got2name[v]})
            else:
                rows.append({"plt": v, "got": None, "name": "<not PLT/GOT>"})
    else:
        rows = [v for k, v in sorted(plt.items())][:args.limit]

    res = {"plt_entries": len(plt), "got_slots": len(got2name),
           "returned": len(rows),
           "rows": [{"plt": fmt_addr(r["plt"]) if r["plt"] else None,
                     "got": fmt_addr(r["got"]) if r["got"] else None,
                     "name": r["name"]} for r in rows]}
    ev.assert_note("plt", "%d/%d 条" % (len(rows), len(plt)))
    ev.assert_count(len(plt), 1, "PLT 条目数")
    return _emit(res, args, ev, "plt")


def main():
    ap = UsageParser(prog="uc-batch",
                     description="unicorn arm64 模拟器（JEB EEmulator 的替代）")
    ap.add_argument("verb", choices=list(VERBS))
    ap.add_argument("elf", nargs="?", default="")
    ap.add_argument("func", nargs="?", default="")
    ap.add_argument("--out")
    ap.add_argument("--limit", type=int, default=80)
    ap.add_argument("--filter", default="")
    # 这里**没有** --timeout：unicorn 是进程内库（emu_start 在一个 C 调用里
    # 跑到预算耗尽），Python 侧没有任何位置能检查 deadline。真正的执行边界
    # 是 --max-insn / --budget；真正的超时守门人是外层 cli_call(timeout=)。
    # 2026-12-08 前本文件声明了 --timeout（默认 900）而全文无一处读取它，
    # 等于对外承诺一个不存在的保护。
    ap.add_argument("--max-insn", type=int, default=200000)
    ap.add_argument("--budget", type=int, default=0)
    ap.add_argument("--max-hits", type=int, default=40)
    ap.add_argument("--trace", type=int, default=0)
    ap.add_argument("--args", default="")
    ap.add_argument("--map", action="append", default=[])
    ap.add_argument("--seed", action="append", default=[])
    ap.add_argument("--eh", action="store_true",
                    help="用 .eh_frame_hdr 恢复函数边界（含被 strip 的）")
    ap.add_argument("--novel", action="store_true",
                    help="只报种子里没有的串")
    ap.add_argument("--plt-grep", dest="plt_grep", default=None,
                    help="plt 动词：按外部符号名过滤")
    ap.add_argument("--gc-every", dest="gc_every", type=int, default=25,
                    help="sweep/hunt: 每 N 个候选做一次 gc（防 C 侧累积）")
    ap.add_argument("--at", action="append", default=[],
                    help="plt 动词：要解析的地址，可重复")
    ap.add_argument("--argmode", default="zero",
                    choices=["zero", "scratch"])
    ap.add_argument("--dump", action="append", default=[],
                    help="ADDR:LEN, 跑完导出内存")
    ap.add_argument("--sturb-min-score", dest="sturb_min_score",
                    type=int, default=3,
                    help="sturb: 英文词表打分阈值")
    ap.add_argument("--sturb-exhaustive", dest="sturb_exhaustive",
                    action="store_true",
                    help="sturb: 穷举全部 256 个 delta（证明「不存在」用，慢 8-10x）")
    ap.add_argument("--min-len", dest="min_len", type=int, default=12,
                    help="sturb: 还原串最小长度")
    ap.add_argument("--envelope", action="store_true")
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--top", type=int, default=24,
                    help="hunt: 静态排名前 N 个进入动态验证")
    ap.add_argument("--hunt-sort", default="xor",
                    choices=["xor", "loop", "const"],
                    help="hunt: 静态排序依据（xor 密度 / 循环强度 / 立即数密度）")
    ap.add_argument("--hunt-min-insn", type=int, default=30,
                    help="hunt: 少于该指令数的函数视为碎片跳过")
    ap.add_argument("--hunt-min-score", dest="hunt_min_score", type=int, default=3,
                    help="hunt: 命中串的语言结构阈值（_sturb_score，词表/URL/语言结构"
                         "三选一；'F^\"4' 得 0，'libc.so' 得 3）。默认 3 与 "
                         "--sturb-min-score 同档。")
    ap.add_argument("--hunt-min-str-len", dest="hunt_min_str_len", type=int,
                    default=4,
                    help="hunt: 参与判据的串最小长度（默认 4，与 printable_runs 的"
                         "默认一致；**不要**复用 --min-len，那是 sturb 的语义）")
    ap.add_argument("--hunt-max-scan", type=int, default=4000,
                    help="hunt: 每个函数最多反汇编多少条用于打分")
    ap.add_argument("--hunt-max-bytes", type=int, default=65536,
                    help="hunt: 每个函数最多取多少字节")
    args = ap.parse_args()

    if ELFFile is None:
        sys.stderr.write("pyelftools 未安装\n")
        return 5 if not args.envelope else EXIT_USAGE
    if Cs is None:
        sys.stderr.write("capstone 未安装\n")
        return 5 if not args.envelope else EXIT_USAGE
    if not args.elf:
        sys.stderr.write("%s 需要 <elf>\n" % args.verb)
        return 2 if not args.envelope else EXIT_USAGE
    if args.verb in NEEDS_TARGET and not args.func:
        sys.stderr.write("%s 需要 <函数名或 0x 地址>\n" % args.verb)
        return 2 if not args.envelope else EXIT_USAGE
    if not os.path.exists(args.elf):
        sys.stderr.write("输入不存在: %s\n" % args.elf)
        return 3 if not args.envelope else EXIT_USAGE
    require_input(args.elf, "输入文件")

    e = Elf(args.elf)
    if not e.readable():
        sys.stderr.write("不是 AArch64（machine=%s）\n" % e.machine)
        return 3 if not args.envelope else EXIT_USAGE

    ev = Evidence(provider="unicorn",
                  provider_version=getattr(__import__("unicorn"), "__version__", "?"),
                  operation=args.verb,
                  subject=args.elf,
                  authority=AUTHORITY_ARTIFACT)

    handlers = {"list": cmd_list, "run": cmd_run, "sweep": cmd_sweep,
                "hunt": cmd_hunt, "plt": cmd_plt,
                "sturb": cmd_sturb}
    try:
        return handlers[args.verb](e, args, ev)
    except SystemExit:
        raise
    except Exception as exc:
        import traceback
        payload = {"verb": args.verb, "fatal": "unhandled: %s: %s"
                   % (type(exc).__name__, exc),
                   "traceback": traceback.format_exc()[-1500:]}
        ev.assert_no_crash(exc, payload)
        if args.envelope:
            return ev.emit(payload, raw=args.raw)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 4


if __name__ == "__main__":
    sys.exit(main())
