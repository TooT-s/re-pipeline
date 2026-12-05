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
    SCRATCH, STACK_BASE, STACK_SIZE, PAGE, Cs, ELFFile)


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


VERBS = ("list", "run", "sweep")
NEEDS_TARGET = ("run",)


def main():
    ap = UsageParser(prog="uc-batch",
                     description="unicorn arm64 模拟器（JEB EEmulator 的替代）")
    ap.add_argument("verb", choices=list(VERBS))
    ap.add_argument("elf", nargs="?", default="")
    ap.add_argument("func", nargs="?", default="")
    ap.add_argument("--out")
    ap.add_argument("--limit", type=int, default=80)
    ap.add_argument("--filter", default="")
    ap.add_argument("--timeout", type=int, default=900)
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
    ap.add_argument("--argmode", default="zero",
                    choices=["zero", "scratch"])
    ap.add_argument("--dump", action="append", default=[],
                    help="ADDR:LEN, 跑完导出内存")
    ap.add_argument("--envelope", action="store_true")
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--verbose", action="store_true")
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

    handlers = {"list": cmd_list, "run": cmd_run, "sweep": cmd_sweep}
    try:
        return handlers[args.verb](e, args, ev)
    except SystemExit:
        raise
    except Exception as exc:
        import traceback
        payload = {"verb": args.verb, "fatal": "unhandled: %s: %s"
                   % (type(exc).__name__, exc),
                   "traceback": traceback.format_exc()[-1500:]}
        ev.assert_unknown("驱动未崩溃", payload["fatal"])
        if args.envelope:
            return ev.emit(payload, raw=args.raw)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 4


if __name__ == "__main__":
    sys.exit(main())
