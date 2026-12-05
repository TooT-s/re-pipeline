# -*- coding: utf-8 -*-
"""补写 ops/ida-lib.py 的 evaluate() + main() + argparse，并清掉 _resolve 死代码。"""
import io

p = r"ops\ida-lib.py"
s = io.open(p, encoding="utf-8", newline="").read()

# ── 1. 清掉 _resolve 里的死代码 ─────────────────────────────────────────
DEAD = '''    try:
        ea2 = db.names.get_at_index(0)
        if ea2:
            pass
    except Exception:
        pass
'''
assert DEAD in s, "dead code block not found"
s = s.replace(DEAD, "")

# ── 2. 追加 evaluate + main ────────────────────────────────────────────
PART3 = r'''

# ══════════════════════════════════════════════════════════════════════════
# 脚本逃生舱
# ══════════════════════════════════════════════════════════════════════════

def _run_user_script(db, script_path, args):
    """脚本逃生舱: 注入 db / ARGS, 用户脚本自己设 payload。

    与 ida-batch.py 的 `script` 动词语义一致 —— 但这里注入的是 **ida_domain
    的 Database 对象**, 所以脚本能用 400+ 个 ida_domain 方法, 而 idat 版只能
    用经典 idc。
    """
    g = {"db": db, "database": db, "ARGS": args, "RE_ARGS": args,
         "payload": None}
    try:
        src = io.open(script_path, encoding="utf-8").read()
        code = compile(src, script_path, "exec")
        exec(code, g)
    except Exception:
        return {"fatal": "user script raised",
                "traceback": traceback.format_exc()[-1500:]}
    payload = g.get("payload")
    if not isinstance(payload, dict):
        return {"note": "user script did not set `payload`",
                "hint": "在脚本末尾写 payload = {'...': ...}"}
    return payload


# ══════════════════════════════════════════════════════════════════════════
# 判据
#
# 全部集中在这里 —— 每个动词一组断言。设计原则与其余 8 个驱动一致:
#   1. 前提没建立 (数据库打不开/目标不存在) → assert_unknown, 不是 fail;
#   2. 产物在但内容不对 → assert_* 自然判 fail;
#   3. **不写"没抛异常就算成功"** —— 每条断言都对着一个可核对的数值/字符串。
# ══════════════════════════════════════════════════════════════════════════

def evaluate(ev, mode, payload, out_dir=None):
    if payload.get("fatal"):
        ev.assert_exit_nonzero(9, "驱动产出结论")
        ev.assert_unknown("操作已执行", payload["fatal"])
        return
    if payload.get("error"):
        # 目标解析失败属于"前提没建立", 不是产品缺陷
        ev.assert_unknown("操作已执行", payload["error"])
        return

    if mode == "info":
        ev.assert_nonempty(payload.get("format"), "文件格式可识别")
        ev.assert_count(payload.get("bitness"), 1, "位宽 >= 1")
        ev.assert_count(payload.get("function_count"), 1, "函数数 >= 1")
        ev.assert_count(payload.get("name_count"), 1, "符号数 >= 1")
        # 摘要全 None 是已知的 ida_domain 行为, 记录而不判 fail
        ev.assert_note("摘要", "未预计算" if payload.get("hash_note")
                       else str(payload.get("hashes")))

    elif mode == "funcs":
        ev.assert_count(payload.get("count"), 1, "函数数 >= 1")
        ev.assert_nonempty(payload.get("functions"), "函数表非空")
        if payload.get("single"):
            f0 = (payload.get("functions") or [{}])[0]
            ev.assert_nonempty(f0.get("name"), "函数名非空")
            ev.assert_count(f0.get("size"), 1, "函数字节数 >= 1")
            ev.assert_nonempty(f0.get("disassembly"), "反汇编非空")

    elif mode == "disasm":
        ev.assert_count(payload.get("count"), 1, "指令数 >= 1")
        rows = payload.get("instructions") or []
        ev.assert_nonempty(rows[0].get("disasm") if rows else None,
                           "首条反汇编文本非空")
        # ida_domain 的 instructions.text() 带颜色控制字符, 用它就算失败:
        # 这里的 get_disassembly 结果不该含 \t 或 \\x01
        if rows:
            txt = rows[0].get("disasm") or ""
            ev.record("反汇编文本不含控制字符",
                      "\\t" in txt or "\\x01" in txt, False)

    elif mode == "insns":
        ev.assert_count(payload.get("total"), 1, "指令总数 >= 1")
        h = payload.get("histogram") or {}
        ev.assert_count(h.get("ret"), 1, "至少一条 ret")

    elif mode == "operands":
        ev.assert_count(payload.get("operand_count"), 1, "操作数 >= 1")
        ops = payload.get("operands") or []
        ev.assert_nonempty(ops, "操作数分解非空")
        # 关键断言: get_value() 返回 dict 而不是 int —— 这是实测出来的形状,
        # 如果哪天 IDA 改了返回类型, 这条会响
        mem = [o for o in ops if o.get("type") == "MemoryOperand"]
        if mem:
            ev.record("内存操作数 get_value 已取到", bool(mem[0].get("value")), True)

    elif mode == "names":
        if payload.get("ea"):
            ev.assert_nonempty(payload.get("at"), "该地址有名字")
        else:
            ev.assert_count(payload.get("count"), 1, "符号数 >= 1")
            ev.assert_count(payload.get("total"), 1, "符号总数 >= 1")

    elif mode == "demangle":
        res = payload.get("results") or []
        ev.assert_nonempty(res, "反修饰有结果")
        ok = [r for r in res if r.get("value")]
        ev.assert_note("反修饰路径", "%d/%d 条成功" % (len(ok), len(res)))

    elif mode == "strings":
        ev.assert_count(payload.get("count"), 1, "字符串数 >= 1")
        ev.assert_count(payload.get("total"), 1, "字符串总数 >= 1")
        s0 = (payload.get("strings") or [{}])[0]
        ev.assert_nonempty(s0.get("text"), "首条字符串非空")

    elif mode == "types":
        if payload.get("named") is not None or payload.get("error"):
            ev.assert_nonempty(payload.get("named"), "按名查到类型")
        else:
            ev.assert_count(payload.get("count"), 1, "类型数 >= 1")

    elif mode == "xrefs":
        # 交叉引用为 0 是合法结果（很多地址没人引用）—— 只记录不判 fail
        ev.assert_count(payload.get("count"), 0, "引用数可读（可为 0）")
        ev.assert_note("引用方向", "%s / %d 条"
                       % (payload.get("direction"), payload.get("count") or 0))

    elif mode == "comments":
        if payload.get("at") is not None or payload.get("extra") is not None:
            ev.assert_nonempty(payload.get("at"), "该地址有注释")
        else:
            ev.assert_count(payload.get("total"), 1, "注释总数 >= 1")
            ev.assert_count(payload.get("count"), 1, "命中条数 >= 1")

    elif mode in ("entries", "imports", "segments", "heads", "flowchart"):
        key = {"entries": "count", "imports": "import_count",
               "segments": "count", "heads": "total",
               "flowchart": "block_count"}[mode]
        ev.assert_count(payload.get(key), 1, "%s 数 >= 1" % key)
        if mode == "flowchart":
            ev.assert_count(payload.get("back_edges"), 0,
                            "回边可数（可为 0）")

    elif mode == "bytes":
        if payload.get("hex"):
            ev.assert_count(payload.get("length"), 1, "读到的字节数 >= 1")
            ev.record("十六进制长度 = 2×字节数",
                      len(payload["hex"]) == 2 * payload["length"], True)
        for s in payload.get("searches") or []:
            if s.get("error"):
                ev.assert_unknown("搜索 %r" % s.get("pattern"), s["error"])
            else:
                ev.assert_count(s.get("count"), 1,
                                "搜索 %r 命中 >= 1" % s.get("pattern"))

    elif mode == "decompile":
        ev.assert_nonempty(payload.get("pseudocode"), "伪代码非空")
        ev.assert_count(payload.get("chars"), 50, "伪代码字符数 >= 50")
        ev.assert_note("局部变量", payload.get("local_var_count"))

    elif mode == "microcode":
        ev.assert_nonempty(payload.get("text"), "微码文本非空")
        ev.assert_count(payload.get("chars"), 1, "微码字符数 >= 1")

    elif mode in WRITE_VERBS:
        # 写动词的判据统一是 read_back_ok —— 「写下去了并读回来了」
        ev.assert_note("操作步骤",
                       "; ".join("%s=%s" % (s.get("via"),
                                            "ok" if s.get("ok") else s.get("error"))
                                 for s in (payload.get("steps") or [])))
        rb = payload.get("read_back_ok")
        if rb is None:
            ev.assert_unknown("写后回读", "该动词没有回读路径")
        else:
            ev.record("写后回读一致", bool(rb), True)
        if payload.get("note"):
            ev.assert_note("模式", payload["note"])

    elif mode == "script":
        ev.assert_note("脚本产出", "payload 已由脚本设置"
                       if not payload.get("note") else payload["note"])

    elif mode == "batch":
        ev.assert_count(payload.get("decompiled"), 1, "批量反编译数 >= 1")
        ev.assert_count(payload.get("chars"), 1, "总字符数 >= 1")
        if out_dir:
            ev.assert_file(os.path.join(out_dir, "_summary.json"),
                           "汇总落盘")


# ══════════════════════════════════════════════════════════════════════════
# 入口
# ══════════════════════════════════════════════════════════════════════════

BATCH_MODES = ("batch",)


def _batch_decompile(db, args):
    """批量反编译。按 --filter 收窄, --limit 截断, --out 写目录。"""
    out_dir = args.get("out")
    rx, lim = _filter(args), _limit(args)
    rows, total_chars, failed = [], 0, 0
    for fa in db.functions.get_all():
        nm = str(getattr(fa, "name", ""))
        if rx is not None and not rx.search(nm):
            continue
        ea = getattr(fa, "start_ea", None)
        rec = {"ea": hex(ea) if ea else None, "name": nm}
        try:
            pc = db.functions.get_pseudocode(fa)
            txt = getattr(pc, "text", None) or str(pc)
        except Exception as exc:
            rec["error"] = "%s: %s" % (type(exc).__name__, exc)
            failed += 1
            txt = ""
        if txt and str(txt).strip() not in ("", "None"):
            rec["chars"] = len(txt)
            total_chars += len(txt)
            if out_dir:
                fn = "%s.c" % (nm.replace("/", "_").replace("\\", "_")
                               or "sub_%x" % (ea or 0))
                try:
                    with io.open(os.path.join(out_dir, fn), "w",
                                 encoding="utf-8") as fh:
                        fh.write(txt)
                    rec["file"] = fn
                except Exception as exc:
                    rec["write_error"] = str(exc)
        else:
            failed += 1
            rec["empty"] = True
        rows.append(rec)
        if lim and len(rows) >= lim:
            break
    return {"decompiled": len([r for r in rows if r.get("chars")]),
            "failed": failed, "chars": total_chars,
            "functions": rows, "output_dir": out_dir,
            "note": ("只列前 %d 个" % lim) if lim else "全量",
            "ok": True}


def main(argv=None):
    ap = recli.UsageParser(
        description="IDA Pro 驱动 (idalib / ida_domain) —— 26 动词 + 脚本逃生舱")
    ap.add_argument("mode", choices=list(VERBS))
    ap.add_argument("binary")
    ap.add_argument("target", nargs="?", default="",
                    help="函数名/0x 地址; script 是脚本路径")
    ap.add_argument("--out", help="输出路径(batch 是目录)")
    ap.add_argument("--envelope", action="store_true", help="输出证据信封")
    ap.add_argument("--raw", action="store_true", help="只输出 payload")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--filter", default="")
    ap.add_argument("--min-len", type=int, default=4)
    ap.add_argument("--script-arg", action="append", default=[], metavar="K=V")
    # 各动词的入参
    ap.add_argument("--direction", default="to", help="xrefs: to|from|reads|writes")
    ap.add_argument("--length", default="", help="disasm/bytes: 条数或字节数")
    ap.add_argument("--count", default="", help="disasm: 指令条数")
    ap.add_argument("--new-name", default="", help="rename: 新名字")
    ap.add_argument("--name", default="", help="types/demangle: 名字; bytes: 十六进制")
    ap.add_argument("--text", default="", help="set-comment: 注释; bytes: 搜索文本")
    ap.add_argument("--sig", default="", help="set-type: C 声明")
    ap.add_argument("--bytes", default="", help="patch: 十六进制字节")
    ap.add_argument("--apply", action="store_true",
                    help="patch/del-func: 真正落盘（默认 dry-run）")
    ap.add_argument("--keep", action="store_true", help="保留 staging 副本")
    ap.add_argument("--timeout", type=int, default=1800)
    args = ap.parse_args(argv)

    recli.require_input(args.binary, "目标二进制")

    if args.mode in NEEDS_TARGET and not args.target:
        print("%s 需要 <name|0xaddr>" % args.mode, file=sys.stderr)
        return recli.EXIT_USAGE
    if args.mode in NEEDS_SCRIPT:
        if not args.target:
            print("script 需要 <user.py> 路径", file=sys.stderr)
            return recli.EXIT_USAGE
        recli.require_input(args.target, "用户脚本")

    script_args = {}
    for kv in args.script_arg:
        if "=" in kv:
            k, v = kv.split("=", 1)
            script_args[k.strip()] = v
        else:
            script_args[kv.strip()] = True

    backend_args = {
        "limit": args.limit or 0, "filter": args.filter,
        "min_len": args.min_len, "out": args.out,
        "direction": args.direction, "length": args.length,
        "count": args.count, "new_name": args.new_name,
        "name": args.name, "text": args.text, "sig": args.sig,
        "bytes": args.bytes, "apply": args.apply,
    }
    backend_args.update(script_args)

    ev = recli.Evidence(provider="ida-idalib",
                        provider_version=_idapro_version(),
                        operation=args.mode, subject=args.binary,
                        authority=recli.AUTHORITY_ARTIFACT)

    # ── 写动词必须在 staging 副本上跑, 绝不碰原文件 ──────────────────────
    work_bin = os.path.abspath(args.binary)
    staging = None
    if args.mode in WRITE_VERBS:
        staging = tempfile.mkdtemp(prefix="ida-lib-")
        work_bin = recli.stage_copy(args.binary, staging)
        backend_args["staged_from"] = os.path.abspath(args.binary)
        backend_args["staged_to"] = work_bin

    payload = None
    db = None
    try:
        import idapro  # noqa: F401  —— 必须先 import, 否则 ida_domain 打不开
        try:
            idapro.enable_console_messages(False)
        except Exception:
            pass
        import ida_domain
        with ida_domain.Database.open(work_bin, save_on_close=True) as db:
            if args.mode == "script":
                payload = _run_user_script(db, args.target, backend_args)
            elif args.mode == "batch":
                if args.out:
                    os.makedirs(args.out, exist_ok=True)
                payload = _batch_decompile(db, args)
            else:
                builder = BUILDERS.get(args.mode)
                if builder is None:
                    payload = {"error": "unknown verb", "mode": args.mode}
                else:
                    payload = builder(db, backend_args, args.target)
            db = None   # context manager 已关
    except ImportError as exc:
        payload = {"fatal": "idalib 不可用", "detail": str(exc)[:300],
                   "hint": "需要 `pip install idapro` 且 IDA 已激活"}
    except Exception as exc:
        payload = {"fatal": "unhandled: %s: %s"
                            % (type(exc).__name__, str(exc)[:400]),
                   "traceback": traceback.format_exc()[-1500:]}
    finally:
        if staging and not args.keep:
            try:
                shutil.rmtree(staging, ignore_errors=True)
            except Exception:
                pass

    payload.setdefault("_host", "idalib/ida_domain")

    evaluate(ev, args.mode, payload, out_dir=args.out if args.mode == "batch" else None)

    if args.mode == "batch" and args.out and not payload.get("fatal"):
        summary = {k: v for k, v in payload.items() if k != "functions"}
        summary["output_dir"] = args.out
        try:
            with io.open(os.path.join(args.out, "_summary.json"), "w",
                         encoding="utf-8") as fh:
                json.dump(summary, fh, ensure_ascii=False, indent=2)
            print("wrote %s (%s functions, %s chars)"
                  % (args.out, payload.get("decompiled"),
                     payload.get("chars")), file=sys.stderr)
        except Exception as exc:
            print("summary write failed: %s" % exc, file=sys.stderr)
        if not args.envelope:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
    elif args.out and args.mode != "batch":
        try:
            with io.open(args.out, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            print("wrote %s" % args.out, file=sys.stderr)
        except Exception as exc:
            print("write failed: %s" % exc, file=sys.stderr)
    elif not args.envelope:
        print(json.dumps(payload, ensure_ascii=False, indent=2))

    if args.envelope:
        return ev.emit(payload, raw=args.raw)

    if payload.get("fatal") or payload.get("error"):
        return 4
    return 0


def _idapro_version():
    try:
        import idapro
        return str(getattr(idapro, "__version__", None)
                   or getattr(idapro, "version", None) or "unknown")
    except Exception:
        return None


if __name__ == "__main__":
    recli.pin_utf8_streams()
    sys.exit(main())
'''

s = s + PART3

# ── 3. 补 import shutil / tempfile / io ────────────────────────────────
OLD_IMPORTS = "import argparse\nimport json\nimport os\nimport sys\nimport traceback"
NEW_IMPORTS = ("import argparse\nimport io\nimport json\nimport os\nimport shutil\n"
               "import sys\nimport tempfile\nimport traceback")
assert OLD_IMPORTS in s
s = s.replace(OLD_IMPORTS, NEW_IMPORTS, 1)

io.open(p, "w", encoding="utf-8", newline="").write(s)
print("total bytes:", len(s), "lines:", s.count("\n") + 1)
