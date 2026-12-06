#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
headless angr 驱动 —— 把 angr 的 CFG 恢复 + 反编译器收敛成 7 个动词。

为什么这一层值得存在
--------------------
angr 不是"另一个反编译器",它是本栈里唯一能做 **符号执行 / 约束求解** 的引擎。
但它的反编译器入口在 Python 里,直接给模型用意味着每次都要现场拼
`Project → CFGFast → analyses.Decompiler` 三段调用,还要知道 10.x 改了哪个属性。

实测(notepad.exe,AMD64):
    Project 加载     0.10 s
    CFGFast          2.79 s   -> 891 个函数
    Decompiler 单函数  ~1 s    -> d.codegen.text 是真 C

对比:Ghidra 单次 CLI 38.3 s(导入 15.2 + 分析 23.1),IDA 无头批处理每次重分析。
angr 这条路比 Ghidra 快一个数量级,和 kuna 同一档。

和 MCP 侧的关系
---------------
官方/社区的 angr MCP 都没有暴露 **llm_refine / llm_suggest_variable_names /
llm_suggest_variable_types / llm_summarize_function** 这些钩子 —— 它们在
`Decompiler` 分析对象上(`d.llm_refine` 等),`script` 动词让调用方直接摸到。

环境(硬约束)
------------
**必须用 angr-venv 的解释器**,不是系统 python:
    C:\\Users\\20484\\tools\\angr-venv\\Scripts\\python.exe     (angr 10.0.7, CPython 3.13.14)
`ops/cli_backends.py` 的 `cli-angr` 条目已经用 `interpreter` 字段钉死。

安装经验(踩过,记下来)
    pip 26.1.2 在 CPython 3.13 上装 angr 会在
    `pip/_vendor/packaging/markers.py:327 _evaluate_markers` 崩
    `TypeError: 'str' object is not callable`(vendored packaging 的
    `_repair_python_full_version` 返回 str)。这是 pip 的 bug,不是 angr 不兼容。
    解法:用 uv 装 ——
        uv pip install --python <venv>\\Scripts\\python.exe \\
            --index-url https://mirrors.aliyun.com/pypi/simple/ angr
    (本机 pypi.org 首包 8 s,阿里云镜像 0.3 s。)

用法
----
    <venv>\\python.exe ops\\angr-batch.py version
    ... info      <binary>
    ... funcs     <binary> [--filter RX] [--limit N] [--min-size N] [--sort addr|size|name]
    ... decompile <binary> <0xADDR|name> [--out FILE]
    ... batch     <binary> --out DIR [--limit N] [--min-size N] [--filter RX]
    ... script    <binary> <user_script.py>     # 注入 p / cfg / proj / ARGS
    ... raw       -- <任意 python -c 片段>       # 逃生舱(危险)

退出码  0 成功 / 2 用法错 / 3 输入不存在 / 4 angr 失败或产物不成立 / 5 找不到 angr
        --envelope 后改用证据契约 0 pass / 1 fail / 2 partial|unknown / 3 用法错
"""

import argparse
import hashlib
import json
import logging
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recli import (  # noqa: E402
    Evidence, run_backend, require_input, reexec_with,
    EXIT_USAGE, AUTHORITY_ARTIFACT,
    UsageParser,
    stage_copy,
)

# angr 只装在独立 venv 里。调用方用别的解释器敲这个脚本时, 驱动自己换过去 ——
# 不该要求使用者记住「必须用哪个 python」。
ANGR_PY = os.environ.get(
    "ANGR_PY", r"C:\Users\20484\tools\angr-venv\Scripts\python.exe")
REEXEC_FLAG = "RECLI_REEXEC_ANGR"

VERBS = ("version", "info", "funcs", "decompile", "batch", "script", "raw")
NEEDS_BINARY = ("info", "funcs", "decompile", "batch", "script")
NEEDS_TARGET = ("decompile",)
NEEDS_SCRIPT = ("script",)

# angr 的日志默认走 stderr, 但音量很大; 驱动只保 ERROR。
logging.getLogger("angr").setLevel(logging.ERROR)
logging.getLogger("cle").setLevel(logging.ERROR)
logging.getLogger("pyvex").setLevel(logging.ERROR)


def _ensure_parent(path):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _tail(text, n=1200):
    return (text or "")[-n:]


def _safe_filename(name, addr_hex):
    base = re.sub(r"[^0-9A-Za-z_.\-]+", "_", name or "fn").strip("_") or "fn"
    base = re.sub(r"_{2,}", "_", base)
    if len(base) > 60:
        base = base[:60]
    return "%s_%s.c" % (base, (addr_hex or "0").replace("0x", ""))


# --------------------------------------------------------------------------- angr

_ANGR = {}


def _load_angr():
    if "mod" in _ANGR:
        return _ANGR["mod"]
    import angr  # noqa: F401  (import 时会有 cffi/unicorn 的 stderr 噪声, 属预期)
    _ANGR["mod"] = angr
    return angr


def _needs_ascii_stage(path):
    """angr 的 RTDB(CFG 落盘) 用二进制名派生存储目录, 文件名含非 ASCII 时
    整条 CFG 构建失败: `OSError: No writable directory found for RTDB storage.`

    实测(同一份 notepad.exe 复制四份):
        ascii 目录 + ascii 名 -> rc 0
        ascii 目录 + 中文名   -> rc 4   <-- 只要**文件名**非 ASCII 就炸
        中文目录  + ascii 名 -> rc 0
        中文目录  + 中文名   -> rc 4
    所以判据是 basename, 不是目录。中文路径在本机是常态, 不能让用户先改名。
    """
    base = os.path.basename(path)
    try:
        base.encode("ascii")
        return False
    except UnicodeEncodeError:
        return True


def _project(path, ev):
    angr = _load_angr()
    import time
    real_path = path
    staged = None
    if _needs_ascii_stage(path):
        # 复制到临时目录并换成 ASCII 文件名; 字节完全相同, sha256 不变。
        work = os.path.join(tempfile.gettempdir(), "angrwork")
        os.makedirs(work, exist_ok=True)
        ext = os.path.splitext(path)[1]
        try:
            ext.encode("ascii")
        except UnicodeEncodeError:
            ext = ".bin"
        # 名字带 pid: 两个并发调用若都写 sample.exe, 后一个会在前一个还
        # 持有句柄时覆盖它(Windows 上直接失败或读到半截文件)。
        staged = stage_copy(path, work, name="sample-%d%s" % (os.getpid(), ext))
        real_path = staged
    t = time.time()
    p = angr.Project(real_path, auto_load_libs=False)
    elapsed = time.time() - t
    if staged:
        ev.assert_note("输入文件名非 ASCII, 分析用暂存副本(仅记录)", staged)
    return p, elapsed


def _cfg(p, ev, data_refs=True):
    import time
    t = time.time()
    cfg = p.analyses.CFGFast(normalize=True, data_references=data_refs)
    return cfg, time.time() - t


def _decompile_text(p, cfg, func):
    d = p.analyses.Decompiler(func, cfg=cfg.model)
    codegen = getattr(d, "codegen", None)
    text = getattr(codegen, "text", None) if codegen is not None else None
    errs = list(getattr(d, "errors", None) or [])
    return text, errs


def _func_rows(cfg):
    rows = []
    for f in cfg.kb.functions.values():
        try:
            nblocks = len(list(f.blocks))
        except Exception:
            nblocks = 0
        rows.append({"address": f.addr, "address_hex": hex(f.addr),
                     "name": f.name, "size": getattr(f, "size", 0) or 0,
                     "blocks": nblocks,
                     "is_simprocedure": bool(getattr(f, "is_simprocedure", False))})
    return rows


# --------------------------------------------------------------------------- 子命令

def cmd_version(exe, args, ev):
    angr = _load_angr()
    payload = {"mode": "version", "angr_version": getattr(angr, "__version__", "?"),
               "python": sys.version.split()[0], "interpreter": sys.executable}
    try:
        import pyvex
        payload["pyvex_version"] = getattr(pyvex, "__version__", "?")
    except Exception:
        payload["pyvex_version"] = None
    ev.assert_nonempty(payload["angr_version"], "能取到 angr 版本")
    ev.assert_note("解释器(仅记录)", sys.executable)
    return payload


def cmd_info(exe, args, ev):
    p, t_load = _project(args.binary, ev)
    cfg, t_cfg = _cfg(p, ev)
    rows = _func_rows(cfg)
    payload = {
        "mode": "info", "binary": args.binary,
        "arch": p.arch.name, "bits": p.arch.bits, "entry": hex(p.entry),
        "load_sec": round(t_load, 2), "cfg_sec": round(t_cfg, 2),
        "function_count": len(rows),
        "symbol_count": len(p.loader.main_object.symbols),
        "section_count": len(list(p.loader.main_object.sections)),
        "binary_bytes": os.path.getsize(args.binary),
        "sha256": _sha256(args.binary),
    }
    ev.assert_count(len(rows), 1, "CFG 至少恢复 1 个函数")
    ev.assert_note("CFGFast 耗时(仅记录)", round(t_cfg, 2))
    return payload


def cmd_funcs(exe, args, ev):
    p, t_load = _project(args.binary, ev)
    cfg, t_cfg = _cfg(p, ev)
    rows = _func_rows(cfg)
    total = len(rows)

    if args.filter:
        try:
            rx = re.compile(args.filter)
        except re.error as exc:
            print("--filter 不是合法正则: %s" % exc, file=sys.stderr)
            raise SystemExit(EXIT_USAGE)
        rows = [r for r in rows if rx.search(r["name"])]
    if args.min_size:
        rows = [r for r in rows if r["size"] >= args.min_size]
    if args.sort == "size":
        rows.sort(key=lambda r: r["size"], reverse=True)
    elif args.sort == "name":
        rows.sort(key=lambda r: r["name"])
    else:
        rows.sort(key=lambda r: r["address"])
    if args.limit:
        rows = rows[:args.limit]

    payload = {"mode": "funcs", "binary": args.binary, "count": len(rows),
               "total": total, "cfg_sec": round(t_cfg, 2), "functions": rows}
    ev.cap(total, len(rows))
    ev.assert_count(total, 1, "CFG 至少恢复 1 个函数")
    return payload


def _resolve_target(cfg, target):
    if target.lower().startswith("0x"):
        try:
            return cfg.kb.functions.get(int(target, 16))
        except ValueError:
            return None
    for f in cfg.kb.functions.values():
        if f.name == target:
            return f
    return None


def cmd_decompile(exe, args, ev):
    p, t_load = _project(args.binary, ev)
    cfg, t_cfg = _cfg(p, ev)
    func = _resolve_target(cfg, args.target)
    payload = {"mode": "decompile", "binary": args.binary, "target": args.target,
               "cfg_sec": round(t_cfg, 2)}
    if func is None:
        # 目标不可解析 = unknown, 不是 fail
        payload["error"] = "no function %r in CFG (%d functions)" % (
            args.target, len(cfg.kb.functions))
        ev.assert_unknown("目标函数可解析", payload["error"])
        return payload

    text, errs = _decompile_text(p, cfg, func)
    payload.update({
        "name": func.name, "address_hex": hex(func.addr),
        "size": getattr(func, "size", 0) or 0,
        "code": text or "",
        "source_lines": len((text or "").splitlines()),
        "source_chars": len(text or ""),
        "decompiler_errors": errs[:10],
    })
    ev.assert_nonempty(text, "反编译伪代码非空")
    ev.assert_count(len((text or "").splitlines()), 3, "伪代码行数 >= 3")
    if errs:
        ev.assert_note("反编译器报告了 %d 条错误(仅记录)" % len(errs), len(errs))
    if args.out:
        _ensure_parent(args.out)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text or "")
        payload["output"] = args.out
        ev.assert_file(args.out, "反编译结果落盘")
    return payload


def cmd_batch(exe, args, ev):
    if not args.out:
        print("batch 需要 --out DIR", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    p, t_load = _project(args.binary, ev)
    cfg, t_cfg = _cfg(p, ev)
    rows = _func_rows(cfg)
    total = len(rows)

    if args.filter:
        try:
            rx = re.compile(args.filter)
        except re.error as exc:
            print("--filter 不是合法正则: %s" % exc, file=sys.stderr)
            raise SystemExit(EXIT_USAGE)
        rows = [r for r in rows if rx.search(r["name"])]
    if args.min_size:
        rows = [r for r in rows if r["size"] >= args.min_size]
    rows.sort(key=lambda r: r["size"], reverse=True)
    if args.limit:
        rows = rows[:args.limit]

    os.makedirs(args.out, exist_ok=True)
    written, errors, chars, index = 0, 0, 0, []
    for r in rows:
        func = cfg.kb.functions.get(r["address"])
        if func is None:
            errors += 1
            index.append({**r, "error": "function vanished"})
            continue
        try:
            text, errs = _decompile_text(p, cfg, func)
        except Exception as exc:
            errors += 1
            index.append({**r, "error": "%s: %s" % (type(exc).__name__, exc)})
            continue
        if not (text or "").strip():
            errors += 1
            index.append({**r, "error": "empty code"})
            continue
        path = os.path.join(args.out, _safe_filename(r["name"], r["address_hex"]))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("// %s @ %s\n" % (r["name"], r["address_hex"]))
            fh.write(text)
        written += 1
        chars += len(text)
        index.append({**r, "file": os.path.basename(path),
                      "decompiler_errors": len(errs)})

    with open(os.path.join(args.out, "_index.json"), "w", encoding="utf-8") as fh:
        json.dump(index, fh, ensure_ascii=False, indent=2)

    payload = {"mode": "batch", "binary": args.binary, "output_dir": args.out,
               "cfg_sec": round(t_cfg, 2), "requested": len(rows),
               "decompiled": written, "errors": errors, "chars": chars,
               "total_before_limit": total, "files": written + 1}
    ev.cap(total, len(rows))
    ev.assert_count(written, 1, "至少落盘 1 个函数")
    if errors:
        ev.assert_note("有 %d 个函数没反编译出来(仅记录)" % errors, errors)
    if not args.envelope:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    return payload


def cmd_script(exe, args, ev):
    """跑用户脚本, 注入 p / cfg / proj / ARGS / OUT。"""
    if not args.target:
        print("script 需要 <user_script.py>", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    p, t_load = _project(args.binary, ev)
    cfg, t_cfg = _cfg(p, ev)
    ns = {"p": p, "proj": p, "cfg": cfg, "ARGS": dict(args.script_args or []),
          "OUT": args.out or "", "angr": _load_angr()}
    src = open(args.target, encoding="utf-8").read()
    payload = {"mode": "script", "binary": args.binary, "script": args.target,
               "cfg_sec": round(t_cfg, 2)}
    try:
        exec(compile(src, args.target, "exec"), ns)
        payload["ok"] = True
        payload["result"] = ns.get("RESULT")
        ev.record("用户脚本执行完成", "no exception", "no exception")
    except Exception as exc:
        import traceback
        payload["ok"] = False
        payload["fatal"] = "%s: %s" % (type(exc).__name__, exc)
        payload["traceback"] = traceback.format_exc()[-1500:]
        ev.record("用户脚本执行完成", payload["fatal"], "no exception")
    return payload


def cmd_raw(exe, args, ev):
    code = " ".join(args.extra or [])
    if not getattr(args, "raw_sep", False) or not code.strip():
        # 没有 `--` 时 argv[1:] 会被当成代码, `angr-batch raw notepad.exe`
        # 于是静默执行 `python -c "notepad.exe"` —— 静默误解比报错危险。
        print("raw 需要 -- <python 片段>", file=sys.stderr)
        raise SystemExit(2 if not args.envelope else EXIT_USAGE)
    run = run_backend([sys.executable, "-c", code], timeout=args.timeout)
    payload = {"mode": "raw", "exit_code": run.exit_code,
               "stdout": run.stdout, "stderr_tail": _tail(run.stderr)}
    ev.assert_note("python -c 退出码(仅记录,不是判据)", run.exit_code)
    if (run.stdout or "").strip():
        ev.record("逃生舱产出了 stdout", len(run.stdout), ">0")
    else:
        ev.assert_unknown("逃生舱产出了 stdout", "stdout 为空")
    return payload


# --------------------------------------------------------------------------- main

def main(argv=None):
    # 换解释器必须在任何 argparse/输出之前: 换过去后 argv 原样重放。
    reexec_with(ANGR_PY, "angr", REEXEC_FLAG)
    raw_argv = []
    argv = list(sys.argv[1:] if argv is None else argv)
    raw_sep = False
    if argv and argv[0] == "raw":
        if "--" in argv:
            i = argv.index("--")
            raw_argv = argv[i + 1:]
            argv = argv[:i]
            raw_sep = True
        else:
            raw_argv = argv[1:]
            argv = ["raw"]

    ap = UsageParser(
        prog="angr-batch", description="angr CFG + 反编译器 headless 驱动")
    ap.add_argument("mode", choices=list(VERBS))
    ap.add_argument("binary", nargs="?", default="")
    ap.add_argument("target", nargs="?", default="", help="函数名/0x 地址, 或 script 的脚本路径")
    ap.add_argument("--out")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--filter", default="")
    ap.add_argument("--min-size", type=int, default=0)
    ap.add_argument("--sort", default="addr", choices=["addr", "size", "name"])
    ap.add_argument("--script-arg", action="append", metavar="K=V")
    ap.add_argument("--envelope", action="store_true")
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--timeout", type=int, default=1800)
    args = ap.parse_args(argv)
    args.extra = raw_argv
    args.raw_sep = raw_sep
    args.script_args = []
    for kv in (args.script_arg or []):
        k, _, v = kv.partition("=")
        args.script_args.append((k, v))

    if args.mode in NEEDS_BINARY and not args.binary:
        print("%s 需要 <binary>" % args.mode, file=sys.stderr)
        return 2 if not args.envelope else EXIT_USAGE
    if args.mode in NEEDS_TARGET and not args.target:
        print("%s 需要 <目标函数名或 0x 地址>" % args.mode, file=sys.stderr)
        return 2 if not args.envelope else EXIT_USAGE
    if args.mode in NEEDS_SCRIPT and not args.target:
        print("script 需要 <user_script.py>", file=sys.stderr)
        return 2 if not args.envelope else EXIT_USAGE

    if args.mode in NEEDS_BINARY:
        if not os.path.exists(args.binary):
            print("输入不存在: %s" % args.binary, file=sys.stderr)
            return 3 if not args.envelope else EXIT_USAGE
        require_input(args.binary, "输入文件")

    try:
        _load_angr()
    except ImportError as exc:
        print("找不到 angr: %s\n本驱动必须用 angr-venv 的解释器运行:\n"
              "    C:\\Users\\20484\\tools\\angr-venv\\Scripts\\python.exe\n"
              "安装: uv pip install --python <venv>\\Scripts\\python.exe "
              "--index-url https://mirrors.aliyun.com/pypi/simple/ angr" % exc,
              file=sys.stderr)
        return 5 if not args.envelope else EXIT_USAGE

    angr = _load_angr()
    ev = Evidence(provider="angr", provider_version=getattr(angr, "__version__", "?"),
                  operation=args.mode, subject=args.binary or args.target or "angr",
                  authority=AUTHORITY_ARTIFACT)

    handlers = {"version": cmd_version, "info": cmd_info, "funcs": cmd_funcs,
                "decompile": cmd_decompile, "batch": cmd_batch,
                "script": cmd_script, "raw": cmd_raw}
    try:
        payload = handlers[args.mode]("angr", args, ev)
    except SystemExit:
        raise
    except Exception as exc:
        import traceback
        payload = {"mode": args.mode, "fatal": "unhandled: %s: %s" % (type(exc).__name__, exc),
                   "traceback": traceback.format_exc()[-1500:]}
        ev.assert_no_crash(exc, payload)

    payload.setdefault("_host", "angr venv cli")

    if args.out and args.mode not in ("decompile", "batch"):
        _ensure_parent(args.out)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        print("wrote %s" % args.out, file=sys.stderr)
    elif not args.envelope and args.mode != "batch":
        print(json.dumps(payload, ensure_ascii=False, indent=2))

    if args.envelope:
        return ev.emit(payload, raw=args.raw)

    if payload.get("fatal") or payload.get("error"):
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
