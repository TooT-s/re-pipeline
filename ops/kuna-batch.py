#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
headless kuna 驱动 —— Ghidra 反编译器的 Rust 重写版,收敛成 8 个动词 + 产物自证。

为什么要有这一层
----------------
kuna 是从 Ghidra 反编译器移植出去、之后独立分叉的 Rust 实现。它有三个和本栈
其它逆向器**完全不同**的性质,照抄 ida/ghidra/bn 那套判据会全盘误判:

1. **不需要"打开项目"**。IDA/Ghidra/BN 都要先加载并分析整个镜像
   (Ghidra 实测 38.3 s:15.2 s 导入 + 23.1 s 分析),kuna 把 SLEIGH 规格编进了
   二进制本身。实测 notepad.exe:单函数反编译 **0.30 s**、列 837 个函数 **0.29 s**、
   扫 1394 条字符串 **0.38 s**。
2. **help 走 stderr**。`kuna --help` 的 stdout 是**空的**,usage 全在 stderr。
   按"stdout 有没有内容"判断成败会全盘误判。
3. **退出码语义和 Ghidra 不同**:
   · 函数名不存在 → rc=1,但 stdout 里是**合法 JSON**,带 `error` 与 `count:0`
     (这是"目标不可解析",属 unknown,不是"驱动失败")
   · 输入文件不存在 → rc=2,stdout 为空(属用法/输入错)

所以本驱动把 rc / stdout JSON / 产物三者分开判定,rc 只记录不作判据。

MCP 侧探测不到、而本驱动能触到的能力
------------------------------------
· `decompile-all --jobs N`      一次加载、多函数并行反编译(MCP 侧只能一个一个来)
· `decompile-project`           直接产出 .c / .h / .asm 三件套
· `--option N V`                翻内部开关(如 compareform canonical),专为 LLM 调优
· `crypto` / `blobs` / `unpack` / `fid` / `flirt` / `rust-signatures`
                                内建特征识别与脱壳,任何 MCP 后端都没有
· `--mode reliable|aggressive|fast`  反编译激进度
· `--raw-image --target T --base VMA` 裸镜像(无 PE/ELF 头)分析

用法
----
    D:\\\\python.exe ops\\\\kuna-batch.py version
    ... info      <binary>
    ... functions <binary> [--filter RX] [--limit N] [--min-size N]
    ... decompile <binary> <name|0xaddr> [--addr] [--out FILE]
    ... batch     <binary> --out DIR [--limit N] [--filter RX] [--min-size N]
    ... strings   <binary> [--limit N] [--filter RX] [--min-len N]
    ... xrefs     <binary> --to <name|0xaddr> | --from <name|0xaddr>
    ... raw       -- <任意 kuna 子命令与参数>

退出码  0 成功 / 2 用法错 / 3 输入不存在 / 4 kuna 失败或产物不成立 / 5 找不到 kuna
        --envelope 后改用证据契约 0 pass / 1 fail / 2 partial|unknown / 3 用法错
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recli import (  # noqa: E402
    Evidence, run_backend, require_input,
    EXIT_USAGE, AUTHORITY_ARTIFACT,
    UsageParser,
)

VERBS = ("version", "info", "functions", "decompile", "batch", "strings", "xrefs", "raw",
         # ── 2026-12-21 补齐：kuna 有 22 个命令，适配器此前只接了 8 个 ──
         "crypto", "blobs", "fid", "flirt", "unpack", "decompile-all",
         "decompile-graph", "disassemble", "read", "raw-pcode")
NEEDS_BINARY = ("info", "functions", "decompile", "batch", "strings", "xrefs",
                "crypto", "blobs", "disassemble", "read", "raw-pcode",
                "decompile-all", "decompile-graph", "unpack", "flirt", "fid")
NEEDS_TARGET = ("decompile", "disassemble", "read", "raw-pcode")  # xrefs 用 --to/--from,不走位置参数(target)

# 纯 JSON 直通动词：kuna 输出 JSON，驱动只做透传 + 分页/过滤。
# 这些是把 kuna 22 个命令接进来的最小面（2026-12-21）。它们此前全部
# 落在适配器之外，于是 bethington 的 crypto/blobs/raw-pcode/unpack
# 等卖点在 kuna 里明明存在却调不到。
JSON_PASSTHROUGH = {
    "crypto":     ("crypto",       [],                              "算法/常量识别"),
    "blobs":      ("blobs",        [],                              "内嵌资源提取"),
    "fid":        ("fid",          [],                              "FID 库签名"),
    "flirt":      ("flirt",        [],                              "FLIRT 签名"),
    "unpack":     ("unpack",       [],                              "脱壳/解包"),
    "decompile-all": ("decompile-all", ["--coverage"],              "全量反编译"),
}

KUNA_CANDIDATES = [
    os.environ.get("KUNA", ""),
    r"C:\Users\20484\tools\kuna\kuna.exe",
    r"C:\Users\20484\tools\kuna\kuna-v1.1004-windows-x86_64\kuna.exe",
]

_VER_CACHE = {}


# --------------------------------------------------------------------------- 环境

def find_kuna():
    for cand in KUNA_CANDIDATES:
        if cand and os.path.isfile(cand):
            return cand
    return shutil.which("kuna")


def kuna_version(exe):
    if exe in _VER_CACHE:
        return _VER_CACHE[exe]
    run = run_backend([exe, "--version"], timeout=60)
    ver = ""
    m = re.search(r"kuna\s+([0-9][\w.\-]*)", (run.stdout or "") + "\n" + (run.stderr or ""),
                  re.IGNORECASE)
    if m:
        ver = m.group(1)
    _VER_CACHE[exe] = ver
    return ver


def _json_from_stdout(ev, text, claim):
    """stdout 文本 → JSON。

    注意:recli 的 `assert_json_parses(path, claim)` 是**产物自证**原语,
    收的是文件路径;这里判的是 subprocess 的 stdout 文本,所以单独实现一遍,
    但把同一条断言记进信封(observed 记解析结果的形状)。
    """
    if text is None or not text.strip():
        ev.record(claim, "empty stdout", "parsable JSON", verdict="unknown")
        return False, None
    try:
        data = json.loads(text)
    except Exception as exc:
        ev.record(claim, "parse error: %s" % exc, "parsable JSON", verdict="fail")
        return False, None
    n = len(data) if isinstance(data, dict) else 1
    ev.record(claim, "parsed %d keys" % n, "parsable JSON", verdict="pass")
    return True, data


def _safe_filename(name, addr_hex):
    """kuna 的函数名可能是 C++ 修饰名,压成可落盘的名字(Windows 255 字符上限)。"""
    base = re.sub(r"[^0-9A-Za-z_.\-]+", "_", name or "fn").strip("_") or "fn"
    base = re.sub(r"_{2,}", "_", base)
    if len(base) > 60:
        base = base[:60]
    return "%s_%s.c" % (base, (addr_hex or "0").replace("0x", ""))


# --------------------------------------------------------------------------- 子命令

def cmd_version(exe, args, ev):
    run = run_backend([exe, "--version"], timeout=60)
    ver = kuna_version(exe)
    payload = {"mode": "version", "kuna_version": ver, "entry": exe,
               "exit_code": run.exit_code,
               "stdout": (run.stdout or "").strip()[:200],
               "stderr": (run.stderr or "").strip()[:200]}
    ev.assert_nonempty(ver, "能取到 kuna 版本号")
    return payload


def cmd_info(exe, args, ev):
    """一次 functions --json 拿到函数数/命名函数数 —— 不反编译,几百毫秒。"""
    run = run_backend([exe, "functions", args.binary, "--json"], timeout=args.timeout)
    ok, data = _json_from_stdout(ev, run.stdout, "functions --json 是合法 JSON")
    payload = {"mode": "info", "binary": args.binary, "exit_code": run.exit_code}
    if not ok or not isinstance(data, dict):
        payload["error"] = "functions --json 不可解析"
        payload["stderr_tail"] = _tail(run.stderr)
        return payload
    fns = data.get("functions") or []
    named = [f for f in fns if not str(f.get("name", "")).startswith("sub_")]
    payload.update({
        "count": data.get("count"),
        "total": data.get("total"),
        "named_functions": len(named),
        "sample": [{"address_hex": f.get("address_hex"), "name": f.get("name"),
                    "size": f.get("size")} for f in fns[:5]],
        "binary_bytes": os.path.getsize(args.binary),
        "sha256": _sha256(args.binary),
    })
    ev.assert_count(data.get("count") or 0, 1, "至少发现 1 个函数")
    return payload


def cmd_functions(exe, args, ev):
    argv = [exe, "functions", args.binary, "--json"]
    if args.filter:
        argv += ["--filter", args.filter]
    if args.min_size:
        argv += ["--min-size", str(args.min_size)]
    if args.limit:
        argv += ["--limit", str(args.limit)]
    run = run_backend(argv, timeout=args.timeout)
    ok, data = _json_from_stdout(ev, run.stdout, "functions --json 是合法 JSON")
    payload = {"mode": "functions", "binary": args.binary, "exit_code": run.exit_code}
    if not ok or not isinstance(data, dict):
        payload["error"] = "functions --json 不可解析"
        payload["stderr_tail"] = _tail(run.stderr)
        return payload
    fns = data.get("functions") or []
    payload.update({
        "count": len(fns),
        "total": data.get("total"),
        "functions": [{"address_hex": f.get("address_hex"), "name": f.get("name"),
                       "size": f.get("size"), "aliases": f.get("aliases") or []}
                      for f in fns],
    })
    # data["total"] 是 kuna 自己报的上游全量(实测 --limit 1/3 时恒为 565,
    # 而 count 跟着 limit 变)。total 这一半是对的, 缺的是 returned ——
    # 单参让 caps.truncated 恒 None。
    ev.cap(data.get("total"), len(fns))
    ev.assert_count(len(fns), 1, "至少返回 1 个函数")
    return payload


def _decompile_argv(exe, args, binary, target, addr):
    argv = [exe, "decompile", binary, target, "--json"]
    if addr:
        argv.append("--addr")
    for opt in (args.opt or []):
        argv += ["--option"] + list(opt)
    if args.dmode:
        argv += ["--mode", args.dmode]
    return argv


def _flow_warns(warnings):
    """从 kuna 的 warning 列表里挑出"控制流没还原"那一类。

    只认 kuna 自己给出的 kind，不猜 message 措辞：
      unmapped-flow  → 控制流走到了没有被映射的地址，跳转表没被还原
      unsupported-*  → 这类语义 kuna 明确表示没处理

    实测反例（不可用）：`branch-flip`（if/else 两支交换，等价变换）和
    `no-return`（子程序不返回）在正常的 Go 函数上到处都是，把它们算进来
    会让每个函数都被判成 unknown，断言就失去区分力了。
    """
    out = []
    for w in warnings or []:
        if not isinstance(w, dict):
            continue
        if str(w.get("kind", "")).startswith(("unmapped-flow", "unsupported-")):
            out.append(w)
    return out


def cmd_decompile(exe, args, ev):
    is_addr = args.addr or args.target.lower().startswith("0x")
    run = run_backend(_decompile_argv(exe, args, args.binary, args.target, is_addr),
                      timeout=args.timeout)
    payload = {"mode": "decompile", "binary": args.binary, "target": args.target,
               "exit_code": run.exit_code}
    ok, data = _json_from_stdout(ev, run.stdout, "decompile --json 是合法 JSON")
    if not ok or not isinstance(data, dict):
        payload["fatal"] = "decompile --json 不可解析"
        payload["stderr_tail"] = _tail(run.stderr)
        return payload

    fns = data.get("functions") or []
    if not fns:
        # 目标不可解析 —— 这是 unknown,不是 fail
        payload["error"] = data.get("error") or "no function returned"
        payload["stderr_tail"] = _tail(run.stderr)
        ev.assert_unknown("目标函数可解析", payload["error"])
        return payload

    f = fns[0]
    code = f.get("code") or ""
    warnings = f.get("warnings") or []
    payload.update({
        "name": f.get("name"),
        "address_hex": f.get("address_hex"),
        "size": f.get("size"),
        "language": data.get("language"),
        "code": code,
        "source_lines": len(code.splitlines()),
        "source_chars": len(code),
        "warnings": warnings,
    })
    ev.assert_nonempty(code, "反编译伪代码非空")
    ev.assert_count(len(code.splitlines()), 3, "伪代码行数 >= 3")

    # 伪代码非空 ≠ 伪代码可信。kuna #1157 的那类样本（两张 byte→dword 间接
    # 跳转表）在 1.1014 上不会挂死，但会给出**错**结果：实测 615 行输出里
    # 控制流被导到 0x189b90066 这种完全跑偏的地址，而 `switch` 的判别式用了
    # 寄存器、查表算出的值从头到尾没被使用。这类输出如果只断言"非空/行数>=3"
    # 就会静默通过，下游看到的是一份看起来正常、其实读不出原意的伪代码。
    #
    # 判据用 kuna 自己给出的 warning 类别，不自己猜：
    #   unmapped-flow  → 控制流走到了没有被映射的地址，跳转表没被还原
    #   unsupported-*  → 这类语义 kuna 明确表示没处理
    # 有一条就登记 unknown（不是 fail：工具确实产出了东西，但"可信"这个前提
    # 没建立，不能当 pass）。数量一并记进 observed，便于判断严重程度。
    flow_warn = _flow_warns(warnings)
    if flow_warn:
        kinds = sorted({w.get("kind") for w in flow_warn})
        first = flow_warn[0].get("message") or ""
        payload["flow_warnings"] = len(flow_warn)
        ev.assert_unknown(
            "反编译控制流完整（跳转表已还原）",
            f"{len(flow_warn)} 条 {','.join(kinds)}；首条: {first[:160]}")
    else:
        ev.assert_note("反编译控制流完整（跳转表已还原）", "0 条 flow warning")

    if args.out:
        _ensure_parent(args.out)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(code)
        payload["output"] = args.out
        ev.assert_file(args.out, "反编译结果落盘")
    return payload


def cmd_batch(exe, args, ev):
    if not args.out:
        print("batch 需要 --out DIR", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    argv = [exe, "decompile-all", args.binary, "--json", "--sort", "size"]
    if args.filter:
        argv += ["--filter", args.filter]
    if args.min_size:
        argv += ["--min-size", str(args.min_size)]
    if args.limit:
        argv += ["--limit", str(args.limit)]
    run = run_backend(argv, timeout=args.timeout)

    payload = {"mode": "batch", "binary": args.binary, "exit_code": run.exit_code,
               "output_dir": args.out}
    ok, data = _json_from_stdout(ev, run.stdout, "decompile-all --json 是合法 JSON")
    if not ok or not isinstance(data, dict):
        payload["fatal"] = "decompile-all --json 不可解析"
        payload["stderr_tail"] = _tail(run.stderr)
        return payload

    fns = data.get("functions") or []
    os.makedirs(args.out, exist_ok=True)
    written, errors, chars, index = 0, 0, 0, []
    for f in fns:
        code = f.get("code") or ""
        name = f.get("name") or "fn"
        addr_hex = f.get("address_hex") or "0x0"
        if f.get("error") or not code.strip():
            errors += 1
            index.append({"name": name, "address_hex": addr_hex,
                          "error": f.get("error") or "empty code"})
            continue
        path = os.path.join(args.out, _safe_filename(name, addr_hex))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("// %s @ %s\n" % (name, addr_hex))
            fh.write(code)
        written += 1
        chars += len(code)
        index.append({"name": name, "address_hex": addr_hex,
                      "file": os.path.basename(path)})

    with open(os.path.join(args.out, "_index.json"), "w", encoding="utf-8") as fh:
        json.dump(index, fh, ensure_ascii=False, indent=2)

    payload.update({
        "requested": len(fns),
        "decompiled": written,
        "errors": errors,
        "chars": chars,
        "total_before_limit": data.get("count"),
        "files": written + 1,
    })
    # data["count"] 是 kuna 自己报的**上游总数**(payload 里已存成
    # total_before_limit 佐证), 所以 total 这一半本来是对的; 缺的是 returned ——
    # 单参让 caps.truncated 恒 None(None = 不知道, 不是没截断)。
    ev.cap(data.get("count"), written)
    ev.assert_count(written, 1, "至少落盘 1 个函数")
    if errors:
        ev.assert_note("有 %d 个函数反编译出错(仅记录,不是判据)" % errors, errors)
    if not args.envelope:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    return payload


def cmd_passthrough(exe, args, ev):
    """JSON 直通动词的通用实现。

    这些命令 kuna 自己就输出 JSON，驱动不该重造结构：只做
    (1) 组装 argv、(2) 解析、(3) 按 --limit 截断、(4) 记断言。
    失败时把 stderr 尾巴带回去，不伪造空结果。
    """
    spec = JSON_PASSTHROUGH.get(args.mode)
    if not spec:
        return {"mode": args.mode, "fatal": "no passthrough spec"}
    subcmd, extra, desc = spec

    argv = [exe, subcmd]
    if args.binary:
        argv.append(args.binary)
    if args.target:
        argv.append(args.target)
    argv += extra
    if subcmd not in ("fid", "flirt"):
        argv.append("--json")
    if args.section:
        argv += ["--section", args.section]
    if args.kind:
        argv += ["--kind", args.kind]
    if args.filter:
        argv += ["--algorithm", args.filter]
    if args.out:
        argv += ["-o", args.out]
    for pair in (args.opt or []):
        argv += ["--option", pair[0], pair[1]]

    run = run_backend(argv, timeout=args.timeout)
    payload = {"mode": args.mode, "binary": args.binary, "description": desc,
               "exit_code": run.exit_code}
    ok, data = _json_from_stdout(ev, run.stdout, "%s 输出 JSON" % subcmd)
    if not ok or not isinstance(data, dict):
        payload["fatal"] = "%s 输出不可解析" % subcmd
        payload["stderr_tail"] = _tail(run.stderr)
        payload["stdout_tail"] = _tail(run.stdout)
        return payload

    payload.update(data)
    payload["mode"] = args.mode
    n = data.get("count")
    if isinstance(n, int):
        ev.assert_count(n, 0, "%s 返回计数" % subcmd)
    return payload


def cmd_disassemble(exe, args, ev):
    """反汇编（target 必填）。"""
    argv = [exe, "disassemble", args.binary, args.target, "--json"]
    if args.addr:
        argv.append("--addr")
    if args.limit:
        argv += ["--count", str(args.limit)]
    run = run_backend(argv, timeout=args.timeout)
    payload = {"mode": "disassemble", "binary": args.binary, "target": args.target,
               "exit_code": run.exit_code}
    ok, data = _json_from_stdout(ev, run.stdout, "disassemble 输出 JSON")
    if not ok or not isinstance(data, dict):
        payload["fatal"] = "disassemble 输出不可解析"
        payload["stderr_tail"] = _tail(run.stderr)
        return payload
    payload.update(data)
    payload["mode"] = "disassemble"
    return payload


def cmd_read(exe, args, ev):
    """十六进制视图（target 必填）。"""
    argv = [exe, "read", args.binary, args.target, "--json"]
    if args.addr:
        argv.append("--addr")
    if args.limit:
        argv += ["--count", str(args.limit)]
    run = run_backend(argv, timeout=args.timeout)
    payload = {"mode": "read", "binary": args.binary, "target": args.target,
               "exit_code": run.exit_code}
    ok, data = _json_from_stdout(ev, run.stdout, "read 输出 JSON")
    if not ok or not isinstance(data, dict):
        payload["fatal"] = "read 输出不可解析"
        payload["stderr_tail"] = _tail(run.stderr)
        return payload
    payload.update(data)
    payload["mode"] = "read"
    return payload


def cmd_raw_pcode(exe, args, ev):
    """P-code（Ghidra 风格中间表示）。"""
    argv = [exe, "raw-pcode", args.binary, args.target, "--json"]
    if args.addr:
        argv.append("--addr")
    if args.limit:
        argv += ["--count", str(args.limit)]
    run = run_backend(argv, timeout=args.timeout)
    payload = {"mode": "raw-pcode", "binary": args.binary, "target": args.target,
               "exit_code": run.exit_code}
    ok, data = _json_from_stdout(ev, run.stdout, "raw-pcode 输出 JSON")
    if not ok or not isinstance(data, dict):
        payload["fatal"] = "raw-pcode 输出不可解析"
        payload["stderr_tail"] = _tail(run.stderr)
        return payload
    payload.update(data)
    payload["mode"] = "raw-pcode"
    return payload


def cmd_decompile_graph(exe, args, ev):
    """调用图导出（dot/graph）。"""
    out = args.out or ""
    argv = [exe, "decompile-graph", args.binary]
    if out:
        argv += ["-o", out]
    if args.limit:
        argv += ["--max-fn-seconds", str(args.limit)]
    run = run_backend(argv, timeout=args.timeout)
    payload = {"mode": "decompile-graph", "binary": args.binary,
               "out": out, "exit_code": run.exit_code,
               "stdout_tail": _tail(run.stdout),
               "stderr_tail": _tail(run.stderr)}
    if run.exit_code != 0:
        payload["fatal"] = "decompile-graph 失败"
    elif out and os.path.isfile(out):
        payload["graph_bytes"] = os.path.getsize(out)
        ev.record("graph 文件已生成", "exists", "exists")
    return payload


def cmd_strings(exe, args, ev):
    """字符串常量。

    两个实测校准:
    1. 走 `--json` 而不是解析 TSV —— JSON 的键是 `text`(不是 `value`),
       还自带 `section` / `nul_terminated` / `xrefs_count` / `functions`。
    2. **默认 `--termination nul`**。kuna 默认 `any` 会把 `.text` 里的机器码
       当 ASCII 字符串报出来 —— notepad.exe 实测 433 条里 29 条来自 `.text`,
       首三条是 `\\$ UVWATAUAVAWH` 这种 x86 前缀字节;加 `--termination nul`
       后 `.text` 归零、只剩 390 条真字面量,`Unknown exception` 这类才有意义。
       要那种"任意字节收尾"的原始扫描,显式传 `--termination any`。
    """
    argv = [exe, "strings", args.binary, "--json",
            "--min-length", str(args.min_len), "--termination", args.termination]
    if args.encoding:
        argv += ["--encoding", args.encoding]
    if args.section:
        argv += ["--section", args.section]
    run = run_backend(argv, timeout=args.timeout)
    ok, data = _json_from_stdout(ev, run.stdout, "strings --json 是合法 JSON")
    payload = {"mode": "strings", "binary": args.binary, "exit_code": run.exit_code,
               "termination": args.termination}
    if not ok or not isinstance(data, dict):
        payload["fatal"] = "strings --json 不可解析"
        payload["stderr_tail"] = _tail(run.stderr)
        return payload

    rows = data.get("strings") or []
    total = data.get("count") or len(rows)
    if args.filter:
        try:
            rx = re.compile(args.filter)
        except re.error as exc:
            print("--filter 不是合法正则: %s" % exc, file=sys.stderr)
            raise SystemExit(EXIT_USAGE)
        rows = [r for r in rows if rx.search(r.get("text") or "")]
    if args.limit:
        rows = rows[:args.limit]

    payload.update({
        "string_total": total,
        "count": len(rows),
        "strings": [{"address_hex": r.get("address_hex"),
                     "section": r.get("section"),
                     "length": r.get("length"),
                     "xrefs_count": r.get("xrefs_count"),
                     "text": r.get("text")} for r in rows],
    })
    ev.cap(total, len(rows))
    ev.assert_count(total, 1, "抽到 >=1 条字符串常量")
    return payload


def cmd_xrefs(exe, args, ev):
    if not (args.to or args.from_addr):
        print("xrefs 需要 --to 或 --from", file=sys.stderr)
        # 旧契约里用法错是 2, 证据契约里是 3 —— 不能无条件抛 EXIT_USAGE(=3),
        # 否则不带 --envelope 的自动化会把「参数没写」当成「输入不存在」。
        raise SystemExit(2 if not args.envelope else EXIT_USAGE)
    target = args.to or args.from_addr
    direction = "--to" if args.to else "--from"
    argv = [exe, "xrefs", args.binary, direction, target, "--json"]
    if args.kind:
        argv += ["--kind", args.kind]
    run = run_backend(argv, timeout=args.timeout)
    ok, data = _json_from_stdout(ev, run.stdout, "xrefs --json 是合法 JSON")
    payload = {"mode": "xrefs", "binary": args.binary, "target": target,
               "direction": direction.lstrip("-"), "exit_code": run.exit_code}
    if not ok or not isinstance(data, dict):
        payload["fatal"] = "xrefs --json 不可解析"
        payload["stderr_tail"] = _tail(run.stderr)
        return payload
    xr = data.get("xrefs") or []
    payload.update({
        "count": len(xr),
        "coverage": data.get("coverage"),
        "xrefs": [{"address_hex": x.get("address_hex"), "kind": x.get("kind"),
                   "from_address_hex": x.get("from_address_hex"),
                   "to_address_hex": x.get("to_address_hex"),
                   "from_function": (x.get("from_function") or {}).get("name"),
                   "to_function": (x.get("to_function") or {}).get("name")}
                  for x in xr],
    })
    # data["count"] 是 kuna 自己报的上游总数。返回的是 len(xr) ——
    # 两者通常相等, 但只有都登记了 truncated 才会是 False 而不是 None。
    ev.cap(data.get("count"), len(xr))
    ev.assert_note("交叉引用条数(仅记录,0 条也可能是真的)", len(xr))
    return payload


def cmd_raw(exe, args, ev):
    extra = list(args.extra or [])
    if not getattr(args, "raw_sep", False) or not extra:
        # 没有 `--` 时 `argv[1:]` 连 binary 一起吞进 extra, 于是
        # `kuna-batch raw notepad.exe` 变成 `kuna notepad.exe` —— 它会跑、
        # 会返回 0, 但分析根本没发生。这是「静默成功」, 必须拦。
        print("raw 需要 -- <kuna 子命令 与 参数>", file=sys.stderr)
        raise SystemExit(2 if not args.envelope else EXIT_USAGE)
    run = run_backend([exe] + extra, timeout=args.timeout)
    payload = {"mode": "raw", "argv": extra, "exit_code": run.exit_code,
               "stdout": run.stdout, "stderr_tail": _tail(run.stderr)}
    ev.assert_note("kuna 退出码(仅记录,不是判据)", run.exit_code)
    if (run.stdout or "").strip():
        ev.record("kuna 产出了 stdout", len(run.stdout), ">0")
    else:
        ev.assert_unknown("kuna 产出了 stdout", "stdout 为空,只有 stderr")
    return payload


# --------------------------------------------------------------------------- 工具

def _ensure_parent(path):
    """`--out ops/logs/x/one.c` 时把 ops/logs/x 建出来。

    第一版漏了这一步,实测直接 FileNotFoundError 并被 main 的兜底
    记成 fatal —— 那是驱动自己的错,不该算 kuna 的失败。
    """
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


# --------------------------------------------------------------------------- main

def main(argv=None):
    # raw 动词要把 `--` 之后的参数原样交给 kuna。argparse.REMAINDER 会连
    # `--out` 这类本驱动自己的 flag 一起吞掉,所以这里手工切一次。
    raw_argv = []
    raw_sep = False
    argv = list(sys.argv[1:] if argv is None else argv)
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
        prog="kuna-batch", description="kuna（Ghidra 反编译器的 Rust 分支）headless 驱动")
    ap.add_argument("mode", choices=list(VERBS))
    ap.add_argument("binary", nargs="?", default="")
    ap.add_argument("target", nargs="?", default="")
    ap.add_argument("--out", help="结果写文件(decompile)或目录(batch)")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--filter", default="")
    ap.add_argument("--min-len", type=int, default=6)
    ap.add_argument("--min-size", type=int, default=0)
    ap.add_argument("--addr", action="store_true", help="target 当作地址而不是函数名")
    ap.add_argument("--to", default="", help="xrefs: 谁引用它")
    ap.add_argument("--from-addr", dest="from_addr", default="", help="xrefs: 它引用了谁")
    ap.add_argument("--kind", default="", help="xrefs: call,jump,data,read,write,pointer")
    ap.add_argument("--dmode", default="", choices=["", "auto", "reliable", "aggressive", "fast"])
    ap.add_argument("--termination", default="nul", choices=["nul", "any"],
                    help="strings: nul=只取 NUL 结尾的字面量(推荐);any=kuna 默认,会混入机器码")
    ap.add_argument("--encoding", default="", choices=["", "ascii", "utf8", "utf16", "all"])
    ap.add_argument("--section", default="", help="strings: 只扫指定段,如 .rdata")
    ap.add_argument("--opt", action="append", metavar="NAME VALUE", nargs=2,
                    help="--option NAME VALUE,可重复")
    ap.add_argument("--envelope", action="store_true")
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--kuna", help="kuna.exe 路径")
    args = ap.parse_args(argv)
    args.extra = raw_argv
    args.raw_sep = raw_sep

    if args.mode in NEEDS_BINARY and not args.binary:
        print("%s 需要 <binary>" % args.mode, file=sys.stderr)
        return 2 if not args.envelope else EXIT_USAGE
    if args.mode in NEEDS_TARGET and not args.target:
        print("%s 需要 <目标函数名或地址>" % args.mode, file=sys.stderr)
        return 2 if not args.envelope else EXIT_USAGE
    if args.mode == "raw" and not args.extra:
        print("raw 需要 -- <kuna 子命令 与 参数>", file=sys.stderr)
        return 2 if not args.envelope else EXIT_USAGE

    if args.mode in NEEDS_BINARY:
        if not os.path.exists(args.binary):
            print("输入不存在: %s" % args.binary, file=sys.stderr)
            return 3 if not args.envelope else EXIT_USAGE
        require_input(args.binary, "输入文件")

    exe = find_kuna()
    if not exe:
        hint = ("找不到 kuna.exe。候选:\n" +
                "\n".join("    %s" % c for c in KUNA_CANDIDATES if c) +
                "\n或设环境变量 KUNA=<kuna.exe 路径>\n"
                "下载: https://github.com/Noelo-Lab/kuna/releases (windows-x86_64 zip)")
        print(hint, file=sys.stderr)
        return 5 if not args.envelope else EXIT_USAGE

    ver = kuna_version(exe)
    ev = Evidence(provider="kuna", provider_version=ver, operation=args.mode,
                  subject=args.binary or args.target or "kuna", authority=AUTHORITY_ARTIFACT)

    handlers = {"version": cmd_version, "info": cmd_info, "functions": cmd_functions,
                "decompile": cmd_decompile, "batch": cmd_batch, "strings": cmd_strings,
                "xrefs": cmd_xrefs, "raw": cmd_raw,
                # ── 2026-12-21 补齐 ──
                "crypto": cmd_passthrough, "blobs": cmd_passthrough,
                "fid": cmd_passthrough, "flirt": cmd_passthrough,
                "unpack": cmd_passthrough, "decompile-all": cmd_passthrough,
                "decompile-graph": cmd_decompile_graph,
                "disassemble": cmd_disassemble, "read": cmd_read,
                "raw-pcode": cmd_raw_pcode}
    try:
        payload = handlers[args.mode](exe, args, ev)
    except SystemExit:
        raise
    except Exception as exc:
        import traceback
        payload = {"mode": args.mode, "fatal": "unhandled: %s" % exc,
                   "traceback": traceback.format_exc()[-1500:]}
        ev.assert_no_crash(exc, payload)

    payload.setdefault("_host", "kuna cli")
    payload["_provider_version"] = ver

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
