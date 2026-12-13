#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ops/gh-mcp.py —— `ops/gh-batch.py` 的 stdio MCP 外壳（6 个结构化工具）。

    ⚠ 这里只是外壳，一条判定逻辑都没有。

        搜索 / 爬取 / 拉取  →  ops/gh-batch.py    search / crawl / plan / clone / fetch / rate
        网络与判据内核      →  ops/gh_batch_lib.py Transport / bisect_crawl / codeload

本文件只做四件事：

    1. 把 MCP 参数翻成 `gh-batch.py` 的 argv（**不重算**任何阈值、退避、窗口切分）
    2. 起一个子进程，stdout 单独捕获（MCP 的 JSON-RPC 只走本进程 stdout）
    3. 解析 CLI 的 `--envelope` 输出，按它自己的 verdict 归一化
    4. 归一化成统一返回 {ok,tool,verdict,stop_reason,evidence,payload,rows,...}

## 为什么是独立外壳而不是把 CLI 改造成 MCP

`gh-batch.py` 的 gate 有 428 条断言、11 个变异体全杀，全部针对 **CLI 契约**
（argv 形态、退出码 0/1/2/3、`--envelope` 的字段名）。把网络内核搬进 MCP 会
让那套判据同时失效——它们验的是 argv 层面的事实。外壳法把风险限制在「参数翻译」
这一层，那层可以用自己的 gate 单独打。

## 三条不许抹平的语义

- **退出码 1 是结论 fail，不是工具坏了。** `gh-batch.py` 的 1 = 断言 fail
  （例如 crawl 真的被拦），2 = partial/unknown，3 = 用法错。只有进程起不来、
  超时、或 stdout 不是 JSON 才是 MCP 层的真错误（`ok:false` + `stage`）。
- **`stop_reason` 必须原样透出。** `complete` / `quota` / `secondary_limit` /
  `transport` / `capped` / `incomplete` 是「这次到底收全了没有」的唯一诚实来源。
  外壳不许把它折叠成一个布尔。
- **stdout 可能为空而退出码非零。** 实测 `query ""` → exit 3、stdout 0 字节、
  只有 stderr。所以解析失败时要把 stderr 一起交出来，不能只说「没解析出来」。

阈值、退避、窗口二分全部留在 `gh_batch_lib`；这里只搬它已经打印的结论。

## 与 restack 的关系（两条路，别混）

    stack_mcp 的 cli-* 后端  = 把 CLI 的动词暴露成 stack_call 的 passthrough
    本文件                    = 把 CLI 包成独立 MCP server，工具名自己起

两者不互斥，但**不要同时注册**：同一件事两个入口，哪个是权威会立刻变模糊。
本文件的 6 个工具是「面向 agent 的形状」（参数已归一、默认 `--print-rows`），
stack 那条是「面向脚本的透传」（argv 原样）。选一个。

## 注册（~/.claude.json，overall-mcp 扫描器实时发现，无需重启 DSH）

    "gh": {
      "type": "stdio",
      "command": "D:\\python.exe",
      "args": ["C:\\Users\\20484\\Documents\\Default Project\\ops\\gh-mcp.py"]
    }

必须用 `D:\\python.exe`：系统 python 没有 `mcp` 包（实测 ModuleNotFoundError），
而 `gh-batch.py` 本身是纯 stdlib，两个解释器都能跑它。
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "ops" / "gh-batch.py"

PREVIEW_CAP = 2400          # 单条行/文本的截断上限；超限自曝，不静默
ROWS_CAP = 200              # 默认最多回 200 行，超出截断并报 total
DEFAULT_TIMEOUT = 240       # crawl 会跑几十秒；240 够一次 40 请求的爬取


def _pick_python() -> str:
    """挑一个能跑 CLI 的解释器。

    本进程自己已经在 mcp 里跑着，所以 sys.executable 一定可用。且 gh-batch.py
    是纯 stdlib，用哪个解释器都一样。
    """
    return sys.executable or "python"


PYTHON = _pick_python()


def _log(msg: str) -> None:
    """日志一律 stderr —— stdout 是 JSON-RPC 的通道，写一个字节都会毁掉协议。"""
    sys.stderr.write("[gh-mcp] %s\n" % msg)
    sys.stderr.flush()


def _import_mcp():
    last = None
    for attempt in (1, 2):
        try:
            import mcp.types as _types
            from mcp.server import Server as _server_cls
            from mcp.server.stdio import stdio_server as _stdio
            return _types, _server_cls, _stdio
        except Exception as exc:                       # noqa: BLE001
            last = exc
            _log("mcp 导入失败(第 %d 次):%s: %s" % (attempt, type(exc).__name__, exc))
            stale = [m for m in list(sys.modules)
                     if m == "mcp" or m.startswith(("mcp.", "pydantic"))]
            for name in stale:
                sys.modules.pop(name, None)
    raise SystemExit("mcp 无法导入:%s: %s" % (type(last).__name__, last))


types, Server, stdio_server = _import_mcp()


class ShellError(Exception):
    """外壳层的真错误；stage 只允许 spawn / timeout / parse。"""

    def __init__(self, stage: str, message: str):
        super().__init__(message)
        self.stage = stage
        self.message = message


def _fail(tool: str, stage: str, message: str, **extra) -> dict:
    out = {"ok": False, "tool": tool, "error": str(message), "stage": stage}
    out.update({k: v for k, v in extra.items() if v is not None})
    return out


def _cap(text, limit: int = PREVIEW_CAP):
    """超限截断并自曝 —— capped 不许静默。返回 (text, truncated, original_len)。"""
    s = "" if text is None else str(text)
    if len(s) <= limit:
        return s, False, len(s)
    return s[:limit], True, len(s)


# ── 跑一次 CLI 并解析 ──────────────────────────────────────────────────────

_EXIT_VERDICT = {0: "pass", 1: "fail", 2: "unknown", 3: "usage"}


def _run_cli(verb: str, argv: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """起 gh-batch.py，返回 {exit, stdout, stderr, envelope, payload, verdict}。

    真错误只在三处抛 ShellError：起不来 / 超时 / 有退出码但 stdout 非 JSON。
    退出码非零本身**不是**错误 —— 它是结论。
    """
    if not CLI.is_file():
        raise ShellError("spawn", "找不到 CLI:%s" % CLI)
    cmd = [PYTHON, str(CLI), verb] + [str(a) for a in argv]
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(ROOT),
            stdin=subprocess.DEVNULL,      # 否则子进程可能读走 MCP 的字节
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired:
        raise ShellError("timeout", "gh-batch.py %s 超过 %ds 未返回" % (verb, timeout))
    except FileNotFoundError as exc:
        raise ShellError("spawn", "解释器起不来:%s" % exc)
    except OSError as exc:
        raise ShellError("spawn", "%s: %s" % (type(exc).__name__, exc))

    out = proc.stdout.decode("utf-8", "replace")
    err = proc.stderr.decode("utf-8", "replace")
    code = proc.returncode

    envelope = payload = None
    if out.strip():
        try:
            envelope = json.loads(out)
            payload = envelope.get("payload") if isinstance(envelope, dict) else None
        except json.JSONDecodeError as exc:
            # 有输出但不是 JSON：这是 parse 层真错误，别假装成结论。
            raise ShellError("parse", "stdout 不是 JSON(%s);前 400 字节:%s"
                             % (exc, out[:400]))
    else:
        # 实测某些路径（EXIT_USAGE、行文件读不出）stdout 为空、只在 stderr 说话。
        # 那不是解析失败，是 CLI 明确拒绝执行 —— 交回去，别自己编结论。
        if code != 0:
            return {
                "exit": code,
                "stdout": "",
                "stderr": err,
                "envelope": None,
                "payload": None,
                "verdict": _EXIT_VERDICT.get(code, "unknown"),
                "no_stdout": True,
            }
        raise ShellError("parse", "exit=0 但 stdout 为空;stderr:%s" % err[:400])

    verdict = envelope.get("verdict") if isinstance(envelope, dict) else None
    if verdict not in ("pass", "fail", "partial", "unknown"):
        verdict = _EXIT_VERDICT.get(code, "unknown")

    return {
        "exit": code,
        "stdout": out,
        "stderr": err,
        "envelope": envelope,
        "payload": payload,
        "verdict": verdict,
    }


def _envelope_digest(env) -> dict:
    """把信封裁成 agent 真正用得到的部分。

    完整信封的元数据每次几百 token，而 agent 只关心 verdict / stop_reason /
    失败断言。所以这里只留骨架，明细留在 CLI 的 evidence_id 里可复查。
    """
    if not isinstance(env, dict):
        return {}
    caps = env.get("caps") or {}
    timing = env.get("timing") or {}
    asserts = env.get("assertions") or []
    failed = [
        {"claim": a.get("claim"), "observed": a.get("observed"), "expect": a.get("expect")}
        for a in asserts if isinstance(a, dict) and a.get("verdict") == "fail"
    ]
    return {
        "evidence_id": env.get("evidence_id"),
        "verdict": env.get("verdict"),
        "confidence": env.get("confidence"),
        "authority": env.get("authority"),
        "operation": env.get("operation"),
        "counts": {
            "returned": caps.get("returned"),
            "total": caps.get("total"),
            "truncated": caps.get("truncated"),
            "assertions": caps.get("assertions"),
        },
        "assertions_total": len(asserts),
        "assertions_failed": failed[:8],
        "elapsed_s": timing.get("elapsed_s"),
        "timed_out": timing.get("timed_out"),
        "limitations": (env.get("limitations") or [])[:8],
    }


def _rows_of(payload) -> list:
    """不同动词把行放在不同键里；统一取出来。"""
    if not isinstance(payload, dict):
        return []
    for key in ("rows", "results", "items"):
        v = payload.get(key)
        if isinstance(v, list):
            return v
    return []


def _shape(tool: str, res: dict, want_rows: bool, rows_cap: int = ROWS_CAP) -> dict:
    """把一次 CLI 结果归一化成 MCP 返回。"""
    payload = res.get("payload") or {}
    rows = _rows_of(payload)
    total_rows = len(rows)

    out = {
        "ok": True,
        "tool": tool,
        "verdict": res.get("verdict"),
        "exit": res.get("exit"),
        "stop_reason": payload.get("stop_reason"),
        "evidence": _envelope_digest(res.get("envelope")),
    }

    # payload 去掉 rows（下面单独给，避免同一份数据进两次）
    slim = {k: v for k, v in payload.items() if k not in ("rows", "results", "items")}
    out["payload"] = slim

    if want_rows and rows:
        capped = rows[:rows_cap]
        out["rows"] = capped
        out["rows_shown"] = len(capped)
        out["rows_total"] = total_rows
        if len(capped) < total_rows:
            out["rows_truncated"] = True
            out["rows_hint"] = ("只回了前 %d 条（共 %d）；要全部请提 rows_cap 或直接跑 CLI"
                                % (len(capped), total_rows))
    elif rows:
        out["rows_total"] = total_rows
        out["rows_hint"] = "行未随附（want_rows=false）；需要数据请传 rows=1"

    if res.get("no_stdout"):
        out["note"] = "CLI 未输出 JSON（明确拒绝执行），stderr 见下"
        err, trunc, _ = _cap(res.get("stderr"))
        out["stderr"] = err
        if trunc:
            out["stderr_truncated"] = True

    # stderr 里有诊断（限流原因、降级记录），别丢
    err = (res.get("stderr") or "").strip()
    if err and not res.get("no_stdout"):
        capped_err, trunc, _ = _cap(err)
        out["stderr"] = capped_err
        if trunc:
            out["stderr_truncated"] = True

    return out


def _argv(args: dict, mapping: dict) -> list:
    """按 mapping 把 MCP 参数翻成 argv。

    值为 None / "" / False 的**不下发** —— 让 CLI 用自己的默认值，别在这里
    复制一份默认值（复制就是第二份真相，改一处必忘另一处）。
    """
    argv = []
    for key, flag in mapping.items():
        val = args.get(key)
        if val is None or val == "" or val is False:
            continue
        if isinstance(val, bool):
            if val:
                argv.append(flag)
        else:
            argv.extend([flag, str(val)])
    return argv


# ── 六个工具的实现 ────────────────────────────────────────────────────────

_SEARCH_MAP = {
    "per_page": "--per-page",
    "pages": "--pages",
    "sort": "--sort",
    "order": "--order",
    "min_stars": "--min-stars",
    "limit": "--limit",
    "out": "--out",
    "interval_ms": "--interval-ms",
    "http_timeout": "--http-timeout",
}


def _tool_search(args: dict) -> dict:
    """一次或几页搜索。适合 ≤1000 条；更多请用 crawl。"""
    query = str(args.get("query") or "").strip()
    if not query:
        return _fail("gh_search", "parse", "query 不能为空")
    kind = str(args.get("kind") or "repos")
    argv = list(_argv(args, _SEARCH_MAP))
    if kind and kind != "repos":
        argv.extend(["--kind", kind])
    argv.append("--print-rows")           # 不然只回计数，等于没数据
    argv.append("--envelope")
    argv.append(query)

    res = _run_cli("search", argv, timeout=int(args.get("timeout") or DEFAULT_TIMEOUT))
    return _shape("gh_search", res,
                  want_rows=bool(args.get("rows", True)),
                  rows_cap=int(args.get("rows_cap") or ROWS_CAP))


_CRAWL_MAP = {
    "min_stars": "--min-stars",
    "max_requests": "--max-requests",
    "window_pages": "--window-pages",
    "per_page": "--per-page",
    "index_dir": "--index-dir",
    "out": "--out",
    "interval_ms": "--interval-ms",
    "http_timeout": "--http-timeout",
}


def _tool_crawl(args: dict) -> dict:
    """越过 1000 条上限的穷举爬取（star 窗口二分）。最贵的动词。"""
    query = str(args.get("query") or "").strip()
    if not query:
        return _fail("gh_crawl", "parse", "query 不能为空")
    argv = list(_argv(args, _CRAWL_MAP))
    argv.append("--print-rows")
    argv.append("--envelope")
    argv.append(query)

    # crawl 会跑几十秒到几分钟：超时按 max_requests 估，但不低于默认值
    budget = int(args.get("timeout") or 0)
    if not budget:
        budget = max(DEFAULT_TIMEOUT, int(args.get("max_requests") or 40) * 12)
    res = _run_cli("crawl", argv, timeout=budget)
    return _shape("gh_crawl", res,
                  want_rows=bool(args.get("rows", True)),
                  rows_cap=int(args.get("rows_cap") or ROWS_CAP))


def _tool_clone(args: dict) -> dict:
    """批量拉仓库。git 优先，网络窗口关闭时降级 codeload tar.gz。"""
    repos = args.get("repos")
    repo = str(args.get("repo") or "").strip()
    from_file = str(args.get("from_file") or "").strip()

    if isinstance(repos, list):
        spec = ",".join(str(r) for r in repos if str(r).strip())
    else:
        spec = str(repos or "").strip()
    if not (spec or repo or from_file):
        return _fail("gh_clone", "parse", "需要 repos（列表或逗号串）、repo 或 from_file 之一")

    flags = []
    if args.get("dest"):
        flags.extend(["--dest", str(args["dest"])])
    if args.get("ref"):
        flags.extend(["--ref", str(args["ref"])])
    for key, flag in (("depth", "--depth"), ("filter_spec", "--filter-spec"),
                      ("timeout", "--timeout")):
        if args.get(key) not in (None, ""):
            flags.extend([flag, str(args[key])])
    for key, flag in (("bare", "--bare"), ("single_branch", "--single-branch"),
                      ("archive_only", "--archive-only"),
                      ("no_archive_fallback", "--no-archive-fallback"),
                      ("force", "--force"), ("dry_run", "--dry-run")):
        if args.get(key):
            flags.append(flag)
    if from_file:
        flags.extend(["--from", from_file])
    if repo and not spec:
        spec = repo

    flags.append("--print-rows")
    flags.append("--envelope")
    if spec:
        flags.append(spec)

    budget = max(DEFAULT_TIMEOUT, int(args.get("timeout") or 300))
    res = _run_cli("clone", flags, timeout=budget)
    return _shape("gh_clone", res, want_rows=True)


def _tool_fetch(args: dict) -> dict:
    """单仓库元数据 + README（不落盘）。"""
    repo = str(args.get("repo") or "").strip()
    if not repo:
        return _fail("gh_fetch", "parse", "repo 不能为空（owner/name[@ref]）")
    flags = []
    if args.get("ref"):
        flags.extend(["--ref", str(args["ref"])])
    if args.get("dest"):
        flags.extend(["--dest", str(args["dest"])])
    flags.append("--print-rows")
    flags.append("--envelope")
    flags.append(repo)

    res = _run_cli("fetch", flags, timeout=int(args.get("timeout") or DEFAULT_TIMEOUT))
    return _shape("gh_fetch", res, want_rows=True)


def _tool_plan(args: dict) -> dict:
    """先看一个查询串会花多少请求，再决定要不要真跑。

    纯本地计算（窗口切分），不发网络请求 —— 所以最安全，适合先探路。
    """
    query = str(args.get("query") or "").strip()
    if not query:
        return _fail("gh_plan", "parse", "query 不能为空")
    flags = []
    for key, flag in (("min_stars", "--min-stars"), ("pages", "--pages"),
                      ("per_page", "--per-page"), ("max_requests", "--max-requests"),
                      ("window_pages", "--window-pages")):
        if args.get(key) not in (None, "", 0):
            flags.extend([flag, str(args[key])])
    if args.get("hi") is not None:
        flags.extend(["--hi", str(args["hi"])])
    flags.append("--print-rows")
    flags.append("--envelope")
    flags.append(query)

    res = _run_cli("plan", flags, timeout=60)
    return _shape("gh_plan", res, want_rows=True)


def _tool_rate(args: dict) -> dict:
    """配额与 token 状态。**不要循环调用** —— 看 retry_after_ms 再决定等多久。"""
    flags = ["--envelope"]
    if args.get("token_file"):
        flags.extend(["--token-file", str(args["token_file"])])
    res = _run_cli("rate", flags, timeout=60)
    return _shape("gh_rate", res, want_rows=False)


HANDLERS = {
    "gh_search": _tool_search,
    "gh_crawl": _tool_crawl,
    "gh_clone": _tool_clone,
    "gh_fetch": _tool_fetch,
    "gh_plan": _tool_plan,
    "gh_rate": _tool_rate,
}


# ── 工具声明 ──────────────────────────────────────────────────────────────

_COMMON_ROWS = {
    "rows_cap": {"type": "integer", "default": ROWS_CAP,
                 "description": "最多回多少行（默认 200）；超出会截断并报 rows_total"},
    "rows": {"type": "boolean", "default": True,
             "description": "是否随附行数据；false 时只回计数"},
    "timeout": {"type": "integer",
                "description": "子进程超时秒数；不填按动词给默认（search 240 / clone 300）"},
}

TOOL_SPECS = [
    types.Tool(
        name="gh_search",
        description=(
            "GitHub 搜索（仓库/代码/issue/commit），一页或多页。单查询受 API 1000 条上限约束——"
            "要更多请用 gh_crawl。返回 rows（默认前 200 条）、verdict、stop_reason。"
            "stop_reason=complete 才是收全了；quota/secondary_limit/transport/capped/incomplete "
            "都意味着没收全，别当成「总共就这么多」。"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "query": {"type": "string",
                          "description": "GitHub 查询串，如 'language:python stars:>1000'"},
                "kind": {"type": "string", "enum": ["repos", "code", "issues", "commits"],
                         "default": "repos", "description": "搜什么"},
                "per_page": {"type": "integer", "description": "每页条数（≤100）"},
                "pages": {"type": "integer", "default": 1, "description": "翻几页"},
                "sort": {"type": "string", "description": "stars/forks/updated 等"},
                "order": {"type": "string", "enum": ["asc", "desc"]},
                "min_stars": {"type": "integer", "description": "星标下界（会拼进查询串）"},
                "limit": {"type": "integer", "description": "返回行数上限"},
                "out": {"type": "string", "description": "把行写成 JSONL 的路径"},
                "http_timeout": {"type": "integer", "description": "单请求超时秒"},
                "interval_ms": {"type": "integer", "description": "请求间隔毫秒"},
                **_COMMON_ROWS,
            },
            "required": ["query"],
        },
    ),
    types.Tool(
        name="gh_crawl",
        description=(
            "穷举爬取，越过 GitHub 搜索 API 的 1000 条硬上限：按 star 区间二分切窗口，"
            "直到覆盖到下界。实测 language:python stars>=5000 收到 2377 条、0 重复。"
            "最贵的动词（几十秒到几分钟），先用 gh_plan 估算请求数。"
            "必须检查 stop_reason：transport 表示网络窗口关闭（IP 级间歇封锁），"
            "等而不是重试；quota 表示额度耗尽，看 retry_after_ms。"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "基础查询串（不要自带 star 区间）"},
                "min_stars": {"type": "integer", "description": "星标下界，爬到这儿停"},
                "max_requests": {"type": "integer", "default": 40,
                                 "description": "请求总数硬上限，防止失控"},
                "window_pages": {"type": "integer", "default": 1,
                                 "description": "每个窗口取几页"},
                "per_page": {"type": "integer", "description": "每页条数（大页易被截断，库会自动降级）"},
                "index_dir": {"type": "string",
                              "description": "落盘索引目录；出现过就写入 index.json"},
                "out": {"type": "string", "description": "把行写成 JSONL 的路径"},
                "http_timeout": {"type": "integer"},
                "interval_ms": {"type": "integer"},
                **_COMMON_ROWS,
            },
            "required": ["query"],
        },
    ),
    types.Tool(
        name="gh_clone",
        description=(
            "批量拉仓库源码。git clone 优先，失败或指定 archive_only 时降级 "
            "codeload tar.gz（无 .git，不能在里头 git log/branch）。"
            "本机实测：git 对 GitHub 可用但不可靠（会 21109 ms 连接超时），批量场景用 "
            "archive_only=true 更快更稳。@ref 对两条路径都生效。"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "repos": {"type": "array", "items": {"type": "string"},
                          "description": "仓库列表，如 ['owner/a', 'owner/b@v1.2.0']"},
                "repo": {"type": "string", "description": "单个 owner/name[@ref]（repos 的简写）"},
                "from_file": {"type": "string", "description": "从 JSONL/JSON 读仓库清单"},
                "dest": {"type": "string", "description": "落盘根目录"},
                "ref": {"type": "string", "description": "分支/标签/commit"},
                "depth": {"type": "integer", "default": 1, "description": "0 = 全历史"},
                "archive_only": {"type": "boolean", "default": False,
                                 "description": "跳过 git，直接 codeload tar.gz（批量推荐）"},
                "no_archive_fallback": {"type": "boolean", "default": False},
                "force": {"type": "boolean", "description": "已存在也重拉"},
                "dry_run": {"type": "boolean", "description": "只报计划不落盘"},
                "bare": {"type": "boolean"},
                "single_branch": {"type": "boolean"},
                "filter_spec": {"type": "string", "description": "如 blob:none 做部分克隆"},
                "timeout": {"type": "integer", "description": "单个仓库超时秒"},
            },
        },
    ),
    types.Tool(
        name="gh_fetch",
        description=(
            "取单个仓库的元数据与 README（不落盘、不 clone）。"
            "比 clone 轻得多；先看 README 判断值不值得拉源码时用这个。"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "owner/name[@ref]"},
                "ref": {"type": "string"},
                "dest": {"type": "string", "description": "落盘目录（可选）"},
                "timeout": {"type": "integer"},
            },
            "required": ["repo"],
        },
    ),
    types.Tool(
        name="gh_plan",
        description=(
            "**纯本地**估算一个 crawl 查询会怎么切窗口、花多少请求 —— 不发任何网络请求。"
            "跑 crawl 之前先用它探路，避免为了看数字烧配额。"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "min_stars": {"type": "integer"},
                "hi": {"type": "integer", "description": "星标上界（闭区间）"},
                "pages": {"type": "integer"},
                "per_page": {"type": "integer"},
                "max_requests": {"type": "integer"},
                "window_pages": {"type": "integer"},
            },
            "required": ["query"],
        },
    ),
    types.Tool(
        name="gh_rate",
        description=(
            "GitHub 配额与 token 状态。**不要循环调用** —— 返回里的 retry_after_ms "
            "是唯一诚实的等待依据；反复打 /rate 只会更快触发二级限流。"
        ),
        inputSchema={
            "type": "object",
            "properties": {"token_file": {"type": "string"}},
        },
    ),
]

app = Server(
    "gh",
    version="0.1.0",
    instructions=(
        "GitHub 批量搜索/爬取/拉取外壳：内核在 ops/gh-batch.py（9 动词语义）、"
        "网络层在 ops/gh_batch_lib.py。判定逻辑一条都没搬过来。"
        "结论强度看 verdict + stop_reason：verdict=pass 且 stop_reason=complete "
        "才算真的收全；exit 1 是结论 fail（不是工具坏了），exit 3 是用法错。"
    ),
)


@app.list_tools()
async def _list_tools():
    return TOOL_SPECS


@app.call_tool(validate_input=False)
async def _call_tool(name: str, arguments):
    args = arguments if isinstance(arguments, dict) else {}
    handler = HANDLERS.get(name)
    if handler is None:
        payload = _fail(name, "parse", "未知工具 %r;可用:%s"
                        % (name, ", ".join(HANDLERS)))
    else:
        try:
            payload = await asyncio.to_thread(handler, args)
        except ShellError as exc:
            payload = _fail(name, exc.stage, exc.message)
        except Exception as exc:                       # noqa: BLE001
            payload = _fail(name, "parse", "未预期异常:%s: %s"
                            % (type(exc).__name__, exc))
    _log("%s: ok=%s verdict=%s stop=%s exit=%s"
         % (name, payload.get("ok"), payload.get("verdict"),
            payload.get("stop_reason"), payload.get("exit")))
    return [types.TextContent(type="text",
                              text=json.dumps(payload, ensure_ascii=False))]


async def _serve() -> None:
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


def main() -> int:
    _log("root=%s cli=%s python=%s" % (ROOT, CLI, PYTHON))
    if not CLI.is_file():
        _log("致命:找不到 %s —— 所有工具都会以 stage=spawn 失败" % CLI)
    if not shutil.which(PYTHON) and not os.path.isfile(PYTHON):
        _log("警告:解释器 %r 不可用" % PYTHON)
    try:
        asyncio.run(_serve())
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
