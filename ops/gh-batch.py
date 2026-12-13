# -*- coding: utf-8 -*-
"""gh-batch.py — GitHub 批量搜索 / 抓取 / 仓库拉取驱动（headless，带证据信封）。

## 这个驱动解决什么

本栈已有的 GitHub 能力是三类，各自有明确的缺口：

| 上游 | 能做什么 | 缺口 |
|---|---|---|
| `dsh-github-repo-search` | 单次查询，最多 100 条，带错误建议 | 一次一页；无多查询、无跨页、无去重聚合 |
| `dsh-free-search` 的 `platform_search` | 匿名打一次 `/search/repositories` | 无 token（10 req/min）；只回 5 条 |
| `dsh-overall-mcp` 的 `crawlGithubRepos` | 星标窗口二分绕过 1000 条上限 | 只服务它自己的索引；不可独立调用、不出证据信封 |
| `ops/re_ghsurvey.py` | CDP 读 HTML，不吃 API 配额 | 慢、要 Edge；结构化程度低 |

这个驱动把三样东西接起来：**二分的算法**（overall-mcp 的思路）+ **统一的错误
翻译**（dsh-github-repo-search 的思路）+ **可复现的证据信封**（本工作区 recli
契约）。算法与判据都在 `ops/gh_batch_lib.py` 里，本文件只做参数映射与断言。

## 五个动词

    search   <kind> <q>          单查询多页（kind ∈ repos/code/issues/commits/users）
    crawl    <q>                 星标窗口二分「大量抓取」，绕开 1000 条上限
    index    --index-dir D       增量索引：并入（--rows-from）/ 统计 / 列出
    clone    --from F            把索引里的仓库批量 clone 下来（深度/裸库/预算）
    fetch    <owner/name>        下 zipball，带 sha256 与断点续传

辅助：`query`（只看拼出来的 q）、`plan`（只算请求预算）、`rate`（配额与凭据）、
`token`（凭据来源，不打印密钥）。

## 判据纪律（AGENTS.md §0.4）

* **`truncated` 绝不默认 False**。`caps.total` 来自上游 `total_count`，
  `caps.returned` 是本驱动真拿到的行数；两个数不齐就留 None。
* **`stop_reason` 是结论的一部分**。`complete` 才是「抓全了」；`budget`/
  `quota`/`floor`/`tie` 都是**诚实的半份**，必须让消费方看见。
* **请求数是硬证据**。`requests` 与 `--max-requests` 一起进 payload，
  否则「抓到 800 条」和「只打了 3 个请求」无法对账。
* **凭据只记指纹**，前 4 位 + sha256 前 12 位，不落盘原文。
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
try:
    from _utf8 import pin_utf8
    pin_utf8()
except Exception:                                                    # noqa: BLE001
    pass

from recli import (                                                  # noqa: E402
    UsageParser, Evidence, run_backend, require_input,
    EXIT_PASS, EXIT_FAIL, EXIT_PARTIAL, EXIT_USAGE,
    AUTHORITY_ARTIFACT, AUTHORITY_OBSERVED,
)
import gh_batch_lib as L                                            # noqa: E402

PROG = "gh-batch"
VERSION = "1.0"


class RowFileError(Exception):
    """行文件读不出可用行。

    单独一个类而不是 `return []`：空列表与「文件坏了」在调用方长得一模一样，
    而它们的后果完全不同 —— 前者是合法的空输入，后者会让索引静默停在旧状态。
    实测过一次：`crawl --out x.json`（写 JSONL）再 `index --rows-from x.json`，
    旧版按扩展名分流把 `.json` 当整文件 JSON 解析失败、返回 []，结果报
    `added: 0` 而不报错，472 条数据凭空消失。
    """

VERBS = ("search", "crawl", "index", "clone", "fetch", "query", "plan",
         "rate", "token")

DEFAULT_INDEX = os.path.join(_HERE, "..", "tmp", "gh-index", "index.json")
DEFAULT_DEST = os.path.join(_HERE, "..", "tmp", "gh-clones")


# ── 公共：构造一次带节流与凭据的 Transport ────────────────────────────────

# 真正把行写到 `--out` 的动词。其余动词的 `--out` 必须**显式拒绝**而不是
# 静默忽略 —— 全局参数被接受却没生效，用户会以为数据落盘了。这和 2026-12-11
# 修过的 `--index-dir` 是同一个病（见 cmd_query 里的注释）。
OUT_VERBS = ("search", "crawl")


def preflight_out(args, ev=None):
    """在打网络之前确认 `--out` 写得进去，并确认这个动词**真的用** `--out`。

    2026-12-11 实测的真实浪费：`crawl --out "tmp/scrape/python>=1000.jsonl"`
    （`>` 是 Windows 非法文件名字符）跑满 220 次请求、约 6 分钟、消耗 12288 条
    抓取配额，最后在落盘时抛 `OSError: [Errno 22]`，一个字节都没留下。
    抓取预算和配额都不可重放，所以这个检查必须在 `build_transport` 之前做。
    """
    out = getattr(args, "out", "") or ""
    if not out:
        return None
    verb = getattr(args, "verb", "")
    if verb and verb not in OUT_VERBS:
        # 不是「忽略这个参数」，而是「这个动词不产出可导出的行」。
        # 静默忽略会让用户对着一个不存在的文件排查半天（实测：rate
        # 被 ---out 之后会创建 0 字节文件，因为预检 open(path,"a") 建了它）。
        msg = ("%s 动词不写 --out（只有 %s 会把行导出成 JSONL）—— "
               "要留证据请加 --envelope，或用 --raw 拿完整 JSON"
               % (verb, "/".join(OUT_VERBS)))
        if ev is not None:
            ev.assert_unknown("--out 适用性", msg)
        print(msg, file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    try:
        return L.check_writable_path(out, "--out", probe_only=True)
    except ValueError as exc:
        if ev is not None:
            ev.assert_unknown("输出路径可写", str(exc))
        print(str(exc), file=sys.stderr)
        raise SystemExit(EXIT_USAGE)


def build_transport(args, ev):
    """把 CLI 参数翻译成一个 Transport，并把凭据来源记进证据。

    `--interval-ms` 给 0 表示「不节流」——那只在 `search` 单查询时有意义。
    crawl 默认会按 token 有无取 lib 里的官方间隔（search 30/min vs 10/min），
    因为二分一次要打几十个请求，节流不够就是 403。
    """
    token, source, trail = L.resolve_token(
        explicit=getattr(args, "token", None) or None,
        token_file=getattr(args, "token_file", None) or None,
    )
    for t in trail:
        ev.assert_note("凭据探测轨迹", t)
    fp = L.token_fingerprint(token)
    if fp.get("present"):
        ev.assert_note("凭据", "来源=%s 长度=%d 指纹=%s"
                       % (source, fp["len"], fp["fp"]))
    else:
        # 匿名是合法状态（10 req/min、code search 不可用），不是失败
        ev.assert_note("凭据", "未找到 token —— 匿名模式（search 10/min、code search 关闭）")
        ev.limit("匿名模式：GitHub 的 code search 需要 token，会比较差/不可用")

    interval = getattr(args, "interval_ms", -1)
    if interval is None or interval < 0:
        interval = L.default_interval_ms("search", bool(token))
    limiter = L.RateLimiter(interval)
    tr = L.Transport(token=token, timeout=getattr(args, "http_timeout", 30),
                     cache_ttl_s=getattr(args, "cache_ttl", 60), limiter=limiter)
    tr._token_source = source
    return tr, limiter


def _rows_out(rows, limit):
    if limit and limit > 0:
        return rows[:limit]
    return rows


def _emit_rows(payload, args):
    """写 --out（JSONL）或把行塞进 payload。行多时默认不打印全文。"""
    rows = payload.get("rows") or []
    out = getattr(args, "out", "") or ""
    if out:
        L.write_jsonl(out, rows)
        payload["out"] = out
        payload["out_bytes"] = os.path.getsize(out) if os.path.exists(out) else 0
        return
    if not getattr(args, "print_rows", False):
        payload.pop("rows", None)
        payload["rows_omitted"] = len(rows)
        # **不要覆盖已有的 hint。** 先前的 hint 可能是 `classify_status` 翻出来的
        # 拒绝原因（例如 422 "Search text is required when searching commits"），
        # 而「行未打印」只是排版说明。一行说明覆盖掉一条诊断信息，会让 422 看着
        # 像「查到了 0 条」——这正是本库头禁止的那种「错误没有翻成可执行建议」。
        print_note = "行未打印：加 --print-rows 或 --out <file.jsonl>"
        prev = payload.get("hint")
        payload["hint"] = ("%s；%s" % (prev, print_note)) if prev else print_note


# ── search：单查询多页 ────────────────────────────────────────────────────

def cmd_search(_verb, args, ev):
    kind = args.kind or "repos"
    if kind not in L.SEARCH_KINDS:
        print("kind 必须是 %s 之一" % "/".join(sorted(L.SEARCH_KINDS)), file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    preflight_out(args, ev)
    tr, _lim = build_transport(args, ev)

    pages = max(1, int(args.pages or 1))
    per_page = min(max(1, int(args.per_page or L.PER_PAGE_MAX)), L.PER_PAGE_MAX)
    raw = []
    per_page_seen = []
    total = None
    incomplete = False
    stop_reason = "complete"
    stop_detail = None
    retry_ms = None
    requests = 0

    for page in range(1, pages + 1):
        try:
            res = L.search_page(tr, kind, args.query, page=page, per_page=per_page,
                                sort=args.sort or None, order=args.order or None)
        except L.AuthStop as exc:
            stop_reason = "auth"
            stop_detail = str(exc)
            ev.assert_unknown("查询被凭据拒绝", str(exc))
            break
        except L.QuotaStop as exc:
            # 用 QuotaStop.stop_reason（单一真源），不看消息里有没有「限流」二字 ——
            # 那个猜测三个方向全错（5xx 风暴→invalid、真限流→invalid、二级限流→invalid）。
            stop_reason = exc.stop_reason
            stop_detail = str(exc)
            retry_ms = exc.retry_after_ms
            ev.assert_note("在第 %d 页停止" % page, str(exc))
            break
        requests += 1
        if total is None:
            total = res["total"]
        incomplete = incomplete or res["incomplete"]
        items = res["items"] or []
        per_page_seen.append({"page": page, "items": len(items)})
        for it in items:
            row = L.norm_row(kind, it)
            if row is not None:
                raw.append(row)
        if len(items) < per_page:
            break

    rows, dropped = L.dedupe_rows(raw)
    # GitHub 自己说的「这份结果不完整」必须进 stop_reason。
    # 它不是「我少翻了几页」，是**上游承认索引没建完**：此时 total_count 都不可信，
    # 更不能报 complete。这一条以前只被塞进 payload 而没人读，于是
    # incomplete_results=true 照样写「在 N 页内取完」。
    # 位置很关键：必须在 payload 构造**之前**改，否则 payload 里仍是 complete。
    if stop_reason == "complete" and incomplete:
        stop_reason = "incomplete"
        stop_detail = "GitHub 自报 incomplete_results=true（上游索引未完成）"
    payload = {
        "verb": "search", "kind": kind, "query": args.query,
        "sort": args.sort or None, "order": args.order or None,
        "pages_requested": pages, "per_page": per_page,
        "page_sizes": per_page_seen,
        "collected": len(raw), "unique": len(rows), "duplicates": dropped,
        "requests": requests, "stop_reason": stop_reason,
        "retry_after_ms": retry_ms, "incomplete_results": incomplete,
        "rate": {"cache_hits": tr.cache_hits, "requests": tr.requests},
        "rows": _rows_out(rows, args.limit),
    }
    # 把「为什么停」写进 payload，而不只是证据信封 —— 看输出的人比看证据的人多。
    # `commits` 的 422 是**固定的语法限制**（GitHub 要求 commits 检索必须带自由
    # 文本词，纯 qualifier 一律拒），所以这里直接把改法说出来，而不是只说「失败」。
    if stop_detail:
        tip = ""
        if stop_reason == "invalid" and kind == "commits":
            tip = (" —— commits 检索必须带一个自由文本词（如 `fix parse` 而不是"
                   "只写 `repo:owner/name`），这是 GitHub 的硬限制；要按仓库列提交"
                   "请用 repos/issues/code 检索，或直接调 /repos/<owner>/<name>/commits")
        elif stop_reason == "invalid" and kind == "users":
            tip = (" —— users 检索只接受用户维度限定符（如 `type:user`、"
                   "`location:china`、`repos:>100`），`repo:`/`path:` 这类代码限定符"
                   "对 users 不适用")
        payload["hint"] = "停止原因 %s：%s%s" % (stop_reason, stop_detail, tip)
    ev.cap(total, len(payload["rows"]))
    ev.assert_count(requests, 1, "至少打出一个请求")
    if stop_reason == "complete":
        ev.assert_note("抓取完整性", "在 %d 页内取完（每页 %d 条）" % (requests, per_page))
    else:
        ev.assert_unknown("抓取完整性", "停止原因=%s（半份结果，不是全集）" % stop_reason)
        ev.truncated(True)
    # 1000 条上限：翻页本身也会撞墙
    if total is not None and total > 1000:
        ev.limit("上游 total_count=%d 超过 Search API 的 1000 条上限，"
                 "纯翻页拿不全 —— 用 crawl 走星标窗口二分" % total)
    _emit_rows(payload, args)
    return payload


# ── crawl：星标窗口二分 ───────────────────────────────────────────────────

def cmd_crawl(_verb, args, ev):
    kind = args.kind or "repos"
    if kind != "repos":
        ev.limit("crawl 的二分只对 repos 有效（需要 stars 维度）；kind=%s 将退化为单窗口"
                 % kind)
    preflight_out(args, ev)
    tr, _lim = build_transport(args, ev)

    def fetch_page(q, page, per_page):
        return L.search_page(tr, kind, q, page=page, per_page=per_page,
                            sort="stars" if kind == "repos" else None,
                            order="desc" if kind == "repos" else None)

    windows = []

    def on_progress(w):
        windows.append(w)

    min_stars = max(0, int(args.min_stars or 0))
    res = L.bisect_crawl(
        args.query, fetch_page, kind=kind, min_stars=min_stars,
        max_requests=max(1, int(args.max_requests or 40)),
        per_page=min(max(1, int(args.per_page or L.PER_PAGE_MAX)), L.PER_PAGE_MAX),
        window_pages=max(1, int(args.window_pages or 1)),
        on_progress=on_progress,
    )

    payload = {
        "verb": "crawl", "kind": kind, "query": args.query,
        "min_stars": min_stars, "max_requests": res["max_requests"],
        "requests": res["requests"],
        "collected": res["collected"], "unique": res["unique"],
        "duplicates": res["duplicates"],
        "windows": res["windows"], "truncations": res["truncations"],
        "stop_reason": res["stop_reason"], "retry_after_ms": res["retry_after_ms"],
        "rate": {"cache_hits": tr.cache_hits, "requests": tr.requests},
        "rows": _rows_out(res["rows"], args.limit),
    }

    # caps：total 取「所有窗口报到的最大 total」的累加近似 —— 但那个数不可靠
    # （窗口重叠）。这里用 requests/stop_reason 讲清楚，不用假 total。
    ev.assert_count(res["requests"], 1, "至少打出一个请求")
    ev.assert_count(len(res["rows"]), 1, "至少抓到一条")
    ev.cap(None, len(payload["rows"]))
    sr = res["stop_reason"]
    if sr == "complete":
        ev.assert_note("抓取完整性", "二分收敛：%d 个请求、%d 个窗口内取完"
                       % (res["requests"], len(res["windows"])))
    else:
        detail = {"budget": "请求预算用完", "quota": "被限流", "auth": "凭据被拒",
                  "floor": "星标下界触底", "tie": "同一档星标挤满窗口",
                  "no-window-dimension": "该 kind 没有可切分维度",
                  "no-stars": "窗口无星标字段", "exhausted": "页已取空"}.get(sr, sr)
        ev.assert_unknown("抓取完整性", "停止原因=%s（%s）—— 不是全集" % (sr, detail))
        ev.truncated(True)
    for t in res["truncations"]:
        ev.limit("未取完: %s (窗口 %s, total=%s)"
                 % (t.get("reason"), t.get("window"), t.get("total")))
    if res["retry_after_ms"]:
        ev.limit("被限流，建议 %.0f 秒后重试" % (res["retry_after_ms"] / 1000.0))

    # 可选：并入增量索引
    if args.index_dir:
        merged = _merge_into_index(args.index_dir, res["rows"], ev)
        payload["index"] = merged

    _emit_rows(payload, args)
    return payload


# ── index：增量索引 ───────────────────────────────────────────────────────

def _index_path(index_dir):
    d = index_dir or DEFAULT_INDEX
    if d.lower().endswith(".json"):
        return d
    return os.path.join(d, "index.json")


def _merge_into_index(index_dir, rows, ev):
    path = _index_path(index_dir)
    prev = (L.load_json(path, {}) or {}).get("rows") or []
    now_ms = int(__import__("time").time() * 1000)
    merged = L.merge_index_rows(
        prev, rows, now_ms=now_ms,
        keep_ms=int(os.environ.get("GH_INDEX_KEEP_MS", 30 * 86400 * 1000)),
        max_rows=int(os.environ.get("GH_INDEX_MAX_ROWS", 20000)),
    )
    L.save_json(path, {"rows": merged["rows"], "updated": now_ms,
                       "tool": "%s/%s" % (PROG, VERSION)})
    ev.assert_note("索引合并",
                   "before=%d added=%d after=%d evicted=%d dropped=%d"
                   % (merged["before"], merged["added"], merged["after"],
                      merged["evicted"], merged["dropped"]))
    return {"path": path, "before": merged["before"], "added": merged["added"],
            "after": merged["after"], "evicted": merged["evicted"],
            "dropped": merged["dropped"]}


def cmd_index(_verb, args, ev):
    path = _index_path(args.index_dir)
    if args.rows_from:
        require_input(args.rows_from, "行文件")
        try:
            rows = _read_rows(args.rows_from)
        except RowFileError as exc:
            # 行文件读不出可用行时**必须**给非零退出，不能当空输入继续：
            # 那样会写出一个「合并成功但 0 条新增」的假结果。
            ev.assert_unknown("行文件可读", str(exc))
            print("读不出行文件: %s" % exc, file=sys.stderr)
            raise SystemExit(EXIT_FAIL)
        ev.assert_count(len(rows), 1, "输入行文件至少一条")
        out = _merge_into_index(args.index_dir, rows, ev)
        return {"verb": "index", "action": "merge", **out}

    data = L.load_json(path, None)
    if data is None:
        ev.assert_unknown("索引存在", "没有索引文件: %s" % path)
        return {"verb": "index", "action": "stat", "path": path, "exists": False,
                "hint": "先跑 crawl --index-dir，或用 index --rows-from 并入既有行文件"}

    rows = data.get("rows") or []
    by_kind = {}
    for r in rows:
        k = (r or {}).get("kind") or "?"
        by_kind[k] = by_kind.get(k, 0) + 1
    top = sorted(rows, key=L.default_sort_key)[:max(0, int(args.limit or 10))]
    ev.assert_file(path, "索引文件可读")
    ev.assert_count(len(rows), 0, "索引行数")
    ev.cap(len(rows), len(rows))
    return {
        "verb": "index", "action": "stat", "path": path, "exists": True,
        "rows": len(rows), "by_kind": by_kind,
        "updated": data.get("updated"), "tool": data.get("tool"),
        "size_bytes": os.path.getsize(path) if os.path.exists(path) else 0,
        "top": [{"full_name": r.get("full_name"), "stars": r.get("stars"),
                 "lang": r.get("lang")} for r in top],
    }


def _read_rows(path):
    """读回行文件 —— **按内容判格式，不按扩展名**。

    这里原本按 `.jsonl/.ndjson` 后缀分流，于是 `crawl --out x.json`（写出的其实是
    JSONL）再 `index --rows-from x.json` 就永远得 `added: 0`：`.json` 走进了
    `load_json`，解析失败返回 default，行被静默吞掉。
    实测：`tmp/crawl_py2.json` 首行是合法 row 对象，`index --rows-from` 却报
    `{"before":0,"added":0,"after":0}` —— 静默吞数据比报错危险得多。

    现在的顺序：先试整文件 JSON（对象/数组），失败再逐行解析；两种都不成或
    一条行都没解析出来，就 **抛 RowFileError** 而不是返回空列表。
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        raise RowFileError("读不了行文件 %s: %s" % (path, exc)) from exc

    # 1) 整个文件就是一个 JSON 值（crawl 的 summary 对象、或纯数组）
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, list):
        rows = [r for r in data if isinstance(r, dict)]
        if rows:
            return rows
    if isinstance(data, dict):
        for key in ("rows", "items"):
            if isinstance(data.get(key), list):
                rows = [r for r in data[key] if isinstance(r, dict)]
                if rows:
                    return rows

    # 2) JSONL：逐行解析，空行与坏行跳过（坏行数报出来）
    rows = []
    bad = 0
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except ValueError:
            bad += 1
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    if not rows:
        raise RowFileError(
            "行文件 %s 里没有可用的行（整文件不是 JSON，逐行也解析不出对象；坏行 %d）"
            % (path, bad))
    return rows


# ── clone：批量拉仓库 ─────────────────────────────────────────────────────

def cmd_clone(_verb, args, ev):
    if args.from_file:
        require_input(args.from_file, "来源文件")
        try:
            rows = _read_rows(args.from_file)
        except RowFileError as exc:
            ev.assert_unknown("来源文件可读", str(exc))
            print("读不出来源文件: %s" % exc, file=sys.stderr)
            raise SystemExit(EXIT_FAIL)
        source = args.from_file
    elif args.index_dir:
        path = _index_path(args.index_dir)
        require_input(path, "索引文件")
        rows = (L.load_json(path, {}) or {}).get("rows") or []
        source = path
    elif args.repo:
        # 一次拉多个仓库是「大量抓取」的主用法：`clone a/b,c/d` 与
        # `clone "a/b c/d"` 都要能用（逗号/空白/换行都当分隔符）。
        # 逗号特别重要：不加分隔，`repo@v1,other/repo` 会被 repo_spec 当成
        # 一个合法的 ref 名（git refname 允许逗号），于是静默拉错东西。
        parts = [p for p in re.split(r"[,\s]+", args.repo) if p]
        rows = [{"full_name": p, "kind": "repos"} for p in parts]
        source = "arg"
    else:
        print("clone 需要 --from <file> / --index-dir <dir> / <owner/name>[,<owner/name>...]",
              file=sys.stderr)
        raise SystemExit(EXIT_USAGE)

    specs = []
    seen = {}
    dropped = []
    for r in rows:
        fn = (r or {}).get("full_name") or (r or {}).get("key") or ""
        if not fn or fn.startswith("#"):
            continue
        try:
            sp = L.repo_spec(fn)
        except ValueError as exc:
            dropped.append({"spec": fn, "why": "不是 owner/name 形式", "detail": str(exc)})
            continue
        key = sp["full_name"].lower()
        if key in seen:
            # 同一个仓库只能落一个目录，后到的必然覆盖先到的。以前是静默跳过，
            # 于是 `clone got@v1,got@v2` 看起来拉了两个，实际只有一个 ——
            # 现在把丢掉的那条和原因写进结果，让人能判断是不是写重了。
            dropped.append({"spec": fn, "why": "同仓库重复（目录相同）",
                            "kept": seen[key]})
            continue
        seen[key] = fn
        specs.append(sp)
    if not specs:
        ev.assert_unknown("可 clone 的仓库", "来源里没有 owner/name 形状的行")
        return {"verb": "clone", "source": source, "planned": 0, "done": 0}

    limit = max(0, int(args.limit or 0))
    if limit:
        specs = specs[:limit]

    dest_root = os.path.abspath(args.dest or DEFAULT_DEST)
    os.makedirs(dest_root, exist_ok=True)
    depth = int(args.depth or 1)
    timeout = max(30, int(args.timeout or 600))

    results = []
    runs = []
    ok = 0
    skipped = 0
    failed = 0

    for sp in specs:
        name = L.local_dir_name(sp["full_name"])
        # target 必须是绝对路径：下面 run_backend 用 cwd=dest_root 启动 git，
        # 相对路径会被 git 按 dest_root 再拼一次，产物落到 dest_root/<dest_root>/...
        # 而探针在进程 cwd 下找不到 .git → 明明 clone 成功却判 fail（2026-12-11 实测：
        # 真产物在 tmp/clonetest-gitref/tmp/clonetest-gitref/，里面 .git 完好）。
        target = os.path.abspath(os.path.join(dest_root, name))
        url = "https://github.com/%s.git" % sp["full_name"]
        if os.path.isdir(os.path.join(target, ".git")) and not args.force:
            skipped += 1
            results.append({"repo": sp["full_name"], "status": "skipped",
                            "dir": target, "why": "已存在 .git"})
            continue
        # ref 必须同时进 git 与 codeload：只给降级路径会让两条路产出不同快照，
        # 而结果里看不出区别（`git clone` 会静默拉默认分支）。
        # 裸 sha 不能走 --branch（git 只接受分支/tag），遇到 40 位 hex 就明确
        # 降级到 archive 并把原因写进结果，不假装 git 能用。
        # --ref 与 owner/name@ref 同等对待（--ref 优先）：以前 --ref 在这里
        # 也没被读，`clone o/r --ref v2` 静默拉默认分支。
        ref = (getattr(args, "ref", None) or sp.get("ref") or None)
        # 写回 sp：下面 dry-run 的 codeload_url 与 _archive_fallback 都读 sp["ref"]，
        # 不回写的话 `--ref` 只在 git 那条路生效，降级路径仍然拉默认分支 ——
        # 两条路产出不同快照而这种差异正是最难发现的 bug。
        sp["ref"] = ref
        ref_is_sha = bool(ref and re.fullmatch(r"[0-9a-fA-F]{40}", ref))
        # dry-run 必须排在任何真实动作之前：它承诺「只算不做」，
        # 一旦上面插了会下载的分支，--dry-run 就会发网络请求并落盘。
        if args.dry_run:
            results.append({"repo": sp["full_name"], "status": "dry-run",
                            "argv": (None if (args.archive_only or ref_is_sha) else
                                     L.clone_argv(url, target, depth=depth,
                                                  single_branch=bool(args.single_branch),
                                                  bare=bool(args.bare),
                                                  filter_spec=args.filter_spec or None,
                                                  ref=(None if ref_is_sha else ref))),
                            "dir": target,
                            "routed_by": ("ref 是裸 sha，git clone --branch 不支持，将改用 codeload"
                                          if ref_is_sha else None),
                            "fallback": (None if args.no_archive_fallback
                                         else L.codeload_url(sp["full_name"], sp.get("ref")))})
            continue
        if ref_is_sha and not args.archive_only and not args.no_archive_fallback:
            fb = _archive_fallback(sp, target, timeout)
            # 只记录「为什么走这条路」，不覆盖降级自己的失败原因 ——
            # 否则下载失败会被这条说明吃掉，结果里查不到真实错误。
            fb["routed_by"] = "ref 是裸 sha，git clone --branch 不支持，改用 codeload"
            if fb.get("status") == "ok":
                ok += 1
            else:
                failed += 1
            results.append(fb)
            continue
        argv = L.clone_argv(url, target, depth=depth,
                            single_branch=bool(args.single_branch),
                            bare=bool(args.bare),
                            filter_spec=args.filter_spec or None,
                            ref=(None if ref_is_sha else ref))

        # --archive-only： 本机 `git clone https://github.com/...` 在 TLS 层被重置
        # （`Recv failure: Connection was reset`，TCP 层 0.1s 可达），但 codeload 通。
        # 有这个开关就不必先花 21 s 等 git 超时再降级。
        if args.archive_only:
            if args.bare:
                failed += 1
                results.append({"repo": sp["full_name"], "status": "fail",
                                "why": "--archive-only 与 --bare 互斥（tar.gz 无 .git）"})
                continue
            fb = _archive_fallback(sp, target, timeout)
            if fb.get("status") == "ok":
                ok += 1
            else:
                failed += 1
            results.append(fb)
            continue

        run = run_backend(argv, timeout=timeout, cwd=dest_root)
        runs.append(run)
        if run.spawn_error:
            failed += 1
            results.append({"repo": sp["full_name"], "status": "spawn-error",
                            "error": run.spawn_error})
            continue
        if run.timed_out:
            failed += 1
            results.append({"repo": sp["full_name"], "status": "timeout",
                            "seconds": timeout, "tail": run.tail(4)})
            continue
        probe = target if args.bare else os.path.join(target, ".git")
        if run.exit_code != 0 or not os.path.isdir(probe):
            # git 协议不通（实测 TLS 层 Connection was reset）时走 codeload。
            # 这是**降级**不是等价替代：拿不到 .git 历史，拿不到 --depth 语义，
            # 信封必须如实声明，不能假装还是浅克隆。
            if args.no_archive_fallback or args.bare:
                failed += 1
                results.append({
                    "repo": sp["full_name"], "status": "fail",
                    "exit": run.exit_code, "tail": run.tail(6),
                    "why": ("已禁用 archive 降级" if args.no_archive_fallback
                            else "--bare 不能降级（tar.gz 无 .git）")})
                continue
            fb = _archive_fallback(sp, target, timeout)
            if fb.get("status") == "ok":
                ok += 1
            else:
                failed += 1
            results.append(fb)
            continue
        ok += 1
        results.append({"repo": sp["full_name"], "status": "ok", "dir": target,
                        "bytes": _dir_bytes(target), "depth": depth,
                        "via": "git"})

    if runs:
        ev.note_run(runs[-1], label="git-clone", runs=runs)

    attempted = [r for r in results if r["status"] not in ("skipped", "dry-run")]
    payload = {
        "verb": "clone", "source": source, "dest": dest_root,
        "depth": depth, "planned": len(specs), "attempted": len(attempted),
        "ok": ok, "skipped": skipped, "failed": failed,
        "dry_run": bool(args.dry_run),
        # dropped 必须随结果返回：静默丢弃 spec 是「看起来拉了两个、实际只有一个」
        # 的直接来源（同仓库不同 ref、拼错的形态），只有报出来才能被发现。
        "dropped": dropped,
        "argv_sample": (results[0].get("argv") if results and results[0].get("argv")
                        else None),
        "results": results if args.print_rows or args.dry_run else _small(results),
    }

    ev.cap(len(specs), len(attempted))
    if args.dry_run:
        ev.assert_note("干跑", "未执行任何 clone，planned=%d" % len(specs))
    else:
        ev.assert_count(len(attempted), 1, "至少尝试一个仓库")
        # 全失败 = fail；部分成功 = partial（unknown）；全成功 = pass
        if attempted and ok == 0:
            ev.assert_eq(ok, len(attempted), "全部 clone 成功")
        elif failed:
            ev.assert_unknown("全部 clone 成功",
                              "%d/%d 成功，%d 失败" % (ok, len(attempted), failed))
            ev.truncated(True)
        else:
            ev.assert_note("clone 结果", "%d/%d 成功" % (ok, len(attempted)))
    if skipped:
        ev.limit("%d 个仓库因已存在 .git 被跳过（--force 可重拉）" % skipped)
    return payload


def _small(results, n=12):
    """信封里只放前 n 条明细 —— 200 个仓库全塞进去会把信封撑到看不完。"""
    keep = [r for r in results if r.get("status") not in ("ok",)][:n]
    if len(keep) < n:
        keep += [r for r in results if r.get("status") == "ok"][:n - len(keep)]
    return {"sample": keep, "total_results": len(results),
            "hint": "全量加 --print-rows"}


def _dir_bytes(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def _archive_fallback(sp, target, timeout):
    """git 协议失败时的降级：拉 codeload tar.gz 并安全解包到 target。

    为什么存在：本机实测 `git clone https://github.com/...` 在 TLS 层被重置
    （`Recv failure: Connection was reset`），而同一时段
    `https://codeload.github.com/<owner>/<repo>/tar.gz/refs/heads/main` 正常
    （889228 bytes / 15.7 s）。TCP 层五个 GitHub 域名全部 0.1 s 可达，
    所以不是断网 —— 是 git 协议走不通。不降级，clone 在这台机器上等于不可用。

    **这是降级，不是等价替代**，三条语义差别必须如实写进结果：
      · 没有 .git 目录（拿不到历史、不能 git log/branch/checkout）
      · --depth 无意义（tar.gz 只含默认分支或指定 ref 的一份快照）
      · --filter-spec 无意义（没有对象库可过滤）
    """
    import shutil
    import tempfile

    url = L.codeload_url(sp["full_name"], sp.get("ref"))
    base = {"repo": sp["full_name"], "dir": target, "via": "codeload",
            "url": url}

    stage = tempfile.mkdtemp(prefix="ghar-")
    arc = os.path.join(stage, "repo.tar.gz")
    try:
        dl = L.download(url, arc, timeout=timeout, resume=False)
        if not dl.get("ok"):
            return dict(base, status="fail", why="archive 下载失败",
                        error=dl.get("error"), bytes=dl.get("bytes"))

        out = os.path.join(stage, "tree")
        try:
            with open(arc, "rb") as fh:
                written, skipped_files, root = L.safe_extract_tar(fh.read(), out)
        except Exception as exc:  # noqa: BLE001
            return dict(base, status="fail", why="解包失败",
                        error="%s: %s" % (type(exc).__name__, exc))

        if not written:
            return dict(base, status="fail", why="解包后没有任何文件",
                        skipped=len(skipped_files))

        # git clone 失败可能留下半成品目录；先挪开而不是直接写进去
        stale = None
        if os.path.exists(target):
            stale = target + ".gitfail"
            if os.path.exists(stale):
                shutil.rmtree(stale, ignore_errors=True)
            try:
                os.replace(target, stale)
            except OSError:
                shutil.rmtree(target, ignore_errors=True)
                stale = None
        os.makedirs(os.path.dirname(os.path.abspath(target)) or ".", exist_ok=True)
        try:
            os.replace(out, target)
        except OSError as exc:
            return dict(base, status="fail", why="落盘失败", error=str(exc))
        if stale:
            shutil.rmtree(stale, ignore_errors=True)

        res = dict(base, status="ok", bytes=_dir_bytes(target),
                   files=len(written), root=root)
        if skipped_files:
            res["deniedMembers"] = [s.get("name") for s in skipped_files[:10]]
            res["deniedCount"] = len(skipped_files)
        # 三条语义降级必须让调用方看得见，否则「clone 成功」是句假话
        res["caveats"] = [
            "无 .git：不能 git log/branch/checkout，也不是可推送的工作副本",
            "--depth 无效：tar.gz 是单次快照",
            "--filter-spec 无效：没有对象库",
        ]
        return res
    finally:
        shutil.rmtree(stage, ignore_errors=True)


# ── fetch：下 zipball ─────────────────────────────────────────────────────

def cmd_fetch(_verb, args, ev):
    sp = L.repo_spec(args.repo)
    token, source, _trail = L.resolve_token(
        explicit=args.token or None, token_file=args.token_file or None)
    dest_root = args.dest or DEFAULT_DEST
    os.makedirs(dest_root, exist_ok=True)
    # --ref 必须真的生效。它以前被 argparse 声明、被写进 --help、然后**从没被读**
    # （cmd_fetch 只用了从 owner/name@ref 拆出来的 sp["ref"]），于是
    # `fetch owner/name --ref v1.2.0` 静默地下默认分支 —— 用户拿到的分支是错的，
    # 而且没有任何提示。两者都给时 --ref 优先（显式选项 > 位置参数里的 @ref）。
    ref = (getattr(args, "ref", None) or sp["ref"] or None)
    name = "%s.zip" % L.local_dir_name(sp["full_name"])
    dst = os.path.join(dest_root, name)

    url = L.archive_url(sp["full_name"], ref)
    payload = {"verb": "fetch", "repo": sp["full_name"], "ref": ref,
               "url": url, "dest": dst, "token_source": source}
    if args.dry_run:
        payload["dry_run"] = True
        ev.assert_note("干跑", "未发起下载")
        return payload

    res = L.download(url, dst, token=token, timeout=max(30, int(args.timeout or 300)),
                     resume=not args.no_resume)
    payload.update(res)
    if res.get("ok"):
        ev.assert_file(dst, "zipball 落盘")
        ev.assert_count(res.get("bytes") or 0, 1, "下载字节数 > 0")
        ev.assert_note("sha256", res.get("sha256"))
        if res.get("resumed"):
            ev.assert_note("续传", "本次从已有 .part 续接")
    elif res.get("status") == 401:
        ev.assert_unknown("下载完成", "凭据被拒 —— 换 token")
    elif res.get("status") == 404:
        ev.assert_unknown("下载完成", "仓库或 ref 不存在（私有库需要 token）")
    else:
        ev.assert_unknown("下载完成", res.get("error") or "未知失败")
    return payload


# ── 纯函数动词：query / plan ──────────────────────────────────────────────

def cmd_query(_verb, args, ev):
    # `query` 只**拼查询串**，不检索本地索引。但 `--index-dir` 是全局选项，
    # argparse 会照收 —— 曾经就是这样静默吞掉：用户以为自己在查索引，
    # 拿到的却只有一个查询串，而输出里根本没有任何结果字段。
    # 这里显式拒绝，并把正确的动词说出来，而不是假装成功。
    if args.index_dir:
        print("query 不读索引（它只拼 GitHub 查询串）。要看索引请用：\n"
              "  gh-batch index --index-dir %s        # 看统计\n"
              "  gh-batch clone --index-dir %s        # 把索引里的仓库拉下来"
              % (args.index_dir, args.index_dir), file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    if not (args.query or "").strip():
        print("query 需要查询串（位置参数），例如："
              "gh-batch query 'language:python' --min-stars 100 --hi 500",
              file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    try:
        q = L.window_query(args.query, args.min_stars or 0,
                           None if args.hi is None else args.hi)
    except ValueError as exc:
        print("查询不合法: %s" % exc, file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    ev.assert_note("拼出的查询", q)
    ev.assert_count(len(q), 1, "查询非空")
    return {"verb": "query", "query": q, "base": args.query,
            "min_stars": args.min_stars or 0, "hi": args.hi,
            "window": L.window_label(int(args.min_stars or 0),
                                     None if args.hi is None else args.hi)}


def cmd_plan(_verb, args, ev):
    budget = max(1, int(args.max_requests or 40))
    queries = [q for q in (args.queries or "").split("||") if q.strip()]
    if not queries:
        queries = [args.query] if args.query else []
    res = L.plan_requests(queries, max(1, int(args.pages or 1)), budget)
    ev.assert_count(len(queries), 1, "至少一条查询")
    if res["short"]:
        ev.assert_unknown("预算覆盖全部查询",
                          "需要 %d 个请求，预算只够 %d 个"
                          % (res["requests_wanted"], res["requests_affordable"]))
    else:
        ev.assert_note("预算覆盖全部查询", "%d 个请求" % res["requests_wanted"])
    res["verb"] = "plan"
    res["interval_ms"] = L.default_interval_ms("search", bool(args.token))
    res["eta_seconds"] = round(res["requests_affordable"]
                               * res["interval_ms"] / 1000.0, 1)
    return res


# ── 诊断动词：rate / token ────────────────────────────────────────────────

def cmd_rate(_verb, args, ev):
    preflight_out(args, ev)
    tr, _lim = build_transport(args, ev)
    status, hdr, data = tr.json("/rate_limit", allow_cache=False)
    action, msg, _ra = L.classify_status(status, data, hdr)
    payload = {"verb": "rate", "status": status, "action": action,
               "token_source": getattr(tr, "_token_source", "?"),
               "anonymous": tr.token is None}
    if action == "ok" and isinstance(data, dict):
        payload["resources"] = data.get("resources") or {}
        rl = (data.get("resources") or {}).get("search") or {}
        payload["search_remaining"] = rl.get("remaining")
        payload["search_limit"] = rl.get("limit")
        core = (data.get("resources") or {}).get("core") or {}
        payload["core_remaining"] = core.get("remaining")
        payload["core_limit"] = core.get("limit")
        # 只记 note 会让整条信封只含 note 型断言 -> verdict 降为 partial/exit 2,
        # 把「成功读到配额」报成「没验完」。实测 2026-12-13: 7 条断言全 pass、
        # HTTP 200、search 30/30, 却输出 verdict=partial。
        # 这里确实有真值可判: HTTP 必须 200; search.limit 必须 > 0。
        ev.record("HTTP 状态", status, 200, mode="equal")
        ev.assert_count(rl.get("limit") or 0, 1, "search 配额上限已读到")
        ev.assert_note("配额", "search %s/%s, core %s/%s"
                       % (rl.get("remaining"), rl.get("limit"),
                          core.get("remaining"), core.get("limit")))
        if rl.get("remaining") == 0:
            ev.assert_unknown("search 配额可用", "search 配额已耗尽")
    else:
        ev.assert_unknown("读到配额", "%s: %s" % (action, msg))
    if payload["anonymous"]:
        ev.limit("匿名模式：search 10/min、core 60/h；code search 不可用")
    return payload


def cmd_token(_verb, args, ev):
    token, source, trail = L.resolve_token(
        explicit=args.token or None, token_file=args.token_file or None)
    fp = L.token_fingerprint(token)
    ev.assert_note("凭据来源", source)
    if fp.get("present"):
        # 真值必须记成**断言**而不是 note：assert_note 恒 pass，整条信封只剩
        # note 时 Evidence.only_notes() 判「什么都没真验」-> verdict 降 partial
        # （实测就是这么降的）。这里有两件真的建立起来的事：指纹长度 > 0，
        # 且前缀非空 —— 都应可判。
        ev.assert_count(fp.get("len"), 1, "凭据长度 > 0")
        ev.assert_nonempty(fp.get("prefix"), "凭据前缀非空")
    else:
        ev.assert_note("凭据", "未找到")
        # 「机器上有凭据」这个前提没建立 -> unknown 是对的（partial/exit 2），
        # 不要用恒 pass 的 note 把它盖成 pass。
        ev.assert_unknown("凭据存在", "resolve_token 六个来源全 miss")
        ev.limit("匿名可用，但 code search 与 5000/h 的 core 配额拿不到")
    return {"verb": "token", "found": bool(fp.get("present")), "source": source,
            "fingerprint": fp, "trail": trail}


# ── 入口 ─────────────────────────────────────────────────────────────────

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = UsageParser(prog=PROG,
                     description="GitHub 批量搜索 / 抓取 / 仓库拉取（带证据信封）")
    ap.add_argument("verb", choices=list(VERBS))
    ap.add_argument("target", nargs="?", default="",
                    help="search/crawl/query/plan: 查询串；fetch/clone: "
                         "owner/name[@ref]，clone 可用逗号/空白分隔多个")
    ap.add_argument("--kind", default="repos",
                    help="search/crawl 的搜索类型: repos/code/issues/commits/users")
    ap.add_argument("--pages", type=int, default=1, help="search: 翻几页")
    ap.add_argument("--per-page", type=int, default=L.PER_PAGE_MAX)
    ap.add_argument("--sort", default="")
    ap.add_argument("--order", default="")
    ap.add_argument("--min-stars", type=int, default=0)
    ap.add_argument("--hi", type=int, default=None, help="query: 星标上界（闭区间）")
    ap.add_argument("--max-requests", type=int, default=40)
    ap.add_argument("--window-pages", type=int, default=1)
    ap.add_argument("--queries", default="", help="plan: 用 || 分隔多条查询")
    ap.add_argument("--limit", type=int, default=0, help="返回行数上限 / index top N")
    ap.add_argument("--print-rows", action="store_true")
    ap.add_argument("--out", default="", help="把行写成 JSONL")
    ap.add_argument("--index-dir", default="",
                    help="增量索引目录（默认 tmp/gh-index）")
    ap.add_argument("--rows-from", default="", help="index: 并入这个 JSONL/JSON")
    ap.add_argument("--from", dest="from_file", default="", help="clone: 来源文件")
    ap.add_argument("--repo", default="", help="fetch/clone: owner/name[@ref]")
    ap.add_argument("--dest", default="", help="clone/fetch 的落盘根目录")
    ap.add_argument("--ref", default=None,
                    help="fetch/clone: 分支/tag/sha（优先于 owner/name@ref）")
    ap.add_argument("--depth", type=int, default=1, help="clone: 0 = 全历史")
    ap.add_argument("--bare", action="store_true")
    ap.add_argument("--single-branch", action="store_true")
    ap.add_argument("--no-archive-fallback", action="store_true",
                    help="clone: git 失败时不降级到 codeload tar.gz")
    ap.add_argument("--archive-only", action="store_true",
                    help="clone: 跳过 git，直接用 codeload tar.gz（本机 git 协议被重置时的唯一可用路径）")
    ap.add_argument("--filter-spec", default="", help="例如 blob:none 做部分克隆")
    ap.add_argument("--force", action="store_true", help="clone: 已存在也重拉")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-resume", action="store_true")
    ap.add_argument("--interval-ms", type=int, default=-1,
                    help="请求最小间隔；-1 = 按 token 有无自动取官方值")
    ap.add_argument("--http-timeout", type=int, default=30)
    ap.add_argument("--cache-ttl", type=int, default=60)
    ap.add_argument("--token", default="", help="显式 token（优先级最高）")
    ap.add_argument("--token-file", default="")
    ap.add_argument("--timeout", type=int, default=600, help="clone/fetch 超时秒")
    ap.add_argument("--envelope", action="store_true")
    ap.add_argument("--raw", action="store_true")
    args = ap.parse_args(argv)

    # 位置参数按动词分配：search/crawl/query 是查询串，fetch/clone 是仓库标识。
    # 只用一个位置参数 `target`，避免 argparse 对 fetch/clone 同时收两个位置参。
    if args.verb in ("search", "crawl", "query", "plan"):
        args.query = args.target or ""
        # plan 允许只用 --queries（位置参数可选）；其余动词位置参数是必需的。
        if not args.query and not args.queries and args.verb != "plan":
            print("%s 需要查询串（位置参数）" % args.verb, file=sys.stderr)
            raise SystemExit(EXIT_USAGE if args.envelope else 2)
        if args.verb == "plan" and not args.query and not args.queries:
            print("plan 需要至少一条查询：位置参数或 --queries 'q1||q2'",
                  file=sys.stderr)
            raise SystemExit(EXIT_USAGE if args.envelope else 2)
    else:
        args.query = ""
    if not getattr(args, "repo", "") and args.target and args.verb in ("fetch", "clone"):
        args.repo = args.target

    if args.verb in ("search", "crawl"):
        provider = "github-search:%s" % (args.kind or "repos")
    elif args.verb in ("clone", "fetch"):
        provider = "git"
    else:
        provider = "github"
    ev = Evidence(provider=provider, provider_version=VERSION,
                  operation=args.verb, subject=args.target or PROG,
                  authority=AUTHORITY_OBSERVED if args.verb in ("rate", "token")
                  else AUTHORITY_ARTIFACT)

    handlers = {"search": cmd_search, "crawl": cmd_crawl, "index": cmd_index,
                "clone": cmd_clone, "fetch": cmd_fetch, "query": cmd_query,
                "plan": cmd_plan, "rate": cmd_rate, "token": cmd_token}
    # `--out` 在这里统一校验一次，而不是指望每个 handler 记得调。
    # 理由：它既是「路径写不进去就别烧配额」的前置闸，也是「这个动词根本
    # 不写 --out 就别说它写了」的适用性闸。放在各 handler 里会漏 ——
    # 2026-12-11 实测 token/query/plan 三个动词压根没调 preflight，
    # 于是 `--out` 被静默吃掉（exit 0，无文件）。
    preflight_out(args, ev)
    try:
        payload = handlers[args.verb](args.verb, args, ev)
    except SystemExit:
        raise
    except Exception as exc:                                        # noqa: BLE001
        import traceback
        payload = {"verb": args.verb, "fatal": "unhandled: %s" % exc,
                   "traceback": traceback.format_exc()[-1500:]}
        ev.assert_no_crash(exc, payload)

    payload.setdefault("_host", "%s %s" % (PROG, VERSION))

    if args.envelope:
        return ev.emit(payload, raw=args.raw)
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    if payload.get("fatal"):
        return EXIT_FAIL
    return EXIT_PASS


if __name__ == "__main__":
    sys.exit(main())
