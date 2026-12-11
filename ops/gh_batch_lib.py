# -*- coding: utf-8 -*-
"""gh_batch_lib.py — GitHub 批量搜索/抓取/拉取的可测内核（无 CLI 副作用）。

## 为什么逻辑在这一层

本栈的判据要求**离线可复现**（AGENTS.md §0.4）。GitHub 批量搜索真正的难点不在
HTTP，而在「请求预算内把 >1000 条的窗口切成 <1000 条的子窗口」—— 那是一个纯
函数。把它埋在 CLI 里就只能靠打真网络来验，等于没有阳性对照：网络挂了和算法
写错了在证据上长得一模一样。

所以这里只放 **纯函数** + 一个 **可注入 fetch 的 Transport**；CLI 只做参数到
调用的映射。`bisect_crawl()` 的 `fetch_page` 是注入的，`RateLimiter` 的
`clock`/`sleeper` 是注入的，gate 因此能用人造数据把每条分支都跑到。

## 三个上游各自贡献了什么（不是凭感觉选的）

1. **dsh-github-repo-search**：单次调用的检索契约 —— 分页上限提示、把 401/403/
   422 翻成下一步建议、只对 api.github.com 发 token。这里抄的是「错误必须翻成
   可执行建议」和「token 只发给可信 host」。
2. **dsh-overall-mcp 的 crawlGithubRepos**：星标窗口二分 + 节流 + 增量索引。这是
   本库的核心算法来源，见 `bisect_crawl()` 的注释。它解决了 GitHub Search API
   每查询最多 1000 条的硬上限。
3. **dsh-free-search 的 platform_search**：统一的 `{url, title, snippet}` 结果形状。
   这里统一成 `norm_row()`，让 5 种 kind 能进同一份索引。
"""

from __future__ import annotations

import gzip
import hashlib
import http.client
import io
import json
import os
import posixpath
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

API_BASE = "https://api.github.com"
UA = "dsh-gh-batch/1.0 (+ops/cli-gh)"
PER_PAGE_MAX = 100
# GitHub Search API 的硬上限：同一查询超过 1000 条就拿不到（文档明确写着
# "up to 1000 results"）。这不是我们设的 limit，是上游的性质 ——
# 所以任何「大量抓取」都只能靠窗口切分绕过，不能靠翻页。
SEARCH_RESULT_CAP = 1000

SEARCH_KINDS = {
    "repos": "/search/repositories",
    "code": "/search/code",
    "issues": "/search/issues",
    "commits": "/search/commits",
    "users": "/search/users",
}

# 官方限额：search 带 token 30/min、匿名 10/min；core 带 token 5000/h、匿名 60/h。
# 间隔取略大于理论最小值（2100ms ≈ 28/min、6200ms ≈ 9.7/min），留出重试余量。
INTERVAL_MS = {
    ("search", True): 2100,
    ("search", False): 6200,
    ("core", True): 120,
    ("core", False): 1200,
}


def default_interval_ms(kind, has_token):
    bucket = "search" if kind in SEARCH_KINDS else "core"
    return INTERVAL_MS[(bucket, bool(has_token))]


# ── 查询构造 ─────────────────────────────────────────────────────────────

def _coerce_int(value, name, default=0):
    """把命令行/索引里来的值转成 int，但**不给静默降级留缝**。

    原来这里是 `int(value or 0)` —— 于是 `min_stars=[]` 或 `{}` 会静默变成 0，
    查询悄悄从「星标 >= N」退化成「全量」。这类塌陷最坏的地方是不报错：
    结果的形状完全合法，只是覆盖了错误的集合。
    现在只接受 None / int / 数字字符串，其余一律 ValueError。
    """
    if value is None:
        return default
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return default
        try:
            return int(s)
        except ValueError:
            raise ValueError("%s 不是整数: %r" % (name, value))
    raise ValueError("%s 类型不支持: %s (%r)"
                     % (name, type(value).__name__, value))


_STAR_QUAL_RE = re.compile(r"(?:^|\s)stars:\s*\S+")
_STAR_CMP_RE = re.compile(r"^(>=|<=|>|<|=)?\s*(\d+)$")
_STAR_RANGE_RE = re.compile(r"^(\d*)\s*\.\.\s*(\d*|\*)$")


def _parse_star_qual(cond):
    """解析 `stars:` 后面的比较式，翻成 (lo, hi)，两端 None 表示该端开放。

    覆盖 GitHub 文档里的全部写法：`>=N` `<=N` `>N` `<N` `=N` `L..H` `L..*` `*..H`。
    `>N` 翻译成 `N+1`、`<N` 翻译成 `N-1`（星标是整数，这是等价变换，不是近似）。

    解析不出来返回 None。**不猜**：把 `stars:>=1k` 当成 1000 会让窗口边界
    悄悄错位，而错位的窗口是「看起来在正常工作」的那种坏。
    """
    cond = (cond or "").strip()
    m = _STAR_CMP_RE.match(cond)
    if m:
        op, n = m.group(1) or "=", int(m.group(2))
        if op == ">=":
            return (n, None)
        if op == "<=":
            return (None, n)
        if op == ">":
            return (n + 1, None)
        if op == "<":
            # <0 是空集；用 -1 表示，合并时会被 min() 自然吸收
            return (None, n - 1)
        return (n, n)
    m = _STAR_RANGE_RE.match(cond)
    if m:
        lo_s, hi_s = m.group(1), m.group(2)
        lo = int(lo_s) if lo_s else None
        hi = None if hi_s in ("", "*") else int(hi_s)
        return (lo, hi)
    return None


def strip_star_qualifiers(base):
    """把 base 里的 `stars:` 限定符全部摘出来，合并成一个区间（交集）。

    **为什么必须摘**（2026-12-11 真机实测，本次修的根因）：
    GitHub 对**重复的 `stars:` 限定符按并集（OR）处理，不是交集**。判定性数据
    （`language:rust`，复现脚本 tmp/probe_star_or.py）：

        A = stars:>=1000        → 2628
        B = stars:2000..2981    →  424
        C = stars:>=30000       →   92
        A+B → 2628  （= A，不是交集 424）
        A+C → 2628  （= A，不是交集 92）
        B+C →  516  （= B+C，交集应为 0）

    所以 `... stars:>=1000 stars:0..2981` 等于「>=1000 **或** 0..2981」，
    在 `language:rust` 上是 158 万条（= 整个 language:rust），而不是想要的
    1000..2981。bisect_crawl 第 2 轮就会撞上它：窗口 total 从 2628 暴涨到
    1583593，二分永远收敛不了。

    合并规则取**交集**：两个 stars 约束在本工具里都是「收窄」意图，用户写
    `>=1000`、二分又给 `..2981`，本意必然是 1000..2981。

    返回 `(stripped_base, lo, hi, dropped)`；`dropped` 是解析不出来、因而被
    **摘掉**的原始片段。摘掉而不是留下，是因为留在 base 里就还是 OR 语义，
    会把二分打回原形；但调用方必须把它们报出来，不能静默。
    """
    base = (base or "").strip()
    bounds = []
    dropped = []

    def _take(match):
        raw = match.group(0).strip()
        parsed = _parse_star_qual(raw[len("stars:"):])
        if parsed is None:
            dropped.append(raw)
        else:
            bounds.append(parsed)
        return " "

    stripped = " ".join(_STAR_QUAL_RE.sub(_take, base).split())

    lo = None
    hi = None
    for b_lo, b_hi in bounds:
        if b_lo is not None:
            lo = b_lo if lo is None else max(lo, b_lo)
        if b_hi is not None:
            hi = b_hi if hi is None else min(hi, b_hi)
    return stripped, lo, hi, dropped


def resolve_star_window(base, min_stars=0, hi=None):
    """把 base 自带的 stars 约束与调用方给的区间合并，返回 `(base, lo, hi)`。

    合并规则是**交集**。`bisect_crawl` 必须用返回的 `lo`/`hi` 而不是它自己的
    入参：用户写 `language:rust stars:>=1000` 时，CLI 的 `--min-stars` 可能
    是默认 0，真实的窗口下界是 1000 —— 拿 0 去判「下界触底」会让终止条件
    晚一步甚至永不触发（2026-12-11 实测：真实下界 1000，却按 0 判，
    于是切出 `0..2981` 这种把整个 language:rust 包进去的窗口）。
    """
    base, base_lo, base_hi, dropped = strip_star_qualifiers(base or "")
    lo = _coerce_int(min_stars, "min_stars", 0)
    if base_lo is not None:
        lo = max(lo, base_lo)
    if base_hi is not None:
        hi = base_hi if hi is None else min(_coerce_int(hi, "hi", 0), base_hi)
    if lo < 0:
        raise ValueError("min_stars 不能为负, 收到 %r" % (min_stars,))
    if dropped:
        raise ValueError(
            "base 里的 stars: 限定符无法解析（%s）—— 本工具会把它摘掉后重写"
            "一个唯一的 stars:，猜一个值会让窗口边界悄悄错位，所以直接拒绝。"
            " 请改写成 >=N / <=N / N..M" % ", ".join(dropped))
    return base, lo, (None if hi is None else _coerce_int(hi, "hi", 0))


def window_query(base, min_stars=0, hi=None):
    """把「基础查询 + 星标区间」拼成 GitHub 搜索 q。

    `hi` 为 None 表示开区间（只放下界）；否则闭区间 `min..hi`。

    **为什么闭区间而不是 `min..hi-1`**：星标相同的仓库可能有一批，闭区间让边界
    上的那批在下一轮被重新取到一次（靠 dedupe 吸收），代价是重复而不丢数据。
    代价与风险的权衡方向必须明确：漏仓库是不可恢复的，重复一条是可去重的。
    这个选择带来的病态情形（同名星标 > 一个窗口）由 `bisect_crawl()` 的
    `tie_truncation` 显式报出，而不是静默死循环。
    """
    base, lo, hi = resolve_star_window(base, min_stars, hi)

    if hi is None:
        if not base:
            if lo <= 0:
                raise ValueError("查询为空且无星标下界 —— 这会退化成 match_all")
            return "stars:>=%d" % lo
        return "%s stars:>=%d" % (base, lo) if lo > 0 else base

    if hi < lo:
        raise ValueError("星标区间倒挂: min=%d > hi=%d" % (lo, hi))
    cond = "stars:%d..%d" % (lo, hi)
    return ("%s %s" % (base, cond)) if base else cond


def window_label(min_stars, hi):
    return ">=%d" % min_stars if hi is None else "%d..%d" % (min_stars, hi)


# ── 结果归一化 ───────────────────────────────────────────────────────────

def _s(v):
    return "" if v is None else str(v)


def norm_row(kind, item):
    """把 5 种搜索命中压成同一个行形状。

    只留**后续会用到**的字段：判据、排序、去重、以及下游 clone 需要的
    full_name。整条生 JSON 存下来会把索引撑到几十 MB，而且下一次 API 改字段
    就让 diff 全红 —— 那是日志，不是索引。
    """
    if not isinstance(item, dict):
        return None
    kind = (kind or "repos").lower()

    if kind == "repos":
        full = _s(item.get("full_name"))
        if not full:
            return None
        return {
            "kind": "repos",
            "key": full.lower(),
            "full_name": full,
            "url": _s(item.get("html_url")),
            "desc": _s(item.get("description"))[:280],
            "stars": int(item.get("stargazers_count") or 0),
            "forks": int(item.get("forks_count") or 0),
            "lang": _s(item.get("language")),
            "license": _s((item.get("license") or {}).get("spdx_id")),
            "archived": bool(item.get("archived")),
            "topics": list(item.get("topics") or [])[:12],
            "pushed": _s(item.get("pushed_at")),
            "size_kb": int(item.get("size") or 0),
        }

    if kind == "code":
        repo = _s((item.get("repository") or {}).get("full_name"))
        path = _s(item.get("path"))
        if not repo or not path:
            return None
        return {
            "kind": "code",
            "key": ("%s:%s" % (repo, path)).lower(),
            "full_name": repo,
            "path": path,
            "url": _s(item.get("html_url")),
            "sha": _s(item.get("sha")),
        }

    if kind == "issues":
        repo = _s((item.get("repository") or {}).get("full_name"))
        if not repo:
            repo = _repo_from_url(_s(item.get("html_url")))
        num = item.get("number")
        if not repo or num is None:
            return None
        is_pr = "pull_request" in item
        return {
            "kind": "issues",
            "key": ("%s#%s" % (repo, num)).lower(),
            "full_name": repo,
            "number": int(num),
            "is_pr": is_pr,
            "title": _s(item.get("title"))[:280],
            "url": _s(item.get("html_url")),
            "state": _s(item.get("state")),
            "comments": int(item.get("comments") or 0),
            "labels": [(_s(l.get("name")) if isinstance(l, dict) else _s(l))
                       for l in (item.get("labels") or [])][:10],
            "created": _s(item.get("created_at")),
            "updated": _s(item.get("updated_at")),
        }

    if kind == "commits":
        repo = _s((item.get("repository") or {}).get("full_name"))
        if not repo:
            repo = _repo_from_url(_s(item.get("html_url")))
        sha = _s(item.get("sha"))
        if not repo or not sha:
            return None
        commit = item.get("commit") or {}
        return {
            "kind": "commits",
            "key": ("%s@%s" % (repo, sha[:12])).lower(),
            "full_name": repo,
            "sha": sha,
            "url": _s(item.get("html_url")),
            "msg": _s(commit.get("message")).splitlines()[0][:280] if commit.get("message") else "",
            "date": _s((commit.get("author") or {}).get("date")),
            "author": _s((commit.get("author") or {}).get("name")),
        }

    if kind == "users":
        login = _s(item.get("login"))
        if not login:
            return None
        return {
            "kind": "users",
            "key": login.lower(),
            "full_name": login,
            "login": login,
            "url": _s(item.get("html_url")),
            "type": _s(item.get("type")),
        }

    return None


def _repo_from_url(url):
    m = re.match(r"^https?://(?:www\.)?github\.com/([^/]+/[^/]+)", url or "")
    return m.group(1) if m else ""


def index_key(row):
    """索引主键。行若自带 key 就用它，否则按 kind 重算 —— 让 merge 能接受
    手工构造/历史遗留的行，不至于因为缺一个字段就整批丢弃。"""
    if not isinstance(row, dict):
        return ""
    k = _s(row.get("key")).strip().lower()
    if k:
        return k
    kind = _s(row.get("kind")).lower()
    if kind == "repos":
        return _s(row.get("full_name")).lower()
    if kind == "code":
        return ("%s:%s" % (_s(row.get("full_name")), _s(row.get("path")))).lower()
    if kind == "issues":
        return ("%s#%s" % (_s(row.get("full_name")), row.get("number"))).lower()
    if kind == "commits":
        return ("%s@%s" % (_s(row.get("full_name")), _s(row.get("sha"))[:12])).lower()
    if kind == "users":
        return _s(row.get("login")).lower()
    return ""


def dedupe_rows(rows):
    """按主键去重，保留**先出现**的那条（搜索按 stars 降序，先到的更好）。

    返回 (unique_rows, dropped)。dropped 是判据的一部分：窗口二分一定会把
    边界上的仓库重复取到，如果 dropped 恒为 0，说明二分根本没生效或被短路了。
    """
    seen = {}
    order = []
    dropped = 0
    for r in rows:
        k = index_key(r)
        if not k:
            continue
        if k in seen:
            dropped += 1
            continue
        seen[k] = r
        order.append(k)
    return [seen[k] for k in order], dropped


# ── 星标窗口二分 ─────────────────────────────────────────────────────────

# `bisect_crawl` 的终止原因里，这些意味着「再打请求也没意义，必须收工」。
# 不能只列 ("quota","auth","transport")：QuotaStop 还承载 invalid / notfound /
# 5xx / 二级限流，漏掉它们会让 crawl 在一个语法错误后继续空转整轮窗口。
# 注意 secondary_limit 与 upstream 也算终止 —— 前者要降并发，后者要等上游，
# 继续按原节奏打只会加深问题。
_TERMINAL_STOPS = ("quota", "auth", "transport", "invalid", "notfound",
                   "retry", "fail", "secondary_limit", "upstream")


class QuotaStop(Exception):
    """上游明确回答了「现在别问了」—— 但**不都是限流**。

    这个类历史上叫 QuotaStop，实际承载四种 action：quota / retry / invalid /
    notfound。所以它带 `action` 字段：上层必须按 action 分支，不能靠
    `"限流" in str(exc)` 猜 —— 那会把 500 风暴误报成限流，也会把限流误报成
    语法错误（两条都实测过）。`action` 为 None 时是历史构造点，按 quota 处理。
    """

    def __init__(self, message, retry_after_ms=None, status=None, action=None):
        Exception.__init__(self, message)
        self.retry_after_ms = retry_after_ms
        self.status = status
        self.action = action

    @property
    def is_rate_limit(self):
        """是否**真的**被限流。

        action="retry" 有两个来源，混成一个会撒谎：
          · 403 secondary rate limit / 429 → 真限流，等一会儿配额还在；
          · 5xx                          → 上游挂了，跟配额无关。
        所以用 status 再分一次，而不是只看 action。
        """
        a = self.action or "quota"
        if a == "quota":
            return True
        if a == "retry":
            return not (self.status and 500 <= int(self.status) < 600)
        return False

    @property
    def stop_reason(self):
        """给 payload 用的诚实停止原因（单一真源，两个消费者都用它）。

        quota / secondary_limit / upstream / invalid / notfound / fail
        —— 绝不用 `"限流" in str(exc)` 猜，那个判据三个方向全错（实测）：
        5xx 风暴 → invalid，真限流 → invalid，二级限流 → invalid。
        """
        a = self.action or "quota"
        if a in ("quota", "invalid", "notfound", "fail"):
            return a
        if a == "retry":
            if self.status and 500 <= int(self.status) < 600:
                return "upstream"
            return "secondary_limit"
        return a


class AuthStop(Exception):
    """凭据无效/缺失 —— 重试没有意义，必须换 token。"""


class TransportError(Exception):
    """传输层故障（断线、截断、超时）在重试耗尽后抛出。

    与 QuotaStop/AuthStop 的区别：那两者是**上游明确回答了**「你现在别问了」，
    这一条是**根本没拿到完整回答**。混在一起会让「网络抖了一下」被记成
    「被限流」，从而做出错误的等待决策。
    """

    def __init__(self, message, attempts=0, last=None, partial=b"", truncated=False):
        Exception.__init__(self, message)
        self.attempts = attempts
        self.last = last
        self.partial = partial
        self.truncated = truncated


# 传输层重试：搜索响应可达数百 KB，连接中途被掐在实际抓取里**已观测到**
# （2026-12-10 `crawl language:python --min-stars 20000` 在 357 KB 处断）。
TRANSPORT_RETRIES = 2
BACKOFF_BASE_S = 1.0
# 传输层彻底失败（通常是响应体太大被中途掐断）时，把 per_page 折半重取同一窗口。
# 实测：per_page=100 的响应约 555 KB、约一半概率断；per_page=30/50 单次全成功。
# 不做这一步，一次截断就让整轮 crawl 停在 stop_reason=transport（2026-12-10 复现）。
MIN_DEGRADE_PER_PAGE = 25
MAX_DEGRADES = 2

# ── IP 级间歇封锁（2026-12-10 实测，非 TLS 指纹） ────────────────────────
# 交错 A/B（同一 URL、curl 与 python urllib 交替、间隔 3 s，6 轮）：
#   round1 curl=000 urllib=TimeoutError
#   round2 curl=000 urllib=URLError
#   round3 curl=000 urllib=URLError
#   round4 curl=200 urllib=200
#   round5 curl=200 urllib=URLError
#   round6 curl=200 urllib=200
# 两者**同时**被拒、**同时**恢复 → 不是 TLS 指纹（否则只有一边坏），
# 是同一来源 IP 的间歇性封锁：窗口关闭时任何客户端都进不去，
# 窗口打开时基本都能进去。所以退避必须**跨过整个关闭窗口**，
# 而不是在窗口内线性重试（窗口内的 3 次重试全部落在关闭期，纯浪费）。
# 下面的上限是经验值：实测 20 连发全 200（快速请求反而不触发），
# 连续多轮慢速请求才会触发，恢复期在数十秒量级。
IP_BLOCK_RETRIES = 4
IP_BLOCK_BACKOFF_CAP_S = 45.0



def bisect_crawl(base, fetch_page, *, kind="repos", min_stars=0, max_requests=40,
                 per_page=100, window_pages=1, sleep=None, on_progress=None):
    """在请求预算内，用星标区间二分把 >1000 条的结果集拆成若干个 <1000 的子窗口。

    `fetch_page(q, page, per_page)` 必须返回 `{"items": [...], "total": int}`，
    并且**必须自己处理分页参数**。它抛 QuotaStop/AuthStop 时本函数立刻收工，
    把已经拿到的部分结果连同 `stop_reason` 一起交出去 —— 半份结果 + 诚实的原因，
    比一份假装完整的结果有用。

    算法（与 overall-mcp 的 crawlGithubRepos 同构，边界条件补全）：

        hi = None
        while 预算未尽:
            q = base + (stars:>=min | stars:min..hi)
            取该窗口第 1..window_pages 页
            if 窗口整体装得下 (total <= per_page*window_pages): 收工
            minseen = 本窗口最小星标
            if minseen <= min_stars: 终止（下界已触底，无法再细分）
            if hi is not None and minseen >= hi: tie_truncation（一档星标挤满窗口）
            hi = minseen       # 只在 [min, minseen] 里继续，把长尾往下一轮挤

    三个终止条件都必须存在：
      · `minseen <= min_stars` —— 再切也切不出新区间，硬切会死循环；
      · `minseen >= hi` —— 一批同名星标（robots 抄来的 fork 墙）会永远返回同一窗口；
      · 预算耗尽 —— 这是常态，不是失败。
    """
    if kind not in SEARCH_KINDS:
        raise ValueError("不支持的 kind: %r" % (kind,))
    if per_page < 1 or per_page > PER_PAGE_MAX:
        raise ValueError("per_page 必须在 1..%d" % PER_PAGE_MAX)
    if window_pages < 1:
        raise ValueError("window_pages 必须 >= 1")
    if max_requests < 1:
        raise ValueError("max_requests 必须 >= 1")

    sleep = sleep or time.sleep
    hi = None
    raw = []
    requests = 0
    windows = []
    truncations = []
    stop_reason = "complete"
    pending_wait_ms = None

    # base 里自带的 stars 约束必须先并进来，否则下面所有 min_stars 判定都用错值：
    # `language:rust stars:>=1000` 的 CLI 默认 min_stars=0，真实下界是 1000。
    # 拿 0 判「下界触底」会切出 `0..2981` 这种把整个 language:rust 包进去的窗口。
    base, min_stars, _base_hi = resolve_star_window(base, min_stars, None)
    if _base_hi is not None:
        hi = _base_hi

    while requests < max_requests:
        q = window_query(base, min_stars, hi)
        label = window_label(int(min_stars or 0), hi)
        window_total = 0
        min_seen = None
        got = 0
        short_page = False
        eff_per_page = per_page
        degrades = 0

        while True:
            win_items = []
            window_total = 0
            min_seen = None
            got = 0
            short_page = False
            restarted = False
            win_incomplete = False

            for page in range(1, window_pages + 1):
                if requests >= max_requests:
                    break
                if requests:
                    sleep_ms = (pending_wait_ms or 0)
                    if sleep_ms:
                        sleep(sleep_ms / 1000.0)
                pending_wait_ms = None
                try:
                    res = fetch_page(q, page, eff_per_page) or {}
                except QuotaStop as exc:
                    # 不能一律记 quota：QuotaStop 也承载 invalid / notfound / 5xx。
                    # 一个 500 风暴在这里被记成 quota，人就会去等 reset 而实际是上游挂了；
                    # 一个语法错误被记成 quota，人就会白等 60 秒。
                    stop_reason = exc.stop_reason
                    pending_wait_ms = exc.retry_after_ms
                    break
                except AuthStop:
                    stop_reason = "auth"
                    break
                except TransportError as exc:
                    # 传输层已经在 try_transport 里重试过；再失败通常是**响应体太大被
                    # 中途掐断**（per_page=100 时可达 555 KB，实测约一半概率断在
                    # 522 KB）。这不是「网络坏了」，是「这一页装不下」——所以降级
                    # 重取同一窗口，而不是把整轮 crawl 作废。
                    if eff_per_page > MIN_DEGRADE_PER_PAGE and degrades < MAX_DEGRADES:
                        degrades += 1
                        eff_per_page = max(MIN_DEGRADE_PER_PAGE, eff_per_page // 2)
                        restarted = True
                        truncations.append({
                            "reason": "响应被截断，per_page 降级到 %d 重取同一窗口: %s"
                                      % (eff_per_page, exc),
                            "window": label, "total": window_total,
                            "unreached": None, "degraded_to": eff_per_page})
                        break
                    # 已经降到最小页长还断，才认输。记成 unknown 而不是 fail：
                    # 我们**不知道**窗口里还有什么，但已拿到的部分仍然有效。
                    stop_reason = "transport"
                    truncations.append({
                        "reason": "传输失败（重试 %d 次，per_page=%d 已到底）: %s"
                                  % (exc.attempts, eff_per_page, exc),
                        "window": label, "total": window_total, "unreached": None})
                    break
                requests += 1
                items = res.get("items") or []
                try:
                    total = int(res.get("total") or 0)
                except (TypeError, ValueError):
                    total = 0
                window_total = max(window_total, total)
                got += len(items)
                win_items.extend(items)
                # 上游自报不完整时，这个窗口的 total 与 items 都不可信：
                # 记下来，窗口结束时不许判 complete（见下面的 complete 分支）。
                if res.get("incomplete"):
                    win_incomplete = True
                if kind == "repos":
                    for it in items:
                        st = it.get("stargazers_count")
                        if st is None:
                            continue
                        if min_seen is None or int(st) < min_seen:
                            min_seen = int(st)
                if len(items) < eff_per_page:
                    short_page = True
                    break

            if restarted:
                continue
            break

        for it in win_items:
            row = norm_row(kind, it)
            if row is not None:
                raw.append(row)

        windows.append({"window": label, "query": q, "total": window_total, "got": got,
                        "min_seen": min_seen, "requests": requests,
                        "incomplete": win_incomplete})
        if on_progress:
            on_progress({"window": label, "total": window_total, "got": got,
                         "min_seen": min_seen, "requests": requests})

        if stop_reason in _TERMINAL_STOPS:
            break
        if requests >= max_requests:
            stop_reason = "budget"
            break
        if window_total <= eff_per_page * window_pages or (short_page and got == 0):
            # 整个窗口装得下 -> 这就是全集，收工
            # 注意用的是**降级后**的 eff_per_page：拿降级前的 100 去判「装得下」
            # 会让 51..100 条的窗口只取 50 条就被判成 complete（实测丢 17/900 条）。
            whole = window_total <= eff_per_page * window_pages
            if whole and win_incomplete:
                # 上游自己说这份不完整 → 不许报 complete。这不是「翻页没翻够」，
                # 是 GitHub 索引没建完，total_count 与 items 都不可信。
                stop_reason = "incomplete"
            else:
                stop_reason = "complete" if whole else "exhausted"
            break
        if kind != "repos":
            # 非 repos 没有 stars 维度可切；只能翻页，翻到预算或 1000 上限为止
            stop_reason = "no-window-dimension"
            truncations.append({"reason": "kind=%s 没有可切分的排序维度" % kind,
                                "window": label, "total": window_total})
            break
        if min_seen is None:
            stop_reason = "no-stars"
            truncations.append({"reason": "窗口内没有星标字段", "window": label,
                                "total": window_total})
            break
        if int(min_seen) <= int(min_stars or 0):
            stop_reason = "floor"
            truncations.append({
                "reason": "下界触底: 窗口内最小星标 %d <= min_stars %d"
                          % (min_seen, int(min_stars or 0)),
                "window": label, "total": window_total,
                "unreached": max(0, window_total - got)})
            break
        if hi is not None and int(min_seen) >= int(hi):
            stop_reason = "tie"
            truncations.append({
                "reason": "同一档星标(%d)挤满窗口，二分无法继续" % min_seen,
                "window": label, "total": window_total,
                "unreached": max(0, window_total - got)})
            break
        hi = int(min_seen)

    rows, dropped = dedupe_rows(raw)
    return {
        "kind": kind,
        "base": base,
        "min_stars": int(min_stars or 0),
        "rows": rows,
        "collected": len(raw),
        "unique": len(rows),
        "duplicates": dropped,
        "requests": requests,
        "max_requests": max_requests,
        "windows": windows,
        "truncations": truncations,
        "stop_reason": stop_reason,
        "retry_after_ms": pending_wait_ms,
    }


# ── 增量索引 ─────────────────────────────────────────────────────────────

def default_sort_key(row):
    return (-(int(row.get("stars") or 0)), index_key(row))


def merge_index_rows(previous, fresh, *, now_ms, keep_ms, max_rows, sort_key=None):
    """把本轮新抓的行并进历史索引。

    firstSeen 保留（这是「我什么时候第一次见到它」的唯一来源），lastSeen 刷新。
    超出保留期的行被清掉 —— 否则一次全量抓取会让索引永久膨胀，而 30 天前的
    星标数早就没有参考价值了。
    """
    prev = previous if isinstance(previous, list) else []
    merged = {}
    for r in prev:
        if not isinstance(r, dict):
            continue
        k = index_key(r)
        if not k:
            continue
        row = dict(r)
        row["key"] = k
        if row.get("firstSeen") is None:
            row["firstSeen"] = now_ms
        if row.get("lastSeen") is None:
            row["lastSeen"] = now_ms
        merged[k] = row

    before = len(merged)
    added = 0
    for r in fresh:
        if not isinstance(r, dict):
            continue
        k = index_key(r)
        if not k:
            continue
        if k in merged:
            row = dict(merged[k])
            for kk, vv in r.items():
                if vv is not None:
                    row[kk] = vv
            row["key"] = k
            row["firstSeen"] = merged[k].get("firstSeen", now_ms)
            row["lastSeen"] = now_ms
            merged[k] = row
        else:
            row = dict(r)
            row["key"] = k
            row["firstSeen"] = now_ms
            row["lastSeen"] = now_ms
            merged[k] = row
            added += 1

    kept = []
    evicted = 0
    for r in merged.values():
        try:
            last = int(r.get("lastSeen") or now_ms)
        except (TypeError, ValueError):
            last = now_ms
        if keep_ms and (now_ms - last) > keep_ms:
            evicted += 1
            continue
        kept.append(r)

    kept.sort(key=sort_key or default_sort_key)
    dropped = 0
    if max_rows and len(kept) > int(max_rows):
        dropped = len(kept) - int(max_rows)
        kept = kept[:int(max_rows)]

    return {"rows": kept, "before": before, "after": len(kept),
            "added": added, "evicted": evicted, "dropped": dropped}


# ── 限流 ─────────────────────────────────────────────────────────────────

class RateLimiter(object):
    """最小间隔 + 服务端惩罚的合成闸门。

    event-driven 的两个来源必须合成，而不是选一个：
      · 我们自己的间隔（防止把 30/min 打满）；
      · 服务端给的 retry-after / x-ratelimit-reset（它说了算，比我们的估计权威）。
    只用前者会在被限流后继续敲门，只用后者会在没被限流时把配额打满。
    """

    def __init__(self, min_interval_ms=0, clock=None, sleeper=None):
        self.min_interval_ms = max(0, int(min_interval_ms or 0))
        self._clock = clock or time.monotonic
        self._sleeper = sleeper or time.sleep
        self._next_at = 0.0
        self.waits = 0

    def penalize(self, ms):
        if not ms:
            return
        until = self._clock() + max(0, int(ms)) / 1000.0
        if until > self._next_at:
            self._next_at = until

    def wait(self):
        now = self._clock()
        if now < self._next_at:
            delta = self._next_at - now
            self.waits += 1
            self._sleeper(delta)
            now = self._clock()
        self._next_at = now + self.min_interval_ms / 1000.0
        return self._next_at - now


def parse_retry_after_ms(headers, now_s=None):
    """从响应头推下一次可请求的时刻，单位毫秒。推不出就返回 None。

    两个来源：
      · `retry-after`（秒，或 HTTP-date）—— 二级限流用这个；
      · `x-ratelimit-reset` + `x-ratelimit-remaining: 0` —— 主限流用这个。
    只看后者会漏掉二级限流（它是 403 + retry-after，配额还是满的）。
    """
    if not headers:
        return None
    h = {str(k).lower(): v for k, v in dict(headers).items()}
    ra = h.get("retry-after")
    if ra:
        try:
            return max(0, int(float(ra)) * 1000)
        except (TypeError, ValueError):
            pass
        m = re.match(r"^[A-Za-z]{3},\s*(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})\s+"
                     r"(\d{2}):(\d{2}):(\d{2})\s+GMT$", _s(ra).strip())
        if m:
            import calendar
            months = {n: i for i, n in enumerate(
                ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                 "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
            mon = months.get(m.group(2))
            if mon:
                ts = calendar.timegm((int(m.group(3)), mon, int(m.group(1)),
                                      int(m.group(4)), int(m.group(5)), int(m.group(6))))
                now = time.time() if now_s is None else now_s
                return max(0, int((ts - now) * 1000))
    rem = _s(h.get("x-ratelimit-remaining")).strip()
    reset = _s(h.get("x-ratelimit-reset")).strip()
    if rem == "0" and reset:
        try:
            now = time.time() if now_s is None else now_s
            return max(0, int((int(reset) - now) * 1000))
        except (TypeError, ValueError):
            return None
    return None


# ── 凭据 ─────────────────────────────────────────────────────────────────

TOKEN_ENV_NAMES = ("GITHUB_TOKEN", "GH_TOKEN", "DSH_GITHUB_TOKEN")
DSH_HOME = os.path.expanduser(os.path.join("~", ".dsh"))
AUTH_JSON = os.path.join(DSH_HOME, "overall-mcp", "github-auth.json")
CREDS_YAML = os.path.join(DSH_HOME, ".credentials.yaml")
TRUSTED_HOSTS = ("api.github.com", "github.com", "raw.githubusercontent.com",
                 "objects.githubusercontent.com", "codeload.github.com")


def token_fingerprint(tok):
    """只露前 4 位与指纹 —— 方便判断「换没换 token」，又不泄露它。

    这份输出会被写进证据信封与日志，所以连后 4 位都不给：GitHub PAT 的后 4 位
    配合前缀足以在泄露库里做匹配，而前 4 位（几乎都是 ghp_/github_pat_/gho_）
    本来就不含信息。
    """
    if not tok:
        return {"present": False}
    return {"present": True, "len": len(tok),
            "prefix": tok[:4],
            "fp": hashlib.sha256(tok.encode("utf-8", "replace")).hexdigest()[:12]}


def _read_creds_yaml_token(path=CREDS_YAML):
    """从 DSH 密钥库的 `refs:` 段里取 GITHUB_TOKEN。

    不引 PyYAML：整份文件里我们只需要一个标量，而为一行标量引入一个 YAML
    解析器，等于把「解析器版本差异」变成新的失败面。这里只认 `refs:` 下
    两个空格缩进的 `NAME: value`，其余一律跳过。
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return None, "缺文件"
    in_refs = False
    for ln in lines:
        if re.match(r"^refs:\s*$", ln.rstrip("\r\n")):
            in_refs = True
            continue
        if in_refs:
            if re.match(r"^\S", ln):
                break
            m = re.match(r"^\s{2}([A-Za-z0-9_]+):\s*(\S.*)$", ln.rstrip("\r\n"))
            if m and m.group(1) in TOKEN_ENV_NAMES:
                return m.group(2).strip().strip('"\'') or None, None
    return None, "refs 段里没有 GITHUB_TOKEN/GH_TOKEN/DSH_GITHUB_TOKEN"


def resolve_token(explicit=None, token_file=None, env=None, prefer_dsh=True,
                  creds_path=None, auth_json_path=None):
    """按可解释的优先级找 token，并把「从哪儿来的」一起返回。

    顺序：显式参数 → --token-file → 环境变量 → DSH 密钥库 refs → overall-mcp
    的 github-auth.json。overall-mcp 那份放最后，因为它是另一个插件的私有状态，
    不是本工具的契约。

    `creds_path` / `auth_json_path` 只为**可测性**存在：gate 里要能证明「一处都
    没有时返回 None」，而真实机器上 certainly 有 token。不把它们参数化，
    那条断言就只能靠「本机恰好没配凭据」成立 —— 那不是判据，是运气。
    """
    env = os.environ if env is None else env
    trail = []

    if explicit:
        return explicit, "arg:--token", trail
    if token_file:
        tok = _read_token_file(token_file)
        trail.append("token-file:%s -> %s" % (token_file, "hit" if tok else "miss"))
        if tok:
            return tok, "file:%s" % token_file, trail

    for name in TOKEN_ENV_NAMES:
        v = (env.get(name) or "").strip()
        trail.append("env:%s -> %s" % (name, "hit" if v else "miss"))
        if v:
            return v, "env:%s" % name, trail

    if prefer_dsh:
        tok, why = _read_creds_yaml_token(creds_path or CREDS_YAML)
        trail.append("dsh-creds -> %s" % ("hit" if tok else "miss (%s)" % why))
        if tok:
            return tok, "dsh:credentials.yaml", trail

    tok = _read_auth_json_token(auth_json_path or AUTH_JSON)
    trail.append("overall-mcp/auth.json -> %s" % ("hit" if tok else "miss"))
    if tok:
        return tok, "dsh:overall-mcp/github-auth.json", trail

    return None, "none", trail


def _read_token_file(path):
    try:
        txt = open(path, "r", encoding="utf-8", errors="replace").read().strip()
    except OSError:
        return None
    if not txt:
        return None
    if txt.startswith("{"):
        try:
            return (json.loads(txt).get("token") or "").strip() or None
        except ValueError:
            return None
    for ln in txt.splitlines():
        ln = ln.strip()
        if ln and not ln.startswith("#"):
            return ln
    return None


def _read_auth_json_token(path=AUTH_JSON):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return (json.load(fh).get("token") or "").strip() or None
    except (OSError, ValueError):
        return None


def host_is_trusted(url, trusted=TRUSTED_HOSTS):
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host in tuple(trusted)


class _CrossHostAuthStrip(urllib.request.HTTPRedirectHandler):
    """重定向跨 host 时丢掉 Authorization。

    为什么必须有它（不是理论洁癖，是实测）：
    stdlib 的 `HTTPRedirectHandler.redirect_request` 用
        {k: v for k, v in req.headers.items()
         if k.lower() not in ("content-length", "content-type")}
    重建后续请求 —— **Authorization 不在排除集里**。所以只要用
    `headers["Authorization"] = ...`（等价 add_header）加的头，一次 302 到
    任何主机都会原样带过去。

    在本机 Python 3.10.11 上直接复现过：
        Request(headers={"Authorization": "Bearer SECRET"}) → redirect 后
        copied 里 'Authorization' 仍在 → auth forwarded: True
    改用 `add_unredirected_header` 后 copied 里没有它 → False。

    这里同时做两件事（两道都留，因为 add_unredirected 只保护我们自己加的
    那一个 header，未来若有人改回 headers[...] 这条 handler 仍然兜住）：
      1. 删掉跨 host 的 Authorization（含大小写变体）；
      2. 顺手把跨 host 的 Cookie 也删掉（同一类泄漏面）。
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = urllib.request.HTTPRedirectHandler.redirect_request(
            self, req, fp, code, msg, headers, newurl)
        if new is None:
            return None
        # 比较 (scheme, host, port) 三元组，不是只比 hostname：
        # 探针实测暴露过这个 bug —— 只比 hostname 时，
        # http://127.0.0.1:10395 → http://127.0.0.1:10396 被当成「同域」，
        # token 照样带过去。端口不同就是不同 origin（浏览器同源策略同此口径），
        # scheme 从 https 降级到 http 更是必须断。
        def _origin(u):
            try:
                sp = urllib.parse.urlsplit(u)
            except ValueError:
                return None
            port = sp.port or (443 if sp.scheme == "https" else 80)
            return (sp.scheme or "", (sp.hostname or "").lower(), port)

        if _origin(req.full_url) != _origin(newurl):
            for k in [k for k in list(new.headers)
                      if k.lower() in ("authorization", "cookie")]:
                del new.headers[k]
            # 这里**不需要**清 unredirected_hdrs：stdlib 的 redirect_request
            # 根本不复制它（实测：原请求 unredirected={'Authorization': ...}，
            # 重定向后 {}）。曾经写过两行 pop 当「第二道锁」，那是不可达代码 ——
            # 变异测试删掉它们零 FAIL，探针也证明永不为真。已删。
        return new


def _opener():
    """每次调用新建一个带剥头 handler 的 opener。

    不用全局 `urllib.request.install_opener`：那会改动进程级状态，
    污染同进程里其他库的请求（本工作区 MCP 侧还有别的 HTTP 客户端）。
    """
    return urllib.request.build_opener(_CrossHostAuthStrip)


def open_request(req, timeout=None):
    """**唯一的出网口** —— 所有真实 HTTP 都从这里走。

    为什么单独立一个函数：测试要能替掉它。上一版直接内联
    `urllib.request.urlopen(req, ...)`，于是 gate 只能桩 `L.urllib.request.urlopen`，
    而 `redirect_request` 是 stdlib 内部行为，**完全落在桩的世界之外** ——
    F1（token 跟着 302 跑到别的域）就是这样躲过 356 条检查的。
    现在改成单一 seam：桩了它就桩了全部出网，而 redirect 行为本身由
    `_CrossHostAuthStrip` 承担、可用真实本地 HTTP 端到端验证。
    """
    return _opener().open(req, timeout=timeout)


# ── 传输 ─────────────────────────────────────────────────────────────────

class Transport(object):
    """有节流、缓存、重试、配额翻译的 HTTP 层。

    只对可信 host 发 token（抄 dsh-github-repo-search 的 mayReceiveToken）：
    `TRUSTED_HOSTS` 里那五个域才给 —— 注意是五个，不是文档旧版写的两个。

    **重定向时 token 不会跟着跨源走**，而且这是修过的，不是原本如此：
    stdlib 的 `HTTPRedirectHandler.redirect_request` 只排除
    content-length/content-type，放进 `headers` 的 Authorization 会被原样带到
    302 的目标主机上（本机 Python 3.10.11 实测 forwarded=True）。
    因此挂 `_CrossHostAuthStrip`：同源（scheme+host+port 全等）保留，跨源剥掉。
    抓 zipball 时 GitHub 会 302 到 objects.githubusercontent.com，那一段现在
    确实**不带** Authorization —— 带上去会被 S3 以 400 拒绝
    （`Only one auth mechanism allowed`），这是个真实的失败模式。
    """

    def __init__(self, token=None, timeout=30, cache_ttl_s=60, limiter=None,
                 clock=None, sleeper=None):
        self.token = token or None
        self.timeout = timeout
        self.cache_ttl_s = cache_ttl_s
        self.limiter = limiter or RateLimiter(0, clock=clock, sleeper=sleeper)
        self.sleeper = sleeper or time.sleep
        self._cache = {}
        self._lock = threading.Lock()
        self.requests = 0
        self.cache_hits = 0
        self.transport_errors = 0
        self.last_headers = {}

    # 缓存只存成功响应，键里带 auth 标志（匿名与带 token 的结果可能不同）
    def _cache_get(self, key):
        with self._lock:
            ent = self._cache.get(key)
            if not ent:
                return None
            ts, val = ent
            if time.monotonic() - ts > self.cache_ttl_s:
                del self._cache[key]
                return None
            return val

    def _cache_put(self, key, val):
        with self._lock:
            if len(self._cache) > 512:
                self._cache.clear()
            self._cache[key] = (time.monotonic(), val)

    def _url(self, path_or_url):
        p = _s(path_or_url)
        if p.startswith("http://") or p.startswith("https://"):
            return p
        if not p.startswith("/"):
            p = "/" + p
        return API_BASE + p

    def _read_body(self, resp):
        """读完整响应体，把「读到一半断线」变成**可判定的结果**而不是异常。

        真实抓取（2026-12-10，`crawl language:python --min-stars 20000`）在
        357 KB 处抛 `http.client.IncompleteRead`：GitHub 的搜索响应在
        per_page=100 时可达数百 KB，连接被中途掐断是常态而非意外。原实现让
        这个异常直接冒到 CLI 顶层，整次 crawl 作废。

        这里返回 `(body, truncated)`：断线时把已经读到的 `partial` 交回去，
        由调用方决定重试还是降级 —— 但**绝不**把半截 JSON 当完整响应吞掉。
        """
        try:
            return resp.read(), False
        except http.client.IncompleteRead as exc:
            # partial 是已经到手的那一段，可能仍是完整 JSON 的前缀
            return (getattr(exc, "partial", b"") or b""), True

    @staticmethod
    def _inflate(body, hdr):
        """把 gzip 响应体解回明文。

        显式要了 gzip 就**必须**自己解：urllib 不做 Content-Encoding 解码，把
        压缩体直接交给 `json.loads` 会得到 `UnicodeDecodeError`（或更糟：一段看着
        像乱码的错误信息）。按 magic 判而不只看 header，是因为错误响应、
        `GET /zen` 这类纯文本接口、以及代理回写的体都可能是未压缩的。

        解压失败时**原样返回**而不是抛：一个坏掉的压缩体会被下游当成「非法 JSON」
        报出来，比在传输层抛一个调用方无从判断的异常更诚实。
        """
        if not body:
            return body
        enc = str((hdr or {}).get("Content-Encoding") or "").lower()
        if "gzip" not in enc and body[:2] != b"\x1f\x8b":
            return body
        try:
            return gzip.decompress(body)
        except (OSError, EOFError, ValueError, zlib.error):
            return body

    def request(self, path_or_url, params=None, accept=None, method="GET",
                allow_cache=True, timeout=None, retries=None):
        """返回 (status, headers(dict), body bytes)。4xx/5xx 不抛，交给调用方翻译。

        `retries` 只作用于**传输层**故障（断线、超时、连接重置）；HTTP 状态码
        一律原样返回给 `classify_status`，因为 403/422 的重试策略与网络故障
        完全不同，把两者混在一个重试循环里会让配额被无谓吃掉。
        """
        url = self._url(path_or_url)
        if params:
            clean = {k: v for k, v in params.items() if v is not None}
            if clean:
                sep = "&" if urllib.parse.urlsplit(url).query else "?"
                url = url + sep + urllib.parse.urlencode(clean, doseq=True)

        ck = "%s %s %s" % ("auth" if self.token else "anon", method, url)
        if allow_cache:
            hit = self._cache_get(ck)
            if hit is not None:
                with self._lock:
                    self.cache_hits += 1
                return hit

        headers = {"User-Agent": UA}
        # 必须显式要 gzip。urllib 默认**不发** Accept-Encoding，于是 per_page=100 的搜索
        # 响应会以 570 KB 未压缩体走链路，实测约半数在中途被掐断
        # （`http.client.IncompleteRead`）。同一 URL 六轮实测：不压缩 ok=4/断=2、
        # 平均线上 569446 B；gzip ok=6/断=0、平均线上 73077 B（7.8×）。
        # 解压后字节数两者完全一致（570063 B），所以这只是传输层编码，语义无损。
        headers["Accept-Encoding"] = "gzip"
        if accept:
            headers["Accept"] = accept
        # Authorization 照常进 headers，**但必须配 _CrossHostAuthStrip**：
        # 裸 headers[...] 会被 stdlib 原样带到 302 的目标主机（实测 forwarded=True）。
        # 不用 add_unredirected_header 的原因：它对**任何** redirect 都不复制，
        # 包括同域的（如 api.github.com 补斜杠 301）—— 那会让私有库在同域跳转
        # 后掉鉴权，从「泄漏」变成「静默 404」。所以策略是：
        #   同域 301 → 保留 token；跨域 302 → handler 剥掉。
        if self.token and host_is_trusted(url):
            headers["Authorization"] = "Bearer " + self.token

        attempts = TRANSPORT_RETRIES if retries is None else max(0, int(retries))
        # IP 级间歇封锁需要**跨过整个关闭窗口**。普通退避是 1s/2s/4s，三次全落在
        # 关闭期内（实测连续 3 轮全 000/URLError 才恢复）——所以给网络层单独的
        # 重试预算，指数退避但**抬到 45 s**，把总跨度拉到分钟量级。
        net_attempts = max(attempts, IP_BLOCK_RETRIES)
        last_exc = None
        for attempt in range(net_attempts + 1):
            self.limiter.wait()
            req = urllib.request.Request(url, headers=headers, method=method)
            self.requests += 1
            try:
                with open_request(req, timeout=timeout or self.timeout) as r:
                    status = int(getattr(r, "status", 200) or 200)
                    hdr = dict(r.headers.items())
                    body, truncated = self._read_body(r)
                    # 截断的体不解压：半截 gzip 流必然解失败，白白多一次异常；
                    # 而它本来就会被当成 truncated 重试或上报。
                    if not truncated:
                        body = self._inflate(body, hdr)
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                hdr = dict(getattr(exc, "headers", {}) or {})
                try:
                    body = exc.read() or b""
                except Exception:  # noqa: BLE001
                    body = b""
                truncated = False
                body = self._inflate(body, hdr)
            except (urllib.error.URLError, http.client.HTTPException,
                    TimeoutError, ConnectionError, OSError) as exc:
                # 传输层故障：可重试。最后一次仍失败才把异常抛出去 —— 但要带上
                # 「试了几次」，否则调用方无法区分「一次没通」和「一直没通」。
                last_exc = exc
                self.transport_errors += 1
                if attempt < net_attempts:
                    self.sleeper(min(IP_BLOCK_BACKOFF_CAP_S, BACKOFF_BASE_S * (2 ** attempt)))
                    continue
                raise TransportError(
                    "%s 连续 %d 次传输失败: %s: %s"
                    % (url, net_attempts + 1, type(exc).__name__, exc),
                    attempts=net_attempts + 1, last=exc) from exc

            self.last_headers = hdr
            if truncated:
                # 半截 body 不能进缓存，也不能交给 json() 去猜
                self.transport_errors += 1
                if attempt < net_attempts:
                    self.sleeper(min(IP_BLOCK_BACKOFF_CAP_S, BACKOFF_BASE_S * (2 ** attempt)))
                    continue
                raise TransportError(
                    "%s 响应被截断（重试 %d 次仍未完整，已读 %d 字节）"
                    % (url, net_attempts, len(body)),
                    attempts=net_attempts + 1, partial=body, truncated=True)

            out = (status, hdr, body)
            if allow_cache and 200 <= status < 300:
                self._cache_put(ck, out)
            return out

        raise TransportError("%s 不可达: %r" % (url, last_exc))

    def json(self, path_or_url, params=None, accept=None, method="GET",
             allow_cache=True):
        status, hdr, body = self.request(path_or_url, params=params, accept=accept,
                                         method=method, allow_cache=allow_cache)
        try:
            data = json.loads(body.decode("utf-8", "replace")) if body else {}
        except ValueError:
            data = {"_raw": body[:400].decode("utf-8", "replace")}
        return status, hdr, data


def classify_status(status, data=None, headers=None, now_s=None):
    """把 HTTP 状态翻成「可执行的一步」。返回 (action, message, retry_after_ms)。

    action ∈ {ok, retry, quota, auth, notfound, invalid, fail}
    这条是本库最像 dsh-github-repo-search 的地方：`401/403/422` 各自对应一个
    完全不同的下一步，把四个都报成「请求失败」会让人去做无用功。
    """
    msg = ""
    if isinstance(data, dict):
        msg = _s(data.get("message"))
    ra = parse_retry_after_ms(headers, now_s=now_s) if headers else None

    if 200 <= status < 300:
        return "ok", msg, None
    if status == 401:
        return "auth", "token 无效或已过期 —— 换一个，或删掉 ~/.dsh/.credentials.yaml 里的 GITHUB_TOKEN", None
    if status == 403:
        low = msg.lower()
        # **顺序是有意义的**：GitHub 的二级限流消息是
        #   "You have triggered a secondary rate limit" / "...abuse detection"
        # 里面**也**含 "rate limit" 字样，所以先判 "rate limit" 会把二级限流
        # 一律吞成「配额耗尽」。两者的处置完全不同：
        #   · 主限流(quota)  —— 等到 reset 时间点，等多久由上游给；
        #   · 二级限流(retry) —— 立刻降并发/降频，等 5 秒再试，配额其实还在。
        # 实测（2026-12-10 gate）：把顺序写反时三个 403 塌成 {quota, fail} 两档。
        if "secondary" in low or "concurrency" in low or "abuse" in low:
            return "retry", "二级限流（并发/频率），降低并发后重试", (ra or 5000)
        if "rate limit" in low or ra:
            if ra:
                return "quota", "被限流，%.0f 秒后可重试" % (ra / 1000.0), ra
            return "quota", "被限流（未给 retry-after），建议退避 60 秒或降低 --max-requests", None
        return "fail", "403 且不是限流: %s" % (msg or "无消息"), None
    if status == 404:
        return "notfound", "资源不存在（或对匿名不可见 —— 私有库需要 token）", None
    if status == 422:
        # 422 的真正信息在 `errors[]` 里，不在 `message` 里 —— `message` 恒为
        # "Validation Failed"，而 `errors[0].message` 才是
        # "Search text is required when searching commits..."。只读 message
        # 等于把最有用的那句丢掉，人看到的就是一句无信息量的 "Validation Failed"。
        detail = msg or "无消息"
        errs = data.get("errors") if isinstance(data, dict) else None
        if isinstance(errs, list):
            # `errs` 里可能有非 dict 元素，所以不要回过头去取 `errs[0]["code"]`。
            parts = [p for p in (_s(e.get("message")) if isinstance(e, dict) else ""
                                for e in errs) if p]
            if parts:
                detail = "; ".join(parts)
        return "invalid", "查询语法被拒绝: %s" % detail, None
    if status == 429:
        return "quota", "429 限流，%.0f 秒后重试" % ((ra or 60000) / 1000.0), (ra or 60000)
    if 500 <= status < 600:
        return "retry", "上游 %d，可退避重试" % status, 3000
    return "fail", "HTTP %d: %s" % (status, msg or "无消息"), None


def search_page(transport, kind, q, page=1, per_page=PER_PAGE_MAX, sort=None,
                order=None, seen_hook=None):
    """取一页搜索结果，翻成 `{"items","total","incomplete"}`，异常翻成 QuotaStop/AuthStop。

    这是 `bisect_crawl` 的默认 fetch_page 实现；分离出来是为了让 CLI 能直接用
    `search` 动词做「单查询多页」，两者共用同一套错误翻译。
    """
    if kind not in SEARCH_KINDS:
        raise ValueError("不支持的 kind: %r" % (kind,))
    params = {"q": q, "page": page, "per_page": min(int(per_page), PER_PAGE_MAX)}
    if sort:
        params["sort"] = sort
    if order:
        params["order"] = order
    accept = ("application/vnd.github.text-match+json" if kind in ("code", "issues")
              else None)
    status, hdr, data = transport.json(SEARCH_KINDS[kind], params=params, accept=accept)
    action, msg, ra = classify_status(status, data, hdr)
    if action == "quota":
        raise QuotaStop(msg, retry_after_ms=ra, status=status, action=action)
    if action == "auth":
        raise AuthStop(msg)
    if action in ("invalid", "notfound"):
        raise QuotaStop("%s（%s）" % (msg, action), retry_after_ms=None,
                        status=status, action=action)
    if action in ("retry", "fail"):
        raise QuotaStop("%s（%s）" % (msg, action), retry_after_ms=ra,
                        status=status, action=action)
    if seen_hook:
        seen_hook(hdr)
    try:
        total = int(data.get("total_count") or 0)
    except (TypeError, ValueError):
        total = 0
    return {"items": data.get("items") or [], "total": total,
            "incomplete": bool(data.get("incomplete_results"))}


def repo_spec(spec):
    """把 `owner/name`、`github.com/owner/name`、`owner/name@ref` 解析成结构化。

    下游要用它拼 clone URL 和目录名，所以 ref 必须单独拆出来 —— 否则一个
    `@` 会被 git 当成 SSH 用户名分隔符，clone 直接失败。
    """
    s = _s(spec).strip()
    if not s:
        raise ValueError("空仓库标识")
    ref = None
    if "@" in s:
        head, _, tail = s.rpartition("@")
        if head and tail and "/" in head:
            s, ref = head, tail
    s = re.sub(r"^(https?://)?(www\.)?github\.com/", "", s, flags=re.I)
    s = s.strip("/")
    if s.endswith(".git"):
        s = s[:-4]
    m = re.match(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$", s)
    if not m:
        raise ValueError("不是 owner/name 形式: %r" % (spec,))
    return {"full_name": "%s/%s" % (m.group(1), m.group(2)),
            "owner": m.group(1), "name": m.group(2), "ref": ref}


def local_dir_name(full_name):
    """落盘目录名。`/` 在 Windows 上是分隔符，必须换掉；大小写不同的同名仓库
    在大小写不敏感的文件系统上会互相覆盖，所以统一小写。"""
    return _s(full_name).replace("/", "__").lower()


def clone_argv(url, dest, depth=1, single_branch=False, bare=False,
               filter_spec=None, extra=None, ref=None):
    """构造 git clone 参数（纯函数，gate 可以逐项断言，不必真跑 git）。

    `ref` 必须落到 `--branch` 上：`repo_spec()` 把 `owner/name@ref` 拆出了 ref，
    若这里不消费它，`git clone` 会**静默拉默认分支** —— 降级路径（codeload）拿到了
    ref、git 路径没拿到，两条路给出不同的快照，而结果里看不出区别。
    `--branch` 对分支和 tag 都成立；对裸 sha 不成立（git clone --branch 不接 sha），
    所以调用方只应传分支/tag。
    """
    argv = ["git", "clone", "--quiet"]
    if depth:
        argv += ["--depth", str(int(depth))]
    if single_branch:
        argv += ["--single-branch"]
    if bare:
        argv += ["--bare"]
    if filter_spec:
        argv += ["--filter", filter_spec]
    if ref:
        argv += ["--branch", str(ref)]
    argv += [url, dest]
    if extra:
        argv += [str(x) for x in extra]
    return argv


def archive_url(full_name, ref=None):
    base = "%s/repos/%s/%s" % (API_BASE, full_name,
                               "zipball/" + urllib.parse.quote(ref) if ref else "zipball")
    return base


def codeload_url(full_name, ref=None, fmt="tar.gz"):
    """codeload 直链 —— git 协议被阻断时的唯一可用传输。

    实测（2026-12-10，本机）：
      `git clone https://github.com/sindresorhus/got.git` →
          `Recv failure: Connection was reset`（TLS 层重置，TIPC 端口探测全 OK）
      `https://codeload.github.com/.../tar.gz/refs/heads/main` →
          OK 889228 bytes / 15.7 s
    所以「仓库拉起」不能只靠 git；codeload 是同一台机器上唯一通的路。

    ref=None 用仓库默认分支（codeload 支持 `/tar.gz/HEAD`）。
    """
    fn = _s(full_name).strip().strip("/")
    tail = urllib.parse.quote(_s(ref).strip().strip("/")) if ref else "HEAD"
    return "https://codeload.github.com/%s/%s/%s" % (fn, fmt, tail)


def safe_extract_tar(buf, dest_dir, max_bytes=512 << 20, max_files=20000,
                     keep_inside_symlinks=True):
    """把 GitHub 的 tar.gz 安全解包到 dest_dir，并剥掉顶层目录。

    安全闸（缺一条就是真实的逃逸面）：
      1. 成员路径归一后不得含 `..` / 绝对路径 / 盘符；
      2. 拒 hardlink / device / fifo，以及**指向解包目录之外**的软链；
      3. 字节数与条目数都有上限，防 zip-bomb；
      4. 顺序不可换：**先写全部普通文件与目录，最后才创建软链**。若边解边建软链，
         后续 `root/link/child` 这类成员的写入会**穿过软链**落到链接目标上，
         等于把闸门 1 的 `..` 检查整个绕开（这是 tar 逃逸最经典的形态）。

    关于 keep_inside_symlinks：实测 `psf/requests` 里有两条仓库自带的相对软链
    （`tests/certs/mtls/client/ca -> ../../expired/ca/`、`tests/certs/valid/ca ->
    ../expired/ca`），归一路径后都在归档内部且目标是目录。一律拒绝会静默丢文件、
    损害代码保真度；因此默认**放行指向解包目录内部的相对软链**，只拒越界的。
    Windows 上创建软链需要特权，失败时记为 skipped 原因 `symlink-denied-by-os`，
    **不**回退成复制（复制会伪造出与仓库不同的内容形态）。

    返回 (written_files, skipped, stripped_root)。
    """
    import shutil
    import tarfile

    os.makedirs(dest_dir, exist_ok=True)
    written = []
    skipped = []
    pending_links = []
    total = 0
    root = None
    real_dest = os.path.realpath(dest_dir)

    def _inside(path):
        rp = os.path.realpath(path)
        return rp == real_dest or rp.startswith(real_dest + os.sep)

    with tarfile.open(fileobj=io.BytesIO(buf), mode="r:gz") as tf:
        members = tf.getmembers()
        # 顶层目录要从**第一个成员**取候选，再**验证全体成员共享它**才真正剥离。
        #
        # 两个都不能省，各自对应一个真缺陷：
        # 1) 只看「第一个含 / 的成员」→ GitHub 包里顶层目录自己也占一个成员且名字
        #    不带尾随斜杠（`myrepo-main`），等到 `root/file` 才设 root 时，那个目录
        #    成员已按未剥离路径建出来 → 目标里多一个空目录（gate 抓到）。
        # 2) 只看第一个成员就信任它 → 若第一个成员是 `r-main/../evil.txt`，候选 root
        #    里含 `..`，弱实现会据此剥出一条合法前缀。先取首段再要求全体共享。
        # 多根归档（没有共同顶层）**不剥**，这是安全侧默认。
        if members:
            first_parts = [p for p in
                           (members[0].name or "").replace("\\", "/").split("/")
                           if p and p != "."]
            cand = first_parts[0] if first_parts else None
            if cand and cand != ".." and ":" not in cand:
                shared = True
                for m in members:
                    parts = [p for p in
                             (m.name or "").replace("\\", "/").split("/")
                             if p and p != "."]
                    if not parts or parts[0] != cand:
                        shared = False
                        break
                if shared:
                    root = cand

        for m in members[:max_files]:
            name = (m.name or "").replace("\\", "/")
            parts = [p for p in name.split("/") if p and p != "."]
            if root and parts and parts[0] == root:
                parts = parts[1:]
            if not parts:
                continue
            if any(p == ".." for p in parts) or name.startswith("/") or ":" in parts[0]:
                skipped.append({"name": name, "why": "路径逃逸"})
                continue
            if not (m.isreg() or m.isdir() or m.issym()):
                skipped.append({"name": name, "why": "非普通文件（硬链/设备/管道）"})
                continue

            target = os.path.join(dest_dir, *parts)
            if not _inside(target):
                skipped.append({"name": name, "why": "归一后越出目标目录"})
                continue

            if m.issym():
                # 软链一律延后；这里只做静态判定，不落盘
                if not keep_inside_symlinks:
                    skipped.append({"name": name, "why": "软链（keep_inside_symlinks=False）"})
                    continue
                link = (m.linkname or "").replace("\\", "/")
                if link.startswith("/") or ":" in link.split("/")[0]:
                    skipped.append({"name": name, "why": "软链指向绝对路径"})
                    continue
                # 链接目标按**归档内 posix 路径**归一（不能用 os.path：
                # Windows 上会把 `a/b` 当相对路径拼成反斜杠，且盘符判定会误伤）
                resolved = posixpath.normpath(posixpath.join(posixpath.dirname(name), link))
                if resolved.startswith(".."):
                    skipped.append({"name": name, "why": "软链越出归档根"})
                    continue
                # 目标必须真的在本次归档里，避免建出悬空链
                if not any((mm.name or "").replace("\\", "/").rstrip("/") == resolved.rstrip("/")
                           for mm in members):
                    skipped.append({"name": name, "why": "软链目标不在归档内"})
                    continue
                pending_links.append((target, link, name))
                continue

            if m.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            total += m.size
            if total > max_bytes:
                skipped.append({"name": name, "why": "超出字节上限"})
                continue
            os.makedirs(os.path.dirname(target) or dest_dir, exist_ok=True)
            fh = tf.extractfile(m)
            if fh is None:
                skipped.append({"name": name, "why": "无法读取成员"})
                continue
            with open(target, "wb") as out:
                shutil.copyfileobj(fh, out, length=1 << 20)
            written.append(target)
        if len(members) > max_files:
            skipped.append({"name": "<剩余>", "why": "超出条目上限 %d" % max_files})

    # 第二轮：所有普通文件落盘之后才建软链（顺序即安全闸第 4 条）
    for target, link, name in pending_links:
        if not _inside(target):
            skipped.append({"name": name, "why": "软链落点越出目标目录"})
            continue
        try:
            os.makedirs(os.path.dirname(target) or dest_dir, exist_ok=True)
            # Windows 解析**相对**软链目标时把 `/` 当普通字符：`os.symlink("a/b", L)`
            # 会建出一条 islink=True 但 isdir/exists=False 的悬空链（实测，
            # 同一目标写成 `a\b` 才解析成功；绝对路径两种写法都能用）。
            # 归档里的 linkname 永远是 POSIX `/`，所以落盘前按 os.sep 对齐。
            link_arg = link if os.sep == "/" else link.replace("/", os.sep)
            # 目标是目录还是文件：按归档成员名判定，不看落盘结果 ——
            # 软链可能先于其目标存在（同一批延后创建），此时 os.path.isdir 为假。
            target_is_dir = any(
                (mm.name or "").replace("\\", "/").rstrip("/") ==
                posixpath.normpath(posixpath.join(posixpath.dirname(name), link)
                                   ).rstrip("/")
                and mm.isdir()
                for mm in members)
            os.symlink(link_arg, target, target_is_directory=target_is_dir)
            written.append(target)
        except (OSError, NotImplementedError) as exc:
            skipped.append({"name": name, "why": "symlink-denied-by-os: %s" % exc})

    return written, skipped, root


def plan_requests(queries, pages_per_query, budget):
    """干跑：算这次会打多少请求，以及在哪一条会撞预算。

    有这个函数的原因：`--max-requests` 是硬闸，但「40 个请求够不够覆盖 3 条查询
    × 5 页」这种算术不该让人心算。算错的结果是只抓到半份却看起来完整。
    """
    qs = [q for q in (queries or []) if _s(q).strip()]
    per = max(1, int(pages_per_query or 1))
    want = len(qs) * per
    covered = 0
    rows = []
    for i, q in enumerate(qs):
        take = 0
        for _ in range(per):
            if covered >= int(budget or 0):
                break
            covered += 1
            take += 1
        rows.append({"query": q, "pages_planned": per, "pages_affordable": take,
                     "fully_covered": take >= per})
    return {"queries": rows, "requests_wanted": want, "requests_affordable": covered,
            "budget": int(budget or 0), "short": want > covered}


def load_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def save_json(path, obj):
    d = os.path.dirname(os.path.abspath(path))
    if d:
        os.makedirs(d, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=1)
    os.replace(tmp, path)
    return path


def check_writable_path(path, what="输出文件", probe_only=False):
    """在**打网络之前**确认这个路径写得进去；写不进去就现在抛，别等跑完。

    2026-12-11 实测的真实浪费：`crawl --out "tmp/scrape/python>=1000.jsonl"`
    （文件名里的 `>` 在 Windows 上是非法字符）跑满了 220 次请求、约 6 分钟、
    消耗了 12288 条抓取配额，最后在 `_emit_rows` 落盘时抛
    `OSError: [Errno 22] Invalid argument`，整轮结果连一个字节都没有留下。
    抓取是不可重放的工作（请求预算与配额已经花掉了），所以路径必须前置校验。

    做法是**真的去创建父目录并试开一次**（不写内容），而不是靠字符串黑名单
    猜哪个字符非法 —— 黑名单永远漏（Windows 有 9 个保留字符、CON/PRN/NUL 等
    保留名、末尾点与空格、路径长度上限；POSIX 只有 `/` 和 NUL，但还可能是
    只读挂载或权限不足）。试开一次能同时覆盖所有这些。

    `probe_only=True` 时试开后就删掉试开的空文件 —— 预检不该在用户磁盘上
    留下 0 字节垃圾。默认 False（保留），因为 `write_jsonl` 之前的那次调用
    需要父目录存在。
    """
    path = (path or "").strip()
    if not path:
        raise ValueError("%s 路径为空" % what)
    d = os.path.dirname(os.path.abspath(path))
    if d:
        try:
            os.makedirs(d, exist_ok=True)
        except OSError as exc:
            raise ValueError(
                "%s 的父目录建不出来（%s）：%s —— 换一个可写的 --out 路径，"
                "不要等抓完才失败（抓取预算与配额不可重放）"
                % (what, d, exc))
    if os.path.isdir(path):
        raise ValueError("%s 指向一个目录（%s）" % (what, path))
    existed = os.path.exists(path)
    try:
        with open(path, "a", encoding="utf-8"):
            pass
    except OSError as exc:
        raise ValueError(
            "%s 写不进去（%s）：%s —— Windows 上文件名不能含 \\ / : * ? \" < > |"
            "，也不能叫 CON/PRN/AUX/NUL/COM1..9/LPT1..9，且不能以点或空格结尾。"
            " 换一个名字，不要等抓完才失败（抓取预算与配额不可重放）"
            % (what, path, exc))
    if probe_only and not existed:
        try:
            os.remove(path)
        except OSError:
            pass
    return path


def write_jsonl(path, rows):
    d = os.path.dirname(os.path.abspath(path))
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    return path


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def download(url, dst, *, token=None, expect_sha=None, expect_size=None,
             timeout=120, resume=True, transport=None):
    """带 Range 续传的下载 + 校验。

    沿用 ops/samples-batch.py 的 `.part` 约定（中断永远不留一个「看起来正常」
    的文件），加了 GitHub 特有的两件事：
      · 只有可信 host 才带 Authorization —— 302 到 S3 之后带 token 会被 400；
      · zipball 的 Content-Length 在重定向后才是真值，所以 size 校验只在
        调用方明确给了 expect_size 时才做。
    """
    part = dst + ".part"
    have = os.path.getsize(part) if (resume and os.path.exists(part)) else 0
    if expect_size and have > expect_size:
        os.remove(part)
        have = 0

    headers = {"User-Agent": UA}
    if have:
        headers["Range"] = "bytes=%d-" % have
    # 同 Transport.request：header 进 headers，跨域 302 由 _CrossHostAuthStrip 剥。
    # zipball 正是这条路径（api.github.com → objects.githubusercontent.com）。
    if token and host_is_trusted(url):
        headers["Authorization"] = "Bearer " + token
    resumed = bool(have)
    try:
        req = urllib.request.Request(url, headers=headers)
        r = open_request(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        return {"ok": False, "error": "HTTP %d" % exc.code, "bytes": have,
                "resumed": resumed, "status": exc.code}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc),
                "bytes": have, "resumed": resumed}

    if have and int(getattr(r, "status", 200) or 200) == 200:
        have = 0
        resumed = False

    got = have
    try:
        with open(part, "ab" if have else "wb") as fh:
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                fh.write(b)
                got += len(b)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc),
                "bytes": got, "resumed": resumed}
    finally:
        try:
            r.close()
        except Exception:  # noqa: BLE001
            pass

    if expect_size and got != int(expect_size):
        return {"ok": False, "error": "size %d != %d" % (got, int(expect_size)),
                "bytes": got, "resumed": resumed}
    sha = sha256_file(part)
    if expect_sha and sha.lower() != _s(expect_sha).lower():
        try:
            os.remove(part)
        except OSError:
            pass
        return {"ok": False, "error": "sha256 不匹配", "bytes": got,
                "resumed": resumed, "sha256": sha}
    if os.path.exists(dst):
        os.remove(dst)
    os.replace(part, dst)
    return {"ok": True, "bytes": got, "sha256": sha, "resumed": resumed}
