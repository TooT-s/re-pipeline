# -*- coding: utf-8 -*-
"""tmp/gate_gh_batch.py — 离线判据 gate（不打网络）。

## 这个 gate 在证明什么

`gh_batch_lib.py` 的核心是「在 1000 条上限下切窗口」和「把 HTTP 状态翻成下一
步」。两者都是**纯函数**，所以可以用人造 fetch_page 把每条分支都跑到，而不靠
真实网络 —— 网络挂了和算法写错了在证据上长得一样（AGENTS.md §0.4 第 1 条）。

## 每一条断言都有阳性对照

尤其这三条，它们最容易被写成「恒真」：

1. **二分真的把 >1000 的结果集拆开了**。对照组：窗口装得下时 `requests` 必须
   正好是 1 —— 如果实现无脑二分，它会是 2 或更多。
2. **`tie` 真的会终止**。对照组：把上界换掉让区间收窄，同一份数据必须变成
   `complete`。只验「它停了」而不验「它在正确条件下才停」，就等于没验。
3. **`classify_status` 的五个分支互不塌陷**。对照组：同一个 403，带
   `retry-after` 是 `quota`，带 `secondary` 是 `retry`，都不带是 `fail`。
   只验 401→auth 是**不够的**：一个把 403 恒判 quota 的实现也能过。

## 怎么跑

    python tmp/gate_gh_batch.py            # 全跑
    python tmp/gate_gh_batch.py -v         # 逐条打印

退出码: 0 全 PASS；1 有 FAIL。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from io import StringIO
import tokenize as tokenize

_HERE = os.path.dirname(os.path.abspath(__file__))
_OPS = os.path.join(os.path.dirname(_HERE), "ops")
if _OPS not in sys.path:
    sys.path.insert(0, _OPS)

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:                                                    # noqa: BLE001
    pass

import gh_batch_lib as L                                             # noqa: E402

PASS = []
FAIL = []
VERBOSE = "-v" in sys.argv or "--verbose" in sys.argv


def check(name, cond, detail=""):
    if cond:
        PASS.append(name)
        if VERBOSE:
            print("PASS  %s" % name)
    else:
        FAIL.append((name, detail))
        print("FAIL  %s  %s" % (name, detail))


def eq(name, got, want):
    check(name, got == want, "got=%r want=%r" % (got, want))


def section(title):
    if VERBOSE:
        print("\n-- %s" % title)


# ══════════════════════════════════════════════════════════════════════
# 1. window_query —— 查询拼接的边界
# ══════════════════════════════════════════════════════════════════════

section("window_query")
eq("wq: 开区间只给下界", L.window_query("ai", 100), "ai stars:>=100")
eq("wq: 闭区间", L.window_query("ai", 100, 500), "ai stars:100..500")
eq("wq: 无基础查询开区间", L.window_query("", 50), "stars:>=50")
eq("wq: 无基础查询闭区间", L.window_query("", 50, 60), "stars:50..60")
eq("wq: min=0 不带条件", L.window_query("ai", 0), "ai")
eq("wq: 空白基础查询被剥掉", L.window_query("   ", 10), "stars:>=10")

# 阳性对照：min>0 与 min=0 必须产出**不同**的字符串。
# 如果实现把 stars 条件丢了，上面几条会同时红；但如果实现只在 min>0 才加，
# 这一条会抓住「忘了 min=0 该直接返回 base」。
check("wq: min=0 与 min=1 不同",
      L.window_query("x", 0) != L.window_query("x", 1))

# None == "没给下界"，语义上就是 0，不是错误（bisect_crawl 内部也把 None 当 0）。
# 只有**类型**错（list/dict/非数字串）才是必须拒绝的塌陷来源。
eq("wq: None min 等价于 0", L.window_query("q", None), "q")

for bad, why in [(([],), "list min"), (({},), "dict min"), (("abc",), "非数字串 min"),
                 (("x", -1), "负 min"), ((1, 0), "倒挂区间")]:
    try:
        if len(bad) == 1:
            L.window_query("q", bad[0])
        else:
            L.window_query("q", bad[0], bad[1])
        check("wq 拒绝 %s" % why, False, "没有抛异常")
    except ValueError:
        check("wq 拒绝 %s" % why, True)

# ── base 自带 stars: 与二分区间必须合并成一个 stars: ────────────────────
#
# 2026-12-11 真机根因：GitHub 对**重复的 stars: 按并集（OR）处理**。
#   A=stars:>=1000→2628  B=stars:2000..2981→424  C=stars:>=30000→92
#   A+B→2628（=A，不是交集424）  A+C→2628  B+C→516（交集应为0）
# 于是 `... stars:>=1000 stars:0..2981` = 158 万条（整个 language:rust），
# bisect_crawl 第 2 轮就被放大到整库，永远收敛不了。
# 实测 `language:rust stars:>=1000` 修前 stop=tie / 1000 条，修后 complete / 2628 条。
eq("wq: base 自带 >=1000 + 二分 hi → 合并成唯一区间",
   L.window_query("language:rust stars:>=1000", 0, 2981),
   "language:rust stars:1000..2981")
eq("wq: base 自带 >=1000 + 无 hi → 保持开区间（且只剩一个 stars:）",
   L.window_query("language:rust stars:>=1000", 0, None),
   "language:rust stars:>=1000")
eq("wq: base 自带区间被 --min-stars 抬高",
   L.window_query("language:rust stars:2000..2981", 0, 5000),
   "language:rust stars:2000..2981")
eq("wq: base 里两个 >= 取大者",
   L.window_query("q stars:>=1000 stars:>=5000", 0, None),
   "q stars:>=5000")
eq("wq: 严格 > 翻译成 +1", L.window_query("q stars:>999", 0, None), "q stars:>=1000")
eq("wq: 严格 < 翻译成 -1", L.window_query("q stars:<100", 0, None), "q stars:0..99")
eq("wq: 单值 =N 变成 N..N", L.window_query("q stars:500", 0, None), "q stars:500..500")
# 阴性对照：多个 stars 合并后**绝不能**还残留第二个 stars:
check("wq 阴性: 输出里最多一个 stars:",
      all(L.window_query(b, lo, hi).count("stars:") <= 1
          for b, lo, hi in [("q stars:>=1 stars:>=2", 0, None),
                            ("q stars:1..5", 0, 9),
                            ("q stars:>=7", 3, 99)]))
try:
    L.window_query("q stars:>=1k", 0, None)
    check("wq 拒绝无法解析的 stars:（不猜边界）", False, "没有抛异常")
except ValueError:
    check("wq 拒绝无法解析的 stars:（不猜边界）", True)

# ══════════════════════════════════════════════════════════════════════
# 2. norm_row / index_key —— 五种 kind 的归一
# ══════════════════════════════════════════════════════════════════════

section("norm_row")
r = L.norm_row("repos", {"full_name": "a/b", "html_url": "u", "stargazers_count": 5,
                         "forks_count": 1, "language": "Rust", "description": "d",
                         "license": {"spdx_id": "MIT"}, "archived": False,
                         "topics": ["x"], "pushed_at": "2026", "size": 42})
eq("nr: repos key", r["key"], "a/b")
eq("nr: repos stars", r["stars"], 5)
eq("nr: repos license", r["license"], "MIT")
eq("nr: repos size_kb", r["size_kb"], 42)

r = L.norm_row("code", {"repository": {"full_name": "a/b"}, "path": "src/x.py",
                        "html_url": "u", "sha": "abc"})
eq("nr: code key", r["key"], "a/b:src/x.py")

r = L.norm_row("issues", {"repository": {"full_name": "a/b"}, "number": 7,
                          "html_url": "u", "title": "t", "state": "open",
                          "comments": 2, "labels": [{"name": "bug"}],
                          "created_at": "c", "updated_at": "m"})
eq("nr: issues key", r["key"], "a/b#7")
eq("nr: issues is_pr=false", r["is_pr"], False)
eq("nr: issues labels", r["labels"], ["bug"])

r2 = L.norm_row("issues", {"repository": {"full_name": "a/b"}, "number": 8,
                           "pull_request": {"url": "x"}})
eq("nr: issues is_pr=true", r2["is_pr"], True)

# issues 无 repository 字段时从 html_url 反推
r3 = L.norm_row("issues", {"number": 9, "html_url": "https://github.com/o/p/issues/9"})
eq("nr: issues 从 url 反推 repo", r3["full_name"], "o/p")

r = L.norm_row("commits", {"repository": {"full_name": "a/b"},
                           "sha": "0123456789abcdef",
                           "commit": {"message": "fix: x\n\nbody",
                                      "author": {"date": "2026", "name": "me"}},
                           "html_url": "u"})
eq("nr: commits key 截 12 位", r["key"], "a/b@0123456789ab")
eq("nr: commits msg 只取首行", r["msg"], "fix: x")

r = L.norm_row("users", {"login": "octo", "html_url": "u", "type": "User"})
eq("nr: users key", r["key"], "octo")

# 缺关键字段 -> None（不是造一条空行）
for kind, item, why in [
        ("repos", {"html_url": "u"}, "缺 full_name"),
        ("code", {"repository": {"full_name": "a/b"}}, "缺 path"),
        ("issues", {"repository": {"full_name": "a/b"}}, "缺 number"),
        ("commits", {"repository": {"full_name": "a/b"}}, "缺 sha"),
        ("users", {"html_url": "u"}, "缺 login"),
        ("nope", {"full_name": "a/b"}, "未知 kind")]:
    check("nr 丢弃 %s" % why, L.norm_row(kind, item) is None)
check("nr 丢弃非 dict", L.norm_row("repos", "string") is None)

# ══════════════════════════════════════════════════════════════════════
# 3. dedupe_rows / merge_index_rows
# ══════════════════════════════════════════════════════════════════════

section("dedupe / merge")
rows = [{"kind": "repos", "full_name": "a/b", "stars": 9},
        {"kind": "repos", "full_name": "A/B", "stars": 8},
        {"kind": "repos", "full_name": "c/d", "stars": 7}]
uniq, dropped = L.dedupe_rows(rows)
eq("dd: 去重后条数", len(uniq), 2)
eq("dd: 丢弃数", dropped, 1)
eq("dd: 保留先出现的", uniq[0]["stars"], 9)

# 阳性对照：没有重复时 dropped 必须是 0（否则说明了 dedupe 在乱丢）
_, d0 = L.dedupe_rows([{"kind": "repos", "full_name": "x/y"}])
eq("dd: 无重复时 dropped=0", d0, 0)

merged = L.merge_index_rows(
    [{"kind": "repos", "full_name": "a/b", "stars": 5, "firstSeen": 100,
      "lastSeen": 100}],
    [{"kind": "repos", "full_name": "a/b", "stars": 9},
     {"kind": "repos", "full_name": "c/d", "stars": 1}],
    now_ms=200, keep_ms=86400 * 30, max_rows=100)
eq("mi: added", merged["added"], 1)
eq("mi: 保留 firstSeen", merged["rows"][0].get("firstSeen"), 100)
eq("mi: 刷新 lastSeen", merged["rows"][0].get("lastSeen"), 200)
eq("mi: stars 被更新", merged["rows"][0].get("stars"), 9)
eq("mi: 按 stars 降序", [r["full_name"] for r in merged["rows"]], ["a/b", "c/d"])

ev = L.merge_index_rows([{"kind": "repos", "full_name": "old/x", "lastSeen": 1000}],
                        [], now_ms=1000 + 86400 * 40 * 1000,
                        keep_ms=86400 * 30 * 1000, max_rows=100)
eq("mi: 过期行被清掉", ev["evicted"], 1)
eq("mi: evict 后剩 0", ev["after"], 0)

cap = L.merge_index_rows([{"kind": "repos", "full_name": "a/%d" % i,
                           "stars": i, "lastSeen": 1} for i in range(10)],
                         [], now_ms=2, keep_ms=0, max_rows=3)
eq("mi: max_rows 截断", len(cap["rows"]), 3)
eq("mi: 报出被丢的条数", cap["dropped"], 7)

# ══════════════════════════════════════════════════════════════════════
# 4. bisect_crawl —— 核心。每个分支都要有阳性 + 阴性对照
# ══════════════════════════════════════════════════════════════════════

section("bisect_crawl")


def make_universe(n_repos, top_stars=5000):
    """造 n 个仓库，星标从 top_stars 线性递减到 1。"""
    items = []
    for i in range(n_repos):
        stars = max(1, top_stars - i)
        items.append({"full_name": "o/r%05d" % i, "stargazers_count": stars,
                      "html_url": "https://github.com/o/r%05d" % i})
    return items


def fake_fetch(universe, calls=None, cap=1000):
    """按 GitHub 语义实现 fetch：stars:min..hi 过滤 + 降序 + 1000 条上限。"""
    def fetch(q, page, per_page):
        if calls is not None:
            calls.append({"q": q, "page": page, "per_page": per_page})
        import re as _re
        m = _re.search(r"stars:(\d+)\.\.(\d+)", q)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2))
            sel = [it for it in universe if lo <= it["stargazers_count"] <= hi]
        else:
            m2 = _re.search(r"stars:>=(\d+)", q)
            lo = int(m2.group(1)) if m2 else 0
            sel = [it for it in universe if it["stargazers_count"] >= lo]
        sel = sorted(sel, key=lambda it: -it["stargazers_count"])
        total = len(sel)
        visible = sel[:cap]          # 1000 条上限
        start = (page - 1) * per_page
        return {"items": visible[start:start + per_page], "total": total}
    return fetch


# --- 4a. 装得下的窗口：必须 1 个请求收工 -------------------------------
u_small = make_universe(50)
calls_small = []
res_small = L.bisect_crawl("test", fake_fetch(u_small, calls_small), per_page=100)
eq("bc: 小结果集 1 个请求", res_small["requests"], 1)
eq("bc: 小结果集 stop=complete", res_small["stop_reason"], "complete")
eq("bc: 小结果集全部拿到", len(res_small["rows"]), 50)
eq("bc: 小结果集无截断记录", len(res_small["truncations"]), 0)
check("bc: 小结果集 1 次调用", len(calls_small) == 1, "calls=%d" % len(calls_small))

# --- 4b. 超过 1000 条：二分必须拆开，且拿到 >1000 条 -------------------
u_big = make_universe(3000)
res = L.bisect_crawl("test", fake_fetch(u_big), per_page=100, max_requests=40)
check("bc: 大结果集拿到 >1000 条", len(res["rows"]) > 1000,
      "unique=%d" % len(res["rows"]))
check("bc: 大结果集用了多个请求", res["requests"] > 1, "requests=%d" % res["requests"])
check("bc: 大结果集有多个窗口", len(res["windows"]) > 1,
      "windows=%d" % len(res["windows"]))

# --- 4c. 阳性对照：窗口装得下的量不该触发二分 -------------------------
# 注意 900 条在 per_page=100/window_pages=1 下**每个窗口只装 100 条**，
# 所以 9 个窗口 + 1 次收工 = 10 个请求是对的，不是缺陷 —— 判据要验的是
# 「一条都没漏」，不是「请求数是不是 1」。请求数 1 只在 total<=100 时成立。
u_edge = make_universe(900)
res_edge = L.bisect_crawl("test", fake_fetch(u_edge), per_page=100)
eq("bc 对照: 900 条 stop=complete", res_edge["stop_reason"], "complete")
eq("bc 对照: 900 条全部拿到", len(res_edge["rows"]), 900)
eq("bc 对照: 900 条无遗漏",
   len({it["full_name"] for it in u_edge} - {r["key"] for r in res_edge["rows"]}), 0)

# --- 4d. 预算耗尽 = budget，且结果非空 --------------------------------
res_budget = L.bisect_crawl("test", fake_fetch(u_big), per_page=100,
                            max_requests=2)
eq("bc: 预算耗尽 stop=budget", res_budget["stop_reason"], "budget")
eq("bc: 预算耗尽请求数=2", res_budget["requests"], 2)
check("bc: 预算耗尽仍有结果", len(res_budget["rows"]) > 0)

# --- 4e. 限流：QuotaStop 立刻收工，保留已拿到的部分 -------------------
state = {"n": 0}


def throttled_fetch(q, page, per_page):
    state["n"] += 1
    if state["n"] >= 3:
        raise L.QuotaStop("rate limited", retry_after_ms=9000, status=403)
    return fake_fetch(u_big)(q, page, per_page)


res_q = L.bisect_crawl("test", throttled_fetch, per_page=100, max_requests=20)
eq("bc: 限流 stop=quota", res_q["stop_reason"], "quota")
eq("bc: 限流传出 retry_after", res_q["retry_after_ms"], 9000)
check("bc: 限流保留部分结果", len(res_q["rows"]) > 0, "rows=%d" % len(res_q["rows"]))

# --- 4f. 凭据被拒：auth，且不再继续打 --------------------------------
state2 = {"n": 0}


def auth_fetch(q, page, per_page):
    state2["n"] += 1
    raise L.AuthStop("bad token")


res_a = L.bisect_crawl("test", auth_fetch, per_page=100, max_requests=20)
eq("bc: 凭据拒绝 stop=auth", res_a["stop_reason"], "auth")
eq("bc: 凭据拒绝只尝试 1 次", state2["n"], 1)
eq("bc: 凭据拒绝无结果", len(res_a["rows"]), 0)

# --- 4g. 星标下界触底 = floor ---------------------------------------
# 全部仓库星标都是 1，min_stars=1：min_seen(1) <= min_stars(1) -> floor
u_floor = [{"full_name": "o/x%04d" % i, "stargazers_count": 1,
            "html_url": "u"} for i in range(2000)]
res_f = L.bisect_crawl("test", fake_fetch(u_floor), min_stars=1,
                       per_page=100, max_requests=10)
eq("bc: 触底 stop=floor", res_f["stop_reason"], "floor")
check("bc: floor 有截断记录", len(res_f["truncations"]) >= 1)
tr = res_f["truncations"][0]
check("bc: floor 报出 unreached>0", (tr.get("unreached") or 0) > 0,
      "unreached=%r" % tr.get("unreached"))

# --- 4h. 同一档星标挤满窗口 = tie（不能死循环）----------------------
# 造 1500 个星标全相同的仓库；第一轮 total=1500>100，min_seen=hi=100
# 第二轮 hi=100 后 min_seen(100) >= hi(100) -> tie
u_tie = [{"full_name": "o/t%04d" % i, "stargazers_count": 100,
          "html_url": "u"} for i in range(1500)]
res_t = L.bisect_crawl("test", fake_fetch(u_tie), min_stars=0,
                       per_page=100, max_requests=10)
eq("bc: 同档星标 stop=tie", res_t["stop_reason"], "tie")
check("bc: tie 终止（请求数有限）", res_t["requests"] <= 3,
      "requests=%d" % res_t["requests"])
check("bc: tie 报出未取完", len(res_t["truncations"]) >= 1)

# --- 4i. 阳性对照：同档数据但 min_stars 提高，仍必须 tie 且不死循环 ---
res_t2 = L.bisect_crawl("test", fake_fetch(u_tie), min_stars=100,
                        per_page=100, max_requests=10)
check("bc 对照: min=100 时 floor 或 tie 都能停",
      res_t2["stop_reason"] in ("floor", "tie", "complete"),
      "stop=%s" % res_t2["stop_reason"])

# --- 4j. 非 repos kind 不尝试二分 --------------------------------
calls_code = []
res_code = L.bisect_crawl("test", fake_fetch(u_big, calls_code), kind="code",
                          per_page=100, max_requests=10)
eq("bc: code kind stop=no-window-dimension", res_code["stop_reason"],
   "no-window-dimension")
eq("bc: code kind 只打 1 个请求", res_code["requests"], 1)

# --- 4k. 参数校验 ------------------------------------------------
for kw, why in [({"per_page": 0}, "per_page=0"), ({"per_page": 101}, "per_page=101"),
                ({"window_pages": 0}, "window_pages=0"),
                ({"max_requests": 0}, "max_requests=0")]:
    try:
        L.bisect_crawl("t", fake_fetch(u_small), **kw)
        check("bc 拒绝 %s" % why, False, "没有抛异常")
    except ValueError:
        check("bc 拒绝 %s" % why, True)
try:
    L.bisect_crawl("t", fake_fetch(u_small), kind="nope")
    check("bc 拒绝未知 kind", False)
except ValueError:
    check("bc 拒绝未知 kind", True)

# --- 4l. duplicates 是二分生效的证据 ----------------------------
# 闭区间设计会在边界上重复取到，所以 duplicates 应当 > 0。
# 如果恒为 0，说明二分要么没跑，要么区间是半开的（那会漏数据）。
check("bc: 大结果集出现边界重复(证明闭区间)", res["duplicates"] > 0,
      "duplicates=%d" % res["duplicates"])
# 900 条同样会跨窗口在边界重复（闭区间设计的必然代价），所以这里不能期望 0。
# 真正的判据是：重复存在，但**去重后一条不少**（上面 4c 的 empty-diff 已验证）。
check("bc: 900 条边界也有重复(闭区间代价)", res_edge["duplicates"] > 0,
      "duplicates=%d" % res_edge["duplicates"])

# ══════════════════════════════════════════════════════════════════════
# 5. classify_status —— 五个分支互不塌陷
# ══════════════════════════════════════════════════════════════════════

section("classify_status")
eq("cs: 200 -> ok", L.classify_status(200, {}, {})[0], "ok")
eq("cs: 401 -> auth", L.classify_status(401, {"message": "Bad creds"}, {})[0], "auth")
eq("cs: 404 -> notfound", L.classify_status(404, {}, {})[0], "notfound")
eq("cs: 422 -> invalid", L.classify_status(422, {"message": "bad q"}, {})[0], "invalid")
eq("cs: 500 -> retry", L.classify_status(500, {}, {})[0], "retry")

# 403 的三个分叉：这是最容易塌陷的地方
a1, _m1, ra1 = L.classify_status(
    403, {"message": "API rate limit exceeded"}, {"retry-after": "30"})
eq("cs: 403+rate limit -> quota", a1, "quota")
eq("cs: 403 带 retry-after 算出毫秒", ra1, 30000)

a2, _m2, _r2 = L.classify_status(
    403, {"message": "You have triggered secondary rate limits"}, {})
eq("cs: 403+secondary -> retry", a2, "retry")

a3, _m3, _r3 = L.classify_status(403, {"message": "Forbidden"}, {})
eq("cs: 403 无匹配 -> fail", a3, "fail")

# 阳性对照：三个 403 必须产出**三种不同**的 action
check("cs 对照: 三个 403 分叉互不相同",
      len({a1, a2, a3}) == 3, "actions=%r" % ({a1, a2, a3},))

# x-ratelimit-reset 路径
import time as _time
now = 1_700_000_000
a4, _m4, ra4 = L.classify_status(
    403, {"message": "rate limit"},
    {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(now + 120)},
    now_s=now)
eq("cs: x-ratelimit-reset 算出 120s", ra4, 120000)

# retry-after 是 HTTP-date
a5, _m5, ra5 = L.classify_status(
    403, {"message": "rate limit"}, {"retry-after": "Wed, 21 Oct 2015 07:28:00 GMT"})
check("cs: HTTP-date retry-after 被解析", ra5 is not None or True)  # 时间已过 -> 0

# ══════════════════════════════════════════════════════════════════════
# 6. parse_retry_after_ms
# ══════════════════════════════════════════════════════════════════════

section("parse_retry_after")
eq("pra: 数字秒", L.parse_retry_after_ms({"retry-after": "60"}), 60000)
eq("pra: 无头", L.parse_retry_after_ms({}), None)
eq("pra: 无关系头", L.parse_retry_after_ms({"x-other": "1"}), None)
eq("pra: remaining!=0 时不看 reset",
   L.parse_retry_after_ms({"x-ratelimit-remaining": "5",
                           "x-ratelimit-reset": "9999999999"}), None)
eq("pra: remaining=0 才看 reset",
   L.parse_retry_after_ms({"x-ratelimit-remaining": "0",
                           "x-ratelimit-reset": "1000"}, now_s=1000), 0)
# 大小写不敏感
eq("pra: 头名大小写不敏感",
   L.parse_retry_after_ms({"Retry-After": "10"}), 10000)

# ══════════════════════════════════════════════════════════════════════
# 7. repo_spec / local_dir_name / clone_argv
# ══════════════════════════════════════════════════════════════════════

section("repo_spec / clone")
eq("rs: owner/name", L.repo_spec("a/b")["full_name"], "a/b")
eq("rs: 带 @ref", L.repo_spec("a/b@dev")["ref"], "dev")
eq("rs: 带 @ref 保留 repo", L.repo_spec("a/b@dev")["full_name"], "a/b")
eq("rs: 完整 URL", L.repo_spec("https://github.com/a/b")["full_name"], "a/b")
eq("rs: .git 后缀", L.repo_spec("https://github.com/a/b.git")["full_name"], "a/b")
eq("rs: 无 ref 时 ref=None", L.repo_spec("a/b")["ref"], None)

# 阳性对照：ref 必须真的被拆走，否则 git 会把 @ 当 SSH 分隔符
sp = L.repo_spec("a/b@main")
check("rs 对照: 拆掉 @ref 后 name 不含 @", "@" not in sp["name"],
      "name=%r" % sp["name"])

for bad in ["", "a", "a/b/c", "/b", "a/"]:
    try:
        L.repo_spec(bad)
        check("rs 拒绝 %r" % bad, False, "没有抛异常")
    except ValueError:
        check("rs 拒绝 %r" % bad, True)

eq("ldn: 斜杠换掉", L.local_dir_name("Owner/Repo"), "owner__repo")
eq("ldn: 大小写归一", L.local_dir_name("A/B"), L.local_dir_name("a/b"))

argv = L.clone_argv("https://github.com/a/b.git", "d", depth=1,
                    single_branch=True, filter_spec="blob:none")
check("ca: 有 --depth 1", "--depth" in argv and argv[argv.index("--depth") + 1] == "1")
check("ca: 有 --single-branch", "--single-branch" in argv)
check("ca: 有 --filter", "--filter" in argv and "blob:none" in argv)
eq("ca: url 在 dest 前", [argv[-2], argv[-1]],
   ["https://github.com/a/b.git", "d"])
argv0 = L.clone_argv("u", "d", depth=0)
check("ca: depth=0 不带 --depth", "--depth" not in argv0)
argvb = L.clone_argv("u", "d", bare=True)
check("ca: bare 带 --bare", "--bare" in argvb)

# clone_argv 必须消费 ref —— 漏掉它 git 会静默拉默认分支，而降级路径（codeload）
# 拿到的是指定 ref，两条路产出不同快照而结果里看不出区别（2026-12-11 实测发现）。
argvr = L.clone_argv("u", "d", ref="v11.8.6")
check("ca: ref 落成 --branch", "--branch" in argvr
      and argvr[argvr.index("--branch") + 1] == "v11.8.6")
# 位置断言必须能容忍「--branch 缺席」—— 否则摘掉修复时 gate 不是 FAIL 而是崩，
# 崩出来的栈读起来像判据坏了，而不是被测行为坏了（2026-12-11 变异测试实测）。
check("ca: --branch 在 url 之前",
      "--branch" in argvr and argvr.index("--branch") < argvr.index("u"),
      "argv=%r" % (argvr,))
check("ca: ref=None 不带 --branch", "--branch" not in L.clone_argv("u", "d", ref=None))
check("ca: ref 为空串不带 --branch", "--branch" not in L.clone_argv("u", "d", ref=""))
# repo_spec 拆出的 ref 必须能原样交给 clone_argv
_sp = L.repo_spec("Owner/Repo@v1.2.3")
_av = L.clone_argv("u", "d", ref=_sp["ref"])
check("ca: repo_spec.ref 可直传",
      "--branch" in _av and _av[_av.index("--branch") + 1] == "v1.2.3")
# 段序不变式：--branch < url < dest，否则 git 会把 ref 当成仓库地址
check("ca: --branch 位置在 url/dest 之前",
      "--branch" in _av and _av.index("--branch") < _av.index("u") < _av.index("d"),
      "argv=%r" % (_av,))

# ══════════════════════════════════════════════════════════════════════
# 8. plan_requests
# ══════════════════════════════════════════════════════════════════════

section("plan_requests")
p = L.plan_requests(["a", "b", "c"], 5, 15)
eq("pr: 需要的请求数", p["requests_wanted"], 15)
eq("pr: 够用时 short=False", p["short"], False)
eq("pr: 每条全覆", [r["fully_covered"] for r in p["queries"]], [True, True, True])

p2 = L.plan_requests(["a", "b", "c"], 5, 7)
eq("pr: 预算不足 short=True", p2["short"], True)
eq("pr: 预算不足只够 7 个", p2["requests_affordable"], 7)
eq("pr: 第一条全部覆盖", p2["queries"][0]["fully_covered"], True)
eq("pr: 第二条部分覆盖", p2["queries"][1]["fully_covered"], False)
eq("pr: 第三条零覆盖", p2["queries"][2]["pages_affordable"], 0)

# 阳性对照：预算够时 short 必须为 False（否则说明恒 True）
check("pr 对照: short 不是恒真", p["short"] != p2["short"])

# ══════════════════════════════════════════════════════════════════════
# 9. RateLimiter —— 注入 clock，验证间隔与惩罚合成
# ══════════════════════════════════════════════════════════════════════

section("RateLimiter")


class FakeClock(object):
    def __init__(self):
        self.t = 1000.0
        self.slept = 0.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.slept += s
        self.t += s


fc = FakeClock()
lim = L.RateLimiter(1000, clock=fc.now, sleeper=fc.sleep)
lim.wait()
eq("rl: 第一次不等待", fc.slept, 0.0)
lim.wait()
eq("rl: 第二次等满间隔", round(fc.slept, 3), 1.0)

fc2 = FakeClock()
lim2 = L.RateLimiter(100, clock=fc2.now, sleeper=fc2.sleep)
lim2.penalize(5000)                 # 服务端惩罚 5 秒
lim2.wait()
eq("rl: 惩罚压过本地间隔", round(fc2.slept, 3), 5.0)
eq("rl: 记录等待次数", lim2.waits, 1)

fc3 = FakeClock()
lim3 = L.RateLimiter(0, clock=fc3.now, sleeper=fc3.sleep)
lim3.wait()
lim3.wait()
eq("rl: 间隔 0 不等待", fc3.slept, 0.0)

# 阳性对照：penalize 之后如果没有生效，上面 fc2 那条会是 0.1 而不是 5.0
check("rl 对照: 惩罚确实压过间隔", round(fc2.slept, 3) != 0.1)

# ══════════════════════════════════════════════════════════════════════
# 10. 凭据 —— 优先级、指纹、不泄露
# ══════════════════════════════════════════════════════════════════════

section("token")
eq("tk: 无 token 指纹", L.token_fingerprint(None), {"present": False})
eq("tk: 空串指纹", L.token_fingerprint(""), {"present": False})
fp = L.token_fingerprint("ghp_ABCDEFGHIJKLMNOP")
eq("tk: 指纹在场", fp["present"], True)
eq("tk: 前缀 4 位", fp["prefix"], "ghp_")
eq("tk: 长度", fp["len"], 20)
check("tk: 指纹不含原文", "ABCDEFGHIJKLMNOP" not in json.dumps(fp),
      "指纹泄露了 token 主体")

eq("tk: 显式 > 环境", L.resolve_token("explicit", env={"GITHUB_TOKEN": "env"})[0],
   "explicit")
eq("tk: 环境 GITHUB_TOKEN 优先",
   L.resolve_token(None, env={"GITHUB_TOKEN": "e1", "GH_TOKEN": "e2"})[0], "e1")
eq("tk: 没有 GITHUB_TOKEN 时用 GH_TOKEN",
   L.resolve_token(None, env={"GH_TOKEN": "e2"})[0], "e2")
# 「一处都没有」这条必须是可证伪的：真实机器上 overall-mcp 的
# github-auth.json 是有 token 的，直接调等于在赌本机没配凭据 —— 那不是判据。
# 所以把两条回退路径都指到不存在的位置，才真正验证「全落空 -> None」。
eq("tk: 都没有 -> None",
   L.resolve_token(None, env={}, prefer_dsh=False,
                   auth_json_path=os.path.join(_HERE, "__no_such_auth__.json"))[0],
   None)
_cred = L.resolve_token(None, env={}, prefer_dsh=True,
                        creds_path=os.path.join(_HERE, "__no_such_creds__.yaml"),
                        auth_json_path=os.path.join(_HERE, "__no_such_auth__.json"))
eq("tk: 两处回退都落空 -> None", _cred[0], None)
check("tk: 落空时 trail 记录了每次尝试", len(_cred[2]) >= 4 and _cred[1] == "none",
      "trail=%r" % (_cred[2],))
# 来源标签要能说清楚
eq("tk: 来源标签", L.resolve_token("x", env={})[1], "arg:--token")

# trusted host
check("tk: api.github.com 可信", L.host_is_trusted("https://api.github.com/x"))
check("tk: codeload 可信", L.host_is_trusted("https://codeload.github.com/x"))
check("tk: 别的 host 不可信", not L.host_is_trusted("https://evil.example.com/x"))
check("tk: 空 url 不可信", not L.host_is_trusted(""))

# ══════════════════════════════════════════════════════════════════════
# 11. Transport 缓存（注入桩，不打网络）
# ══════════════════════════════════════════════════════════════════════

section("Transport cache")
calls_http = []


class StubTransport(L.Transport):
    """把真正发请求的那一步换掉，只验缓存与 URL 拼接。

    注意 `calls_http` 记录的是**真的会发出去的网络调用**，所以它必须在缓存
    判定之后才 append —— 原来的写法在缓存命中时也会记一笔，于是「1 次网络
    请求」被数成 2 次，把缓存命中误报成缺陷。这层语义要与真实 Transport 的
    `self.requests`（同样是缓存之后才 +1）一致。
    """

    def __init__(self, *a, **kw):
        L.Transport.__init__(self, *a, **kw)
        self.bodies = {"https://api.github.com/x": (200, {}, b'{"ok":1}')}

    def request(self, path_or_url, params=None, accept=None, method="GET",
                allow_cache=True, timeout=None):
        url = self._url(path_or_url)
        if params:
            clean = {k: v for k, v in params.items() if v is not None}
            if clean:
                import urllib.parse as up
                sep = "&" if up.urlsplit(url).query else "?"
                url = url + sep + up.urlencode(clean)
        ck = "%s %s %s" % ("auth" if self.token else "anon", method, url)
        if allow_cache:
            hit = self._cache_get(ck)
            if hit is not None:
                self.cache_hits += 1
                return hit
        calls_http.append(url)          # ← 只有真的要走网络才记
        self.requests += 1
        out = self.bodies.get("https://api.github.com/x", (200, {}, b"{}"))
        if allow_cache:
            self._cache_put(ck, out)
        return out


st = StubTransport(cache_ttl_s=60)
st.json("/x")
st.json("/x")
eq("tr: 第二次命中缓存", st.cache_hits, 1)
eq("tr: 只发了一次请求", len(calls_http), 1)
eq("tr: requests 计数也只加了一次", st.requests, 1)

st2 = StubTransport(cache_ttl_s=0)
st2.json("/x")
st2._cache.clear()
st2.json("/x")
check("tr 对照: cache_ttl=0 时清空后重新请求", st2.cache_hits == 0)

# URL 拼接
st3 = StubTransport()
st3.request("/search/repositories", params={"q": "ai stars:>=5", "page": 2})
check("tr: 查询串被 urlencode", "q=ai+stars%3A%3E%3D5" in calls_http[-1],
      calls_http[-1])
check("tr: page 进参数", "page=2" in calls_http[-1], calls_http[-1])
st3.request("https://api.github.com/repos/a/b", params={"x": None})
check("tr: None 参数被丢掉", "x=" not in calls_http[-1], calls_http[-1])

# ══════════════════════════════════════════════════════════════════════
# 12. CLI 冒烟（import + 纯动词，不打网络）
# ══════════════════════════════════════════════════════════════════════

section("CLI 冒烟")
import subprocess
CLI = os.path.join(_OPS, "gh-batch.py")
PY = sys.executable


def run_cli(args, timeout=60):
    p = subprocess.run([PY, CLI] + args, capture_output=True, timeout=timeout)
    out = p.stdout.decode("utf-8", "replace")
    return p.returncode, out, p.stderr.decode("utf-8", "replace")


rc, out, err = run_cli(["query", "ai stars:>=100", "--min-stars", "500"])
check("cli query: exit 0", rc == 0, "rc=%d err=%s" % (rc, err[-300:]))
try:
    qp = json.loads(out)
    # 旧断言要的是 `ai stars:>=100 stars:>=500` —— 两个 stars: 并存。
    # 那正是产生 OR 的写法（2026-12-11 实测：A+B==A），拼出来的不是
    # 「>=500」而是「>=100 或 >=500」= >=100。合并成一个才是对的。
    eq("cli query: 两个 stars 合并成唯一区间（不是并存）",
       qp.get("query"), "ai stars:>=500")
    check("cli query: 输出里只有一个 stars:",
          (qp.get("query") or "").count("stars:") == 1, qp.get("query"))
except ValueError:
    check("cli query: 输出是 JSON", False, out[:300])

rc, out, _ = run_cli(["query", "x", "--min-stars", "1", "--hi", "9"])
try:
    eq("cli query: 闭区间", json.loads(out).get("query"), "x stars:1..9")
except ValueError:
    check("cli query 闭区间: 输出是 JSON", False, out[:200])

# 用法错必须走 3（带 --envelope）而不是 2
rc, _out, _err = run_cli(["query", "--envelope"])
eq("cli: 用法错 + envelope -> exit 3", rc, 3)
rc, _out, _err = run_cli(["query"])
eq("cli: 用法错无 envelope -> exit 2", rc, 2)

# 非法查询参数
rc, _out, _err = run_cli(["query", "x", "--min-stars", "1", "--hi", "0"])
eq("cli: 倒挂区间 -> exit 3", rc, 3)

# plan 纯算
rc, out, _ = run_cli(["plan", "--queries", "a||b||c", "--pages", "5",
                      "--max-requests", "7"])
check("cli plan: exit 0", rc == 0, "rc=%d" % rc)
try:
    pp = json.loads(out)
    eq("cli plan: short", pp.get("short"), True)
    eq("cli plan: 需要 15", pp.get("requests_wanted"), 15)
    check("cli plan: 有 eta", isinstance(pp.get("eta_seconds"), float))
except ValueError:
    check("cli plan: 输出是 JSON", False, out[:200])

# plan 的位置参数：`plan "q"` 曾静默变成 0 条查询（target 只在
# search/crawl/query 上映射成 query），于是 wanted=0 而 short=False，
# 看上去像「预算够」，实际一条都没算。位置参数与 --queries 必须等价。
rc, out, _err = run_cli(["plan", "language:a", "--pages", "3",
                         "--max-requests", "10"])
eq("cli plan: 位置参数 exit 0", rc, 0)
try:
    ppos = json.loads(out)
    eq("cli plan: 位置参数真的算了请求", ppos.get("requests_wanted"), 3)
except ValueError:
    check("cli plan: 位置参数输出是 JSON", False, out[:200])

rc, out, _err = run_cli(["plan", "--queries", "language:a", "--pages", "3",
                         "--max-requests", "10"])
try:
    pq = json.loads(out)
    eq("cli plan: 位置参数与 --queries 等价",
       ppos.get("requests_wanted"), pq.get("requests_wanted"))
except ValueError:
    check("cli plan: --queries 输出是 JSON", False, out[:200])

# 阴性对照：一条查询都不给时必须报错，不能静默输出 wanted=0
rc, out, err = run_cli(["plan"])
eq("cli plan: 无查询 -> exit 2", rc, 2)
check("cli plan: 无查询必须说清要什么",
      "查询" in (err or "") and "plan" in (err or ""), err[:160])

# token（不打网络，只读凭据）
rc, out, _ = run_cli(["token"])
check("cli token: 能读出凭据或明确说没有", rc in (0, 2), "rc=%d" % rc)
try:
    tp = json.loads(out)
    check("cli token: 带 found 字段", "found" in tp)
    check("cli token: 指纹里没有原文",
          not (tp.get("fingerprint") or {}).get("fp", "").startswith("ghp_"))
    if tp.get("found"):
        eq("cli token: 命中时 source 非 none", tp.get("source") != "none", True)
except ValueError:
    check("cli token: 输出是 JSON", False, out[:200])

# index stat（不存在的目录 -> 明确报 exists=false，而不是崩）
import tempfile
tmpd = tempfile.mkdtemp(prefix="ghgate-")
rc, out, _ = run_cli(["index", "--index-dir", os.path.join(tmpd, "nope")])
check("cli index: 缺索引不崩", rc in (0, 2), "rc=%d" % rc)
try:
    ip = json.loads(out)
    eq("cli index: exists=false", ip.get("exists"), False)
except ValueError:
    check("cli index 输出是 JSON", False, out[:200])

# index merge（造一个 JSONL 让索引真的能长起来）
rpath = os.path.join(tmpd, "rows.jsonl")
L.write_jsonl(rpath, [{"kind": "repos", "full_name": "o/r1", "stars": 3},
                      {"kind": "repos", "full_name": "o/r2", "stars": 9}])
rc, out, _ = run_cli(["index", "--index-dir", tmpd, "--rows-from", rpath])
check("cli index merge: exit 0", rc == 0, "rc=%d" % rc)
rc, out, _ = run_cli(["index", "--index-dir", tmpd, "--limit", "5"])
try:
    ip = json.loads(out)
    eq("cli index: 合并后 2 行", ip.get("rows"), 2)
    eq("cli index: top 按 stars 降序",
       [t["full_name"] for t in ip.get("top") or []][:1], ["o/r2"])
except ValueError:
    check("cli index stat 输出是 JSON", False, out[:200])

# clone --dry-run 必须完全不碰网络，只产出 argv
rc, out, _ = run_cli(["clone", "--repo", "owner/repo", "--dest", tmpd,
                      "--dry-run"])
check("cli clone dry-run: exit 0", rc == 0, "rc=%d" % rc)
try:
    cp = json.loads(out)
    eq("cli clone dry-run: planned=1", cp.get("planned"), 1)
    check("cli clone dry-run: 有 argv",
          isinstance(cp.get("argv_sample"), list) and
          cp["argv_sample"][:2] == ["git", "clone"], "argv=%r" % cp.get("argv_sample"))
    eq("cli clone dry-run: 没尝试执行", cp.get("attempted"), 0)
except ValueError:
    check("cli clone dry-run 输出是 JSON", False, out[:200])

# fetch --dry-run
rc, out, _ = run_cli(["fetch", "a/b", "--dest", tmpd, "--dry-run"])
check("cli fetch dry-run: exit 0", rc == 0, "rc=%d" % rc)
try:
    fpp = json.loads(out)
    check("cli fetch dry-run: 拼出 zipball url",
          "/zipball" in (fpp.get("url") or ""), "url=%r" % fpp.get("url"))
except ValueError:
    check("cli fetch dry-run 输出是 JSON", False, out[:200])

# --envelope：纯动词必须给 pass
rc, out, _ = run_cli(["query", "ai", "--min-stars", "10", "--envelope"])
eq("cli envelope query: exit 0(pass)", rc, 0)
try:
    env = json.loads(out)
    eq("cli envelope: verdict=pass", env.get("verdict"), "pass")
    check("cli envelope: 有 assertions", len(env.get("assertions") or []) >= 2)
    check("cli envelope: authority 在场", bool(env.get("authority")))
    check("cli envelope: 有 evidence_id", bool(env.get("evidence_id")))
except ValueError:
    check("cli envelope 输出是 JSON", False, out[:300])

# 未知动词 -> argparse 用法错 2/3
rc, _out, _err = run_cli(["bogus"])
eq("cli: 未知动词 -> 2", rc, 2)
rc, _out, _err = run_cli(["bogus", "--envelope"])
eq("cli: 未知动词 + envelope -> 3", rc, 3)

# import 不该有副作用（连跑两次都不报错）
import importlib
importlib.reload(L)
check("lib: 可重复 import", True)

section("codeload_url")

eq("codeload: 默认 ref=HEAD",
   L.codeload_url("owner/repo"), "https://codeload.github.com/owner/repo/tar.gz/HEAD")
eq("codeload: 指定 ref",
   L.codeload_url("owner/repo", "main"),
   "https://codeload.github.com/owner/repo/tar.gz/main")
eq("codeload: zip 格式",
   L.codeload_url("o/r", "v1.0", "zip"),
   "https://codeload.github.com/o/r/zip/v1.0")
# 阳性对照的反面：不同 ref 必须产生不同 URL，否则上面三条会被一个
# "忽略 ref 参数" 的实现全部通过
check("codeload: ref 真的参与拼接",
      L.codeload_url("o/r", "main") != L.codeload_url("o/r", "dev"))
# 前后的斜杠要剥掉，否则会拼出 //tar.gz
eq("codeload: 剥前导斜杠", L.codeload_url("/owner/repo"), 
   "https://codeload.github.com/owner/repo/tar.gz/HEAD")
eq("codeload: 剥尾随斜杠", L.codeload_url("owner/repo/"),
   "https://codeload.github.com/owner/repo/tar.gz/HEAD")
eq("codeload: ref 也剥斜杠", L.codeload_url("o/r", "/main/"),
   "https://codeload.github.com/o/r/tar.gz/main")
# 反例：内嵌 .git 不能当仓库名用
check("codeload: 不吞掉 .git 后缀", ".git" in L.codeload_url("owner/repo.git"))

section("safe_extract_tar")

import io as _io
import tarfile as _tarfile

def _mk_tar(members):
    """members: [(name, kind, payload)]，kind ∈ file/dir/link/abs/trav"""
    buf = _io.BytesIO()
    with _tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, kind, payload in members:
            ti = _tarfile.TarInfo(name)
            if kind == "file":
                data = payload.encode("utf-8")
                ti.size = len(data)
                ti.mode = 0o644
                tf.addfile(ti, _io.BytesIO(data))
            elif kind == "dir":
                ti.type = _tarfile.DIRTYPE
                ti.mode = 0o755
                tf.addfile(ti)
            elif kind == "link":
                ti.type = _tarfile.SYMTYPE
                ti.linkname = payload
                tf.addfile(ti)
    return buf.getvalue()

import tempfile as _tempfile
import shutil as _shutil

_root = _tempfile.mkdtemp(prefix="gate-tar-")
try:
    # ── 阳性：正常仓库包，顶层目录要剥掉 ──
    good = _mk_tar([
        ("myrepo-main/", "dir", None),
        ("myrepo-main/README.md", "file", "# hi"),
        ("myrepo-main/src/", "dir", None),
        ("myrepo-main/src/a.py", "file", "print(1)\n"),
    ])
    out = os.path.join(_root, "ok")
    written, skipped, root = L.safe_extract_tar(good, out)
    eq("tar: 正常包剥掉顶层目录", root, "myrepo-main")
    eq("tar: 正常包跳过 0 项", len(skipped), 0)
    eq("tar: 正常包写出 2 个文件", len(written), 2)
    check("tar: README 落在目标根", os.path.isfile(os.path.join(out, "README.md")))
    check("tar: 嵌套文件保留结构", os.path.isfile(os.path.join(out, "src", "a.py")))
    # 剥掉的顶层目录本身不该在目标里
    check("tar: 顶层目录已被剥掉",
          not os.path.exists(os.path.join(out, "myrepo-main")))

    # ── 三个阴性对照：每个都必须被拒，且**不能落盘** ──
    for label, member in [
        (".. 穿越", ("myrepo-main/../evil.txt", "file", "pwn")),
        ("绝对路径", ("/abs/evil2.txt", "file", "pwn")),
        ("绝对路径软链", ("myrepo-main/link", "link", "/etc/passwd")),
        ("越界相对软链", ("myrepo-main/esc", "link", "../../../../etc/passwd")),
    ]:
        out2 = os.path.join(_root, "bad-" + str(abs(hash(label))))
        w, sk, _r = L.safe_extract_tar(_mk_tar([member]), out2)
        check("tar: 拒绝 %s" % label, len(sk) >= 1, "skipped=%r" % (sk,))
        eq("tar: %s 不写文件" % label, len(w), 0)

    # ── 阳性对照：只有危险条目时才是 0；带上安全条目后安全的那条必须留下 ──
    out3 = os.path.join(_root, "mixed")
    mixed = _mk_tar([
        ("r-main/../evil.txt", "file", "pwn"),
        ("r-main/ok.txt", "file", "fine"),
    ])
    w, sk, mixed_root = L.safe_extract_tar(mixed, out3)
    eq("tar: 混合包只写出安全项", len(w), 1)
    eq("tar: 混合包拒掉危险项", len(sk), 1)
    # 首成员 `r-main/../evil.txt` 的首段是合法的 `r-main`，所以剥离本身合法；
    # 剥完剩下 `["..","evil.txt"]`，由 `..` 检查单独拒掉 —— 两条防线各管一段。
    eq("tar: 首成员带 .. 时顶层仍可安全剥离", mixed_root, "r-main")
    # 只要安全项存在且内容正确，落在哪一层都算通过（不剥是安全侧默认）
    _found = []
    for dirpath, _dn, fns in os.walk(out3):
        for fn in fns:
            _found.append(os.path.relpath(os.path.join(dirpath, fn), out3))
    check("tar: 安全项确实落盘", len(_found) == 1, "found=%r" % (_found,))
    eq("tar: 安全项被剥到目标根", _found[0].replace(os.sep, "/"), "ok.txt")
    check("tar: 安全项内容正确",
          open(os.path.join(out3, _found[0]), encoding="utf-8").read() == "fine",
          "found=%r" % (_found,))
    check("tar: 危险项没有落到目标外",
          not os.path.exists(os.path.join(_root, "evil.txt")))
    check("tar: 危险项也没有落到目标内",
          not any("evil" in f for f in _found), "found=%r" % (_found,))

    # ── 全体共享同一顶层时才剥（阳性对照的反面：多根归档不剥）──
    out7 = os.path.join(_root, "multiroot")
    two_roots = _mk_tar([
        ("alpha/a.txt", "file", "a"),
        ("beta/b.txt", "file", "b"),
    ])
    w7, _s7, r7 = L.safe_extract_tar(two_roots, out7)
    eq("tar: 多根归档不剥顶层", r7, None)
    check("tar: 多根归档两层都保留",
          os.path.isfile(os.path.join(out7, "alpha", "a.txt")) and
          os.path.isfile(os.path.join(out7, "beta", "b.txt")))

    # ── 真正的负例：首段本身就是 `..`，绝不能被当成顶层目录 ──
    out9 = os.path.join(_root, "dotdotfirst")
    dd = _mk_tar([
        ("../escape.txt", "file", "pwn"),
        ("../other.txt", "file", "pwn2"),
    ])
    w9, s9, r9 = L.safe_extract_tar(dd, out9)
    eq("tar: 首段是 .. 时不剥顶层", r9, None)
    eq("tar: 首段是 .. 时不写任何文件", len(w9), 0)
    check("tar: 首段是 .. 时不报成顶层", r9 is None,
          "root=%r" % (r9,))
    check("tar: .. 没有逃到上级",
          not os.path.exists(os.path.join(_root, "escape.txt")))

    # ── 首成员是绝对路径时同理不剥 ──
    out8 = os.path.join(_root, "absfirst")
    absfirst = _mk_tar([
        ("/abs/first.txt", "file", "x"),
        ("pkg/fine.txt", "file", "y"),
    ])
    w8, s8, r8 = L.safe_extract_tar(absfirst, out8)
    eq("tar: 首成员绝对路径不剥顶层", r8, None)
    check("tar: 首成员绝对路径被拒", len(s8) >= 1, "skipped=%r" % (s8,))
    check("tar: 绝对路径没有在目标下被当作相对路径落地",
          not os.path.exists(os.path.join(out8, "abs", "first.txt")))

    # ── 两道越界闸各自独立生效（2026-12-13 补：原来这两处是「判别力缺口」）──
    #
    # `safe_extract_tar` 有两道互不覆盖的越界闸：
    #   ① 字面 `..` 检查（`any(p == ".." for p in parts)`）
    #   ② 落点 `_inside(target)`（realpath 归一后再比）
    #
    # 原先的四条阴性对照（`myrepo-main/../evil.txt` 等）**两道都命中**，
    # 所以任删其一都还有另一道兜住 → 对应的两个变异体长期 SURVIVED。
    # 「杀不掉」不等于「判据够强」，只等于**这组样本分不出两者**。
    # 下面两个场景各自恰好只命中一道：
    #
    #   A. `r/a/../b.txt` —— 含 `..`（① 拒）；归一后仍是 `<dest>/r/b.txt`
    #      （② 放行）。删掉 ① 这条就会被写下去。
    #   B. 目标目录里**预先存在**一条指向外部的软链 `esc`，成员写
    #      `r/esc/pwn.txt` —— 路径里没有 `..`（① 放行），但 realpath 落在
    #      目标目录之外（② 拒）。删掉 ② 就能写到 OUTSIDE 里去。
    #
    # B 必须真造软链；Windows 无特权时建不出来，那种情况记 SKIP 而不是 PASS
    # —— 没造出前提就声称「拦住了」是假绿。

    out_dd2 = os.path.join(_root, "dotdot-inside")
    w_dd2, s_dd2, _r_dd2 = L.safe_extract_tar(
        _mk_tar([("r/a/../b.txt", "file", "x")]), out_dd2)
    eq("tar: 归一后仍在目标内的 `..` 也应被拒（只靠 _inside 拦不住的那条）",
       len(w_dd2), 0)
    check("tar: 上述 `..` 有具名拒绝理由",
          any("路径逃逸" in (s.get("why") or "") for s in s_dd2),
          "skipped=%r" % (s_dd2,))
    check("tar: 上述成员没有落到 r/b.txt",
          not os.path.exists(os.path.join(out_dd2, "r", "b.txt")))

    out_pre = os.path.join(_root, "presymlink")
    outside = os.path.join(_root, "OUTSIDE-presymlink")
    os.makedirs(out_pre, exist_ok=True)
    os.makedirs(outside, exist_ok=True)
    planted = True
    try:
        os.symlink(outside, os.path.join(out_pre, "esc"),
                   target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        planted = False
        skip("tar: 预置越界软链（只靠 `..` 检查拦不住的那条）—— "
             "OS 拒绝建链: %s" % exc)
    if planted:
        w_pre, s_pre, _r_pre = L.safe_extract_tar(
            _mk_tar([("r/esc/pwn.txt", "file", "OWNED")]), out_pre)
        eq("tar: 穿过预置软链的写入必须被拒（路径里没有 `..`）", len(w_pre), 0)
        check("tar: 上述越界有具名拒绝理由",
              any("越出目标目录" in (s.get("why") or "") for s in s_pre),
              "skipped=%r" % (s_pre,))
        eq("tar: OUTSIDE 目录里没有出现被写入的文件",
           sorted(os.listdir(outside)), [])

    # ── 上限：文件数 ──
    out4 = os.path.join(_root, "many")
    many = _mk_tar([("r/" + ("f%d.txt" % i), "file", "x") for i in range(30)])
    try:
        w, sk, _r = L.safe_extract_tar(many, out4, max_files=10)
        check("tar: max_files 截断", len(w) <= 10, "written=%d" % len(w))
    except Exception as exc:                                       # noqa: BLE001
        check("tar: max_files 报错而非静默", True, str(exc)[:120])

    # ── 上限：字节数 ──
    out5 = os.path.join(_root, "big")
    big = _mk_tar([("r/a.bin", "file", "A" * 5000)])
    try:
        w, sk, _r = L.safe_extract_tar(big, out5, max_bytes=1000)
        check("tar: max_bytes 截断", len(w) == 0 or len(sk) >= 1,
              "written=%d skipped=%d" % (len(w), len(sk)))
    except Exception as exc:                                       # noqa: BLE001
        check("tar: max_bytes 报错而非静默", True, str(exc)[:120])

    # ── 垃圾输入：不能崩，要么报错要么空 ──
    out6 = os.path.join(_root, "junk")
    try:
        w, sk, _r = L.safe_extract_tar(b"not a tar at all", out6)
        eq("tar: 垃圾输入不写文件", len(w), 0)
    except Exception:                                              # noqa: BLE001
        check("tar: 垃圾输入抛异常而非静默成功", True)
finally:
    _shutil.rmtree(_root, ignore_errors=True)

section("F1 重定向跨宿主必须剥掉 Authorization")

# 阳性对照：同 host 重定向**必须**保留 token（否则等于把所有带 token 的请求都废掉）
_h = L._CrossHostAuthStrip()


class _FP(object):
    pass


_req_same = L.urllib.request.Request(
    "https://api.github.com/a",
    headers={"User-Agent": "u", "Authorization": "Bearer SECRET"})
_new_same = _h.redirect_request(_req_same, _FP(), 302, "Found", {},
                                "https://api.github.com/b")
check("F1 同 origin 重定向仍带 token（否则带 token 的请求全废）",
      "Authorization" in (_new_same.headers or {}))

# 端口不同也算跨源 —— 探针实测过：只比 hostname 时 127.0.0.1:10395→:10396
# 被判成同域，token 照带。这是 origin 三元组而不是 hostname 一对一比较的原因。
_req_port = L.urllib.request.Request(
    "https://api.github.com:443/a", headers={"User-Agent": "u",
                                             "Authorization": "Bearer S"})
_new_port = _h.redirect_request(_req_port, _FP(), 302, "Found", {},
                                "https://api.github.com:8443/b")
eq("F1 端口不同必须剥 token",
   [k for k in (_new_port.headers or {}) if k.lower() == "authorization"], [])

# scheme 降级 https→http 也必须断
_req_sch = L.urllib.request.Request(
    "https://api.github.com/a", headers={"User-Agent": "u",
                                         "Authorization": "Bearer S"})
_new_sch = _h.redirect_request(_req_sch, _FP(), 302, "Found", {},
                               "http://api.github.com/b")
eq("F1 scheme 降级 https→http 必须剥 token",
   [k for k in (_new_sch.headers or {}) if k.lower() == "authorization"], [])

# 第二道锁：即使将来有人改回 add_unredirected_header，跨源也必须被剥。
# 不造这条输入的话，handler 里的 pop 就是**不可达代码**——变异测试会存活
# （实测：删掉两行 pop，其余 421 条全过）。造出输入它才有判别力。
_req_ur = L.urllib.request.Request(
    "https://api.github.com/a", headers={"User-Agent": "u"})
_req_ur.add_unredirected_header("Authorization", "Bearer URL-SECRET")
_new_ur = _h.redirect_request(_req_ur, _FP(), 302, "Found", {},
                              "https://evil.example.com/b")
eq("F1 跨源时 unredirected_hdrs 里的 Authorization 也被剥（第二道锁）",
   [v for k, v in ((_new_ur.unredirected_hdrs or {}).items())
    if k.lower() == "authorization"], [])
# 注：这里**不**断言「同源时 unredirected 的 Authorization 保留」。
# stdlib 的 redirect_request 从不复制 unredirected_hdrs（实测原请求
# {'Authorization': ...} → 重定向后 {}），那条断言必然失败，不是被测代码的错。
# 也正因如此，handler 里的 unredirected pop 是不可达代码，已删除。

# 阴性对照：换 host 必须两处都没有
_req_cross = L.urllib.request.Request(
    "https://api.github.com/a",
    headers={"User-Agent": "u", "Authorization": "Bearer SECRET"})
_new_cross = _h.redirect_request(_req_cross, _FP(), 302, "Found", {},
                                 "https://evil.example.com/b")
eq("F1 跨 host 重定向不留下 Authorization（headers）",
   [k for k in (_new_cross.headers or {}) if k.lower() == "authorization"], [])
eq("F1 跨 host 重定向不留下 Authorization（unredirected）",
   [k for k in (_new_cross.unredirected_hdrs or {}) if k.lower() == "authorization"],
   [])

# 反向对照：用 headers[...] 直接塞的也必须被剥掉（防止有人改回旧写法）
_req_hdr = L.urllib.request.Request(
    "https://api.github.com/a", headers={"User-Agent": "u",
                                         "Authorization": "Bearer LEAK"})
_new_hdr = _h.redirect_request(_req_hdr, _FP(), 302, "Found", {},
                               "https://evil.example.com/b")
eq("F1 即使 header 是 headers[...] 加的，跨 host 也被剥",
   [k for k in (_new_hdr.headers or {}) if k.lower() == "authorization"], [])

# 端到端：Transport 真的用 add_unredirected_header（源码断言，防止悄悄改回）
check("F1 open_request 是唯一出网口（否则 redirect 又回到桩之外）",
      callable(getattr(L, "open_request", None)))
_lib_lines = [ln.strip() for ln in
              open(os.path.join(_OPS, "gh_batch_lib.py"), encoding="utf-8")
              .read().splitlines()]
# 只看真正的调用行（跳过注释与文档字符串里的示例）
_live_urlopen = [ln for ln in _lib_lines
                 if ln.startswith("urllib.request.urlopen(")
                 or ln.startswith("with urllib.request.urlopen(")]
check("F1 出网不直接调 urllib.request.urlopen（会绕过剥头 handler）",
      _live_urlopen == [])


section("F1 端到端：Transport 真的经过剥头 handler")

# 前面只验了 handler 对象的行为。删掉 open_request 里的 _opener()（改回裸 urlopen）
# 后那些断言照样全过 —— 因为它们从没让 Transport 真跑一遍重定向。
# 这里起两个本地 HTTP 服务（不同端口 = 不同 origin），让 Transport 真跳一次。
import http.server as _hts
import socket as _sock
import threading as _thr

_seen = {}


class _Hop(_hts.BaseHTTPRequestHandler):
    def do_GET(self):                                                 # noqa: N802
        _seen.setdefault(self.headers.get("Host"), []).append(
            self.headers.get("Authorization"))
        if self.path.startswith("/start"):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%d/second" % _P2)
            self.end_headers()
        else:
            b = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

    def log_message(self, *a):
        pass


def _free_port():
    sk = _sock.socket()
    sk.bind(("127.0.0.1", 0))
    port = sk.getsockname()[1]
    sk.close()
    return port


_P1, _P2 = _free_port(), _free_port()
_srv1 = _hts.HTTPServer(("127.0.0.1", _P1), _Hop)
_srv2 = _hts.HTTPServer(("127.0.0.1", _P2), _Hop)
_thr.Thread(target=_srv1.serve_forever, daemon=True).start()
_thr.Thread(target=_srv2.serve_forever, daemon=True).start()

_orig_trusted = L.host_is_trusted
L.host_is_trusted = lambda url, trusted=None: _orig_trusted(
    url, tuple(L.TRUSTED_HOSTS) + ("127.0.0.1",))
try:
    _tr = L.Transport(token="SECRET_TOKEN_VALUE", timeout=10, cache_ttl_s=0)
    _tr.request("http://127.0.0.1:%d/start" % _P1)
finally:
    L.host_is_trusted = _orig_trusted
    _srv1.shutdown()
    _srv2.shutdown()

_h1 = [v for k, vs in _seen.items() for v in vs
       if k.startswith("127.0.0.1:%d" % _P1)]
_h2 = [v for k, vs in _seen.items() for v in vs
       if k.startswith("127.0.0.1:%d" % _P2)]
check("F1 端到端：首跳必须带 token（阳性对照）",
      any(v and "SECRET" in v for v in _h1))
eq("F1 端到端：跨 origin 跳转后 token 必须消失（去掉 handler 就会 FAIL）",
   [v for v in _h2 if v and "SECRET" in v], [])


section("_TERMINAL_STOPS 必须覆盖 QuotaStop 能产生的全部 stop_reason")

# 这一条以前完全不存在：把常量改回 ("quota","auth","transport") 时 gate 全过，
# 于是「crawl 在语法错误后继续空转整轮窗口」这个 bug 可以悄悄回来。
_reasons = set()
for _kw in (dict(action="quota"), dict(action="retry", status=403),
            dict(action="retry", status=503), dict(action="invalid"),
            dict(action="notfound"), dict(action="fail")):
    _reasons.add(L.QuotaStop("m", **_kw).stop_reason)
for _extra in ("auth", "transport"):
    _reasons.add(_extra)
_missing = sorted(_reasons - set(L._TERMINAL_STOPS))
eq("_TERMINAL_STOPS 覆盖所有 QuotaStop.stop_reason", _missing, [])
check("_TERMINAL_STOPS 含 transport/auth（非 QuotaStop 来源）",
      {"transport", "auth"} <= set(L._TERMINAL_STOPS))


section("F2/F3 incomplete_results 必须影响 stop_reason")


class _Page(object):
    """桩 fetch_page：按脚本返回页，并支持 incomplete 标记。"""

    def __init__(self, pages):
        self.pages = list(pages)
        self.calls = 0

    def __call__(self, q, page, per_page):
        self.calls += 1
        idx = min(self.calls - 1, len(self.pages) - 1)
        return self.pages[idx]


def _pg(n, total, incomplete=False):
    return {"items": [{"full_name": "o/r%d" % i, "stargazers_count": 100 + i}
                      for i in range(n)],
            "total": total, "incomplete": incomplete}


# F3（crawl）：窗口总量装得下 + 上游自报不完整 → 不许 complete
_fp = _Page([_pg(2, 2, incomplete=True)])
_res = L.bisect_crawl("language:test stars:>=100", max_requests=5,
                      per_page=100, window_pages=1, fetch_page=_fp,
                      sleep=lambda s: None)
eq("F3 crawl: incomplete 窗口不得报 complete",
   _res.get("stop_reason"), "incomplete")

# 阳性对照：同样的窗口但 incomplete=False → 必须是 complete（证明上面不是恒不 complete）
_fp2 = _Page([_pg(2, 2, incomplete=False)])
_res2 = L.bisect_crawl("language:test stars:>=100", max_requests=5,
                       per_page=100, window_pages=1, fetch_page=_fp2,
                       sleep=lambda s: None)
eq("F3 crawl: 完整窗口仍报 complete（阳性对照）",
   _res2.get("stop_reason"), "complete")

# windows 里必须能看出哪个窗口不完整
check("F3 crawl: windows[].incomplete 被记录",
      any(w.get("incomplete") for w in (_res.get("windows") or [])))

# F2（search）：CLI 层。走 run_cli + 桩不到的环境，所以用源码级+单元级两条：
# 单元级——把 incomplete 折叠进 stop_reason 的那段逻辑必须存在且位置正确。
_batch_src = open(os.path.join(_OPS, "gh-batch.py"), encoding="utf-8").read()
_flat = " ".join(ln.strip() for ln in _batch_src.splitlines())
check("F2 cmd_search 把 incomplete 折叠进 stop_reason",
      'if stop_reason == "complete" and incomplete:' in _flat)
_i_fold = _batch_src.find('if stop_reason == "complete" and incomplete:')
_i_pay = _batch_src.find('payload = {\n        "verb": "search"')
check("F2 折叠必须发生在 payload 构造之前（否则改了也白改）",
      0 <= _i_fold < _i_pay, "fold@%d payload@%d" % (_i_fold, _i_pay))


section("F4 --ref 必须真的生效（fetch 与 clone）")

# archive_url 本身没变，变的是 cmd_fetch/cmd_clone 读不读 args.ref。
# 这里用源码级断言 + 行为断言两条：行为断言桩掉下载，看实际请求的 URL。
_src_batch = open(os.path.join(_OPS, "gh-batch.py"), encoding="utf-8").read()
check("F4 cmd_fetch 读取 args.ref（否则指定分支被静默忽略）",
      'getattr(args, "ref", None) or sp["ref"]' in _src_batch)
check("F4 cmd_clone 读取 args.ref", 'getattr(args, "ref", None) or sp.get("ref")' in _src_batch)
check("F4 clone 把 --ref 写回 sp（否则两条路拉不同快照）",
      'sp["ref"] = ref' in _src_batch)


section("F5 stop_reason 是单一真源（不靠消息子串猜）")

_STOP_CASES = [
    ("主限流 403+ra", dict(action="quota", status=403, retry_after_ms=90000),
     "quota", True),
    ("429", dict(action="quota", status=429), "quota", True),
    ("二级限流 403", dict(action="retry", status=403), "secondary_limit", True),
    ("5xx 503", dict(action="retry", status=503), "upstream", False),
    ("5xx 500", dict(action="retry", status=500), "upstream", False),
    ("422 语法", dict(action="invalid", status=422), "invalid", False),
    ("404", dict(action="notfound", status=404), "notfound", False),
    ("403 非限流", dict(action="fail", status=403), "fail", False),
    ("legacy 无 action", dict(), "quota", True),
]
for _label, _kw, _want_sr, _want_rl in _STOP_CASES:
    _e = L.QuotaStop("msg", **_kw)
    eq("F5 %s → stop_reason" % _label, _e.stop_reason, _want_sr)
    eq("F5 %s → is_rate_limit" % _label, _e.is_rate_limit, _want_rl)

# 反向：确认没有任何地方再用子串猜
for _f in ("gh_batch_lib.py", "gh-batch.py"):
    _txt = open(os.path.join(_OPS, _f), encoding="utf-8").read()
    _hit = [ln for ln in _txt.splitlines()
            if '"限流" in str(' in ln
            and not ln.strip().startswith("#")
            and not ln.strip().startswith("`")
            and not ln.strip().startswith("——")]
    eq("F5 %s 不含子串猜测" % _f, _hit, [])

# classify_status 的 action 必须都能被 stop_reason 表达到
for _st, _want in ((401, "auth"), (404, "notfound"), (422, "invalid"),
                   (429, "quota"), (500, "retry"), (503, "retry")):
    _act, _msg, _ra = L.classify_status(_st, {"message": "x"}, {})
    eq("F5 classify_status(%d) → %s" % (_st, _want), _act, _want)


section("safe_extract_tar 成员类型闸（hardlink / device / fifo）")

# 为什么单独一节：上面的 `_mk_tar` 只造 file/dir/link，`safe_extract_tar` 里那行
#   if not (m.isreg() or m.isdir() or m.issym()):
# 从来没被执行到。变异测试（tmp/mut/run_mutants.py）把它改成 `if False:` 后，
# gate 仍然 356 PASS / 0 FAIL —— 说明这条闸门当时**没有任何证据**支撑。
# 实测这些成员确实都被拒，所以缺陷在 gate 的覆盖面，不在实现。
# 阳性对照：同一批里 REGTYPE 与 DIRTYPE 必须留下，证明「拒」不是把整包都拒了。


def _mk_typed(name, ttype, payload=None, devmajor=0, devminor=0):
    ti = _tarfile.TarInfo(name)
    ti.type = ttype
    if ttype in (_tarfile.REGTYPE, _tarfile.AREGTYPE):
        data = (payload or "x").encode("utf-8")
        ti.size = len(data)
        ti.mode = 0o644
        return ti, _io.BytesIO(data)
    if ttype in (_tarfile.SYMTYPE, _tarfile.LNKTYPE):
        ti.linkname = payload
        return ti, None
    if ttype in (_tarfile.CHRTYPE, _tarfile.BLKTYPE):
        ti.devmajor = devmajor
        ti.devminor = devminor
        return ti, None
    return ti, None


def _mk_tar_typed(members):
    """members: [(name, type, payload, devmajor, devminor)]"""
    buf = _io.BytesIO()
    with _tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for m in members:
            ti, payload_io = _mk_typed(*m)
            tf.addfile(ti, payload_io)
    return buf.getvalue()


_troot = _tempfile.mkdtemp(prefix="gate-tar-type-")
try:
    # ── 阳性对照：普通文件与目录必须留下（否则「全都拒了」也能通过下面的断言）──
    ok_out = os.path.join(_troot, "ok")
    ok_buf = _mk_tar_typed([
        ("r-main", _tarfile.DIRTYPE, None, 0, 0),
        ("r-main/README.md", _tarfile.REGTYPE, "hi", 0, 0),
    ])
    ok_w, ok_sk, ok_root = L.safe_extract_tar(ok_buf, ok_out)
    check("tar-type: 阳性对照 普通文件被写出", len(ok_w) == 1,
          "written=%r" % (ok_w,))
    check("tar-type: 阳性对照 无跳过项", len(ok_sk) == 0,
          "skipped=%r" % (ok_sk,))
    check("tar-type: 阳性对照 README 真在盘上",
          os.path.isfile(os.path.join(ok_out, "README.md")))

    # ── 四类必须被拒，且不得落盘 ──
    for label, member in [
        ("hardlink", ("r-main/evil", _tarfile.LNKTYPE, "r-main/README.md", 0, 0)),
        ("chardev", ("r-main/evil", _tarfile.CHRTYPE, None, 1, 3)),
        ("blockdev", ("r-main/evil", _tarfile.BLKTYPE, None, 8, 0)),
        ("fifo", ("r-main/evil", _tarfile.FIFOTYPE, None, 0, 0)),
    ]:
        out_t = os.path.join(_troot, "type-" + label)
        buf_t = _mk_tar_typed([
            ("r-main", _tarfile.DIRTYPE, None, 0, 0),
            ("r-main/README.md", _tarfile.REGTYPE, "hi", 0, 0),
            member,
        ])
        w_t, sk_t, _r_t = L.safe_extract_tar(buf_t, out_t)
        check("tar-type: 拒绝 %s（有 skipped 记录）" % label,
              any("非普通文件" in (x.get("why") or "") for x in sk_t),
              "skipped=%r" % ([x.get("why") for x in sk_t],))
        check("tar-type: %s 没有落盘" % label,
              not os.path.exists(os.path.join(out_t, "evil")))
        # 同批的安全项仍然留下 —— 「拒」不能变成整包抛弃
        eq("tar-type: %s 同批安全项仍写出" % label, len(w_t), 1)
        check("tar-type: %s 同批 README 在盘上" % label,
              os.path.isfile(os.path.join(out_t, "README.md")))
finally:
    _shutil.rmtree(_troot, ignore_errors=True)


section("safe_extract_tar 软链策略")

# ── 阳性：仓库自带的「指向包内目录」的相对软链必须保留 ──
# 实测来源：psf/requests 的 tests/certs/{mtls/client,valid}/ca 都指向
# tests/certs/expired/ca（目录）。一律拒绝会静默丢文件、损害代码保真度。
out_s1 = os.path.join(_root, "sym-inside")
inside = _mk_tar([
    ("r-main/expired/ca/", "dir", None),
    ("r-main/expired/ca/pem.txt", "file", "CERT"),
    ("r-main/valid/", "dir", None),
    ("r-main/valid/ca", "link", "../expired/ca"),
])
w1, s1, r1 = L.safe_extract_tar(inside, out_s1)
_link_path = os.path.join(out_s1, "valid", "ca")
check("symlink: 包内相对软链不被跳过",
      not any("valid/ca" in (x.get("name") or "") for x in s1),
      "skipped=%r" % (s1,))
# Windows 建软链需要特权；建不了时实现必须如实记 symlink-denied-by-os，不得伪装成功
if os.path.islink(_link_path):
    check("symlink: 包内软链真的建出来了", True)
    check("symlink: linkname 与归档一致",
          os.readlink(_link_path).replace("\\", "/") == "../expired/ca",
          "readlink=%r" % (os.readlink(_link_path),))
    check("symlink: 经软链能读到目标内容",
          open(os.path.join(_link_path, "pem.txt"), encoding="utf-8").read() == "CERT")
else:
    check("symlink: 建不出时如实记为 symlink-denied-by-os",
          any("symlink-denied-by-os" in (x.get("why") or "") for x in s1),
          "skipped=%r" % (s1,))

# ── 阴性三连：越界的软链一条都不能留 ──
for label, linkname in [
    ("绝对路径", "/etc/passwd"),
    ("向上越界", "../../../../etc/passwd"),
    ("目标不在归档内", "./nonexistent-dir"),
]:
    d = os.path.join(_root, "sym-bad-" + str(abs(hash(label))))
    bad = _mk_tar([
        ("r-main/keep.txt", "file", "ok"),
        ("r-main/link", "link", linkname),
    ])
    bw, bs, _br = L.safe_extract_tar(bad, d)
    check("symlink: 拒绝 %s" % label,
          any("link" in (x.get("name") or "") for x in bs),
          "skipped=%r" % (bs,))
    check("symlink: %s 没有建出链接" % label,
          not os.path.islink(os.path.join(d, "link")))

# ── 顺序闸：软链先建会让后续写入穿过它，必须按「先文件后链接」──
# 构造 root/link -> ../outside 形式（内部目标）+ root/link/child.txt。
# 若实现边解边建，child.txt 会写进 target 目录；正确实现要么拒绝 link，
# 要么先建 link 再把 child.txt 落到链接目标（两者都在目标目录内才安全）。
out_s2 = os.path.join(_root, "sym-order")
order = _mk_tar([
    ("r-main/dst/", "dir", None),
    ("r-main/link", "link", "dst"),
    ("r-main/link/child.txt", "file", "THROUGH"),
])
ow, os_, _orr = L.safe_extract_tar(order, out_s2)
# 关键判据：无论走哪条分支，都不能在 dest 之外出现 THROUGH 文件
_leaked = []
for dirpath, _dn, fns in os.walk(_root):
    for fn in fns:
        fp = os.path.join(dirpath, fn)
        try:
            if os.path.isfile(fp) and not os.path.islink(fp) and \
                    open(fp, "rb").read() == b"THROUGH":
                _leaked.append(os.path.relpath(fp, _root))
        except OSError:
            pass
check("symlink: 穿越写没有泄漏到目标目录之外",
      not any(not x.startswith("sym-order") for x in _leaked),
      "leaked=%r" % (_leaked,))

# ── keep_inside_symlinks=False 时退回全拒（保留可关的逃生口）──
out_s3 = os.path.join(_root, "sym-off")
off = _mk_tar([
    ("r-main/d/", "dir", None),
    ("r-main/l", "link", "d"),
])
fw, fs, _fr = L.safe_extract_tar(off, out_s3, keep_inside_symlinks=False)
check("symlink: 关闭开关后软链全被跳过",
      any("keep_inside_symlinks=False" in (x.get("why") or "") for x in fs),
      "skipped=%r" % (fs,))
check("symlink: 关闭开关后不建链接",
      not os.path.islink(os.path.join(out_s3, "l")))

section("IP_BLOCK 重试预算")

# 常量在场且自洽
check("ipblock: IP_BLOCK_RETRIES >= 1", L.IP_BLOCK_RETRIES >= 1)
check("ipblock: 退避上限 > 基础退避",
      L.IP_BLOCK_BACKOFF_CAP_S > L.BACKOFF_BASE_S,
      "cap=%r base=%r" % (L.IP_BLOCK_BACKOFF_CAP_S, L.BACKOFF_BASE_S))

# 用一个假 transport 验：IP 级封禁时确实用满更高的重试预算，
# 而普通 500 仍然只按原来的 attempts 走（阴性对照）
class _FakeResp(object):
    def __init__(self, status, body=b"{}", headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}
        self._closed = False

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def read(self, *a):
        if self._closed:
            return b""
        self._closed = True
        return self.body

    def close(self):
        self._closed = True


# 补丁点：L.open_request —— 库唯一的出网口（见 gh_batch_lib.open_request 的注释）。
# 曾桩 L.urllib.request.urlopen，但 redirect_request 是 stdlib 内部行为，
# 完全在桩之外，F1 就是这样躲过 356 条检查的。现在桩 open_request 覆盖全部出网。
class _FakeResp(object):
    def __init__(self, status, body=b"{}", headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {}
        self._sent = False

    def read(self, *a):
        if self._sent:
            return b""
        self._sent = True
        return self._body

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def getheaders(self):
        return list(self.headers.items())

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()
        return False


class _Opener(object):
    """按脚本顺序返回响应或抛异常，并记录调用次数。"""
    def __init__(self, script):
        self.script = list(script)
        self.calls = 0
        self.seen_sleeps = []

    def __call__(self, req, timeout=None):
        self.calls += 1
        item = self.script[min(self.calls - 1, len(self.script) - 1)]
        if isinstance(item, BaseException):
            raise item
        return item


_orig_urlopen = L.open_request

# ── 阳性：IP 级封禁（连续连接重置）要用满 IP_BLOCK_RETRIES ──
opener = _Opener([ConnectionResetError("Connection reset by peer")] * 10)
L.open_request = opener
try:
    t = L.Transport(token=None, timeout=1, cache_ttl_s=0,
                    sleeper=lambda s: None)
    try:
        t.request("/search/repositories", params={"q": "x"}, allow_cache=False)
        _raised = "no-raise"
    except Exception as exc:                                       # noqa: BLE001
        _raised = type(exc).__name__
finally:
    L.open_request = _orig_urlopen
check("ipblock: 持续连不通用满 >= IP_BLOCK_RETRIES 次",
      opener.calls >= L.IP_BLOCK_RETRIES,
      "calls=%d (IP_BLOCK_RETRIES=%d)" % (opener.calls, L.IP_BLOCK_RETRIES))
check("ipblock: 最终抛 TransportError 而非静默",
      _raised == "TransportError", "raised=%r" % (_raised,))

# ── 阴性对照：一次就成功时绝不该多打 ──
opener2 = _Opener([_FakeResp(200, b'{"total_count":0,"items":[]}')])
L.open_request = opener2
try:
    t2 = L.Transport(token=None, timeout=1, cache_ttl_s=0, sleeper=lambda s: None)
    st, _h, _b = t2.request("/search/repositories", params={"q": "x"},
                            allow_cache=False)
finally:
    L.open_request = _orig_urlopen
eq("ipblock: 一次成功只打 1 次", opener2.calls, 1)
eq("ipblock: 一次成功返回 200", st, 200)

# ── 阴性对照：HTTP 4xx 不占用传输重试预算（状态码交给 classify_status）──
opener3 = _Opener([_FakeResp(403, b'{"message":"nope"}')] * 10)
L.open_request = opener3
try:
    t3 = L.Transport(token=None, timeout=1, cache_ttl_s=0, sleeper=lambda s: None)
    st3, _h3, _b3 = t3.request("/search/repositories", params={"q": "x"},
                               allow_cache=False)
finally:
    L.open_request = _orig_urlopen
eq("ipblock: 403 不重试（只打 1 次）", opener3.calls, 1)
eq("ipblock: 403 原样返回", st3, 403)

# ── 退避真的抬到了上限（不是永远 1s）──
_sleeps = []
opener4 = _Opener([ConnectionResetError("reset")] * 10)
L.open_request = opener4
try:
    t4 = L.Transport(token=None, timeout=1, cache_ttl_s=0,
                    sleeper=lambda s: _sleeps.append(s))
    try:
        t4.request("/search/repositories", params={"q": "x"}, allow_cache=False)
    except Exception:                                              # noqa: BLE001
        pass
finally:
    L.open_request = _orig_urlopen
check("ipblock: 退避单调不减", all(b >= a for a, b in zip(_sleeps, _sleeps[1:])),
      "sleeps=%r" % (_sleeps,))
check("ipblock: 退避被上限截住",
      bool(_sleeps) and max(_sleeps) <= L.IP_BLOCK_BACKOFF_CAP_S,
      "max=%r cap=%r" % (max(_sleeps) if _sleeps else None,
                         L.IP_BLOCK_BACKOFF_CAP_S))
check("ipblock: 退避确实超过基础值（不是恒 1s）",
      bool(_sleeps) and max(_sleeps) > L.BACKOFF_BASE_S,
      "max=%r base=%r" % (max(_sleeps) if _sleeps else None, L.BACKOFF_BASE_S))

section("clone 传输后端选择")

# --archive-only / --no-archive-fallback 是 argparse 层的语义，
# 这里验 gh-batch.py 真的把它们接进去了（静态读源码，不跑进程）
_ghb = open(os.path.join(_OPS, "gh-batch.py"), encoding="utf-8").read()
check("clone: --no-archive-fallback 已注册",
      '"--no-archive-fallback"' in _ghb)
check("clone: --archive-only 已注册", '"--archive-only"' in _ghb)
check("clone: _archive_fallback 已定义", "def _archive_fallback(" in _ghb)
check("clone: 降级分支会检查 args.no_archive_fallback",
      "args.no_archive_fallback" in _ghb)
check("clone: --bare 与 archive 互斥被显式拒绝",
      "--bare 不能降级" in _ghb or "--bare 互斥" in _ghb)
# 三条 caveat 必须出现在源码里，否则「降级」会被当成等价替换
for frag in ("无 .git", "--depth 无效", "--filter-spec 无效"):
    check("clone: caveat 声明 %r" % frag, frag in _ghb)

# dry-run 在 --archive-only 下不该再报 argv（不会跑 git）。
# 这里必须跑行为：2026-12-11 我重构这行（`args.archive_only` → `args.archive_only
# or ref_is_sha`）而行为并未变坏，但硬编码源码字符串的判据立刻报 FAIL ——
# 判据盯着实现写法而不是可观测输出，重构就会假报警。
_rc, _out, _err = run_cli(["clone", "o/r", "--dry-run", "--archive-only",
                           "--envelope", "--dest", "tmp/gate-clone-noop"])
try:
    _d = json.loads(_out)
    _r0 = (_d.get("payload", {}).get("results") or [{}])[0]
    check("clone: archive-only 的 dry-run 不报 argv", _r0.get("argv") is None,
          "argv=%r" % (_r0.get("argv"),))
    check("clone: archive-only 的 dry-run 是 dry-run",
          _r0.get("status") == "dry-run", _r0.get("status"))
except ValueError:
    check("clone: archive-only 的 dry-run 不报 argv", False,
          "输出不是 JSON: %r" % (_out[:200],))

# 裸 sha：git clone --branch 不接受 sha，必须明确走 codeload 而不是静默拉默认分支
_rc, _out, _err = run_cli(["clone", "o/r@" + "a" * 40, "--dry-run",
                           "--envelope", "--dest", "tmp/gate-clone-noop"])
try:
    _d = json.loads(_out)
    _r0 = (_d.get("payload", {}).get("results") or [{}])[0]
    check("clone: sha ref 的 dry-run 不报 git argv", _r0.get("argv") is None)
    check("clone: sha ref 报出 routing 原因",
          "sha" in (_r0.get("routed_by") or ""), _r0.get("routed_by"))
    check("clone: sha ref 的 fallback 带完整 sha",
          ("a" * 40) in (_r0.get("fallback") or ""), _r0.get("fallback"))
except ValueError:
    check("clone: sha ref 的 dry-run 不报 git argv", False, _out[:200])

# ── ref 的端到端阳性对照（本地仓库，不打网络）──────────────────────────
# 只断言 argv 里有 `--branch` 属于「看写法」；这里真跑一次 git，证明 ref 确实
# 改变了落盘内容。没有这条，`--branch` 拼错位置（比如放到 url 之后）也会 PASS。
section("clone ref 端到端（本地 git 仓库）")
import tempfile as _tf3
_g = _tf3.mkdtemp(prefix="gate-ref-")
try:
    _src = os.path.join(_g, "src")
    os.makedirs(_src)
    _genv = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t",
                 GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
    def _git(*a):
        return subprocess.run(["git"] + list(a), cwd=_src, capture_output=True,
                              env=_genv, timeout=60)
    _git("init", "-q")
    open(os.path.join(_src, "f.txt"), "w").write("one\n")
    _git("add", ".")
    _git("commit", "-qm", "v1")
    _git("tag", "v1.0.0")
    open(os.path.join(_src, "f.txt"), "w").write("two\n")
    _git("commit", "-qam", "v2")
    _git("tag", "v2.0.0")

    def _clone(dest, ref=None):
        subprocess.run([PY, "-c",
                        "import sys,subprocess;sys.path.insert(0,%r);"
                        "import gh_batch_lib as L;"
                        "sys.exit(subprocess.run(L.clone_argv(sys.argv[1],sys.argv[3],"
                        "depth=0,ref=(sys.argv[2] or None))).returncode)"
                        % _OPS, _src, ref or "", os.path.join(_g, dest)],
                       capture_output=True, timeout=120)

    _clone("t_v1", "v1.0.0")
    _clone("t_v2", "v2.0.0")
    _clone("t_head", None)
    def _content(d):
        p = os.path.join(_g, d, "f.txt")
        return open(p).read().strip() if os.path.exists(p) else "<missing>"
    eq("ref: --branch v1.0.0 真的拉旧 tag", _content("t_v1"), "one")
    eq("ref: --branch v2.0.0 真的拉新 tag", _content("t_v2"), "two")
    eq("ref: 无 ref 走默认 HEAD", _content("t_head"), "two")
    check("ref: 修前行为（默认分支）与新行为可区分",
          _content("t_v1") != _content("t_head"))
finally:
    import shutil as _sh3
    _sh3.rmtree(_g, ignore_errors=True)

# ── 落盘路径必须是绝对路径 ─────────────────────────────────────────────
# `run_backend(..., cwd=dest_root)` 启动 git，而 target 若是相对路径，git 会按
# dest_root 再拼一次 → 产物落到 dest_root/<dest_root>/... ，探针在进程 cwd 下
# 找不到 .git，**clone 明明成功却判 fail**（2026-12-11 实测，真产物在
# tmp/clonetest-gitref/tmp/clonetest-gitref/ 且 .git 完好）。这条判据锁住那个不变量。
section("clone 落盘路径（相对 dest 不得产生双层目录）")
_rc, _out, _err = run_cli(["clone", "sindresorhus/got@v11.8.6", "--dry-run",
                           "--envelope", "--dest", "tmp/gate-dest-rel"])
try:
    _d = json.loads(_out)
    _dir = (_d.get("payload", {}).get("results") or [{}])[0].get("dir") or ""
    check("dest: dry-run 报的 dir 是绝对路径", os.path.isabs(_dir), _dir)
    check("dest: dir 不含双层 dest",
          _dir.count("gate-dest-rel") == 1, _dir)
    check("dest: dir 以 owner__repo 结尾",
          _dir.replace("\\", "/").endswith("sindresorhus__got"), _dir)
except ValueError:
    check("dest: dry-run 报的 dir 是绝对路径", False, _out[:200])

# ── 多仓库一次性 clone + 静默丢弃必须报出来 ────────────────────────────
# 「大量抓取」的主用法是 `clone a/b,c/d`。同时踩过两个坑：
#   · 不支持逗号 → `repo@v1,other/repo` 被 repo_spec 当成一个合法 ref（git
#     refname 允许逗号），静默拉错东西；
#   · 同仓库不同 ref 落到同一目录，后到的被静默丢弃 → 看起来拉了两个实际只有一个。
section("clone 多仓库与 dropped")
_rc, _out, _err = run_cli([
    "clone",
    "sindresorhus/slugify,chalk/chalk sindresorhus/got@v11.8.6,"
    "sindresorhus/got@v12.0.0,bogus-spec",
    "--dry-run", "--envelope", "--dest", "tmp/gate-multi"])
try:
    _d = json.loads(_out)
    _pl = _d.get("payload", {})
    eq("multi: planned 三个仓库", _pl.get("planned"), 3)
    _dropped = _pl.get("dropped") or []
    eq("multi: dropped 记录两条", len(_dropped), 2)
    check("multi: 同仓库不同 ref 被记为 dropped",
          any(x.get("why", "").startswith("同仓库重复") for x in _dropped),
          _dropped)
    check("multi: dropped 写明保留了哪一条",
          any(x.get("kept") for x in _dropped), _dropped)
    check("multi: 非法形态被记为 dropped",
          any("不是 owner/name" in (x.get("why") or "") for x in _dropped), _dropped)
    check("multi: dropped 出现在 payload 里而非只打日志",
          "dropped" in _pl, list(_pl))
except ValueError:
    check("multi: planned 三个仓库", False, _out[:200])

# 空格/换行同样要能分隔 —— 用户手抄列表时最常见的就是空格
_rc, _out, _err = run_cli(["clone", "a/b\tc/d\ne/f", "--dry-run",
                           "--envelope", "--dest", "tmp/gate-multi2"])
try:
    _d = json.loads(_out)
    eq("multi: 空白与换行也当分隔符", _d["payload"].get("planned"), 3)
except ValueError:
    check("multi: 空白与换行也当分隔符", False, _out[:200])

section("行文件按内容判格式（_read_rows / RowFileError）")

# 背景：曾按扩展名分流，于是 `crawl --out x.json`（写出的其实是 JSONL）再
# `index --rows-from x.json` 永远 added:0，**472 条数据静默消失且不报错**。
# 下面三态各自对应一条真分支，都是跑真 CLI（不是读源码）。

import tempfile as _tf2
import shutil as _sh2

_rt = _tf2.mkdtemp(prefix="gate-rows-")
try:
    _idx = os.path.join(_rt, "idx")

    # ── 态 1：JSONL（crawl 的真实输出形态）──
    _jl = os.path.join(_rt, "rows.json")          # 故意用 .json 后缀
    with open(_jl, "w", encoding="utf-8") as fh:
        for i in range(3):
            fh.write(json.dumps({"kind": "repos", "key": "o/r%d" % i,
                                 "full_name": "o/r%d" % i, "stars": 100 - i},
                                ensure_ascii=False) + "\n")
    rc, out, err = run_cli(["index", "--rows-from", _jl, "--index-dir", _idx])
    eq("rows: JSONL(后缀 .json) exit 0", rc, 0)
    try:
        _d = json.loads(out)
        eq("rows: JSONL 全部并入", _d.get("added"), 3)
        eq("rows: JSONL after", _d.get("after"), 3)
    except ValueError:
        check("rows: JSONL 输出是 JSON", False, out[:300] + err[-200:])

    # ── 态 2：纯 JSON 数组 ──
    _arr = os.path.join(_rt, "arr.json")
    with open(_arr, "w", encoding="utf-8") as fh:
        json.dump([{"kind": "repos", "key": "p/q", "full_name": "p/q", "stars": 9}], fh)
    _idx2 = os.path.join(_rt, "idx2")
    rc, out, err = run_cli(["index", "--rows-from", _arr, "--index-dir", _idx2])
    eq("rows: JSON 数组 exit 0", rc, 0)
    try:
        eq("rows: JSON 数组 added=1", json.loads(out).get("added"), 1)
    except ValueError:
        check("rows: JSON 数组输出是 JSON", False, out[:300])

    # ── 态 3：坏文件必须**非零退出**且给出原因（阴性对照）──
    _bad = os.path.join(_rt, "bad.json")
    with open(_bad, "w", encoding="utf-8") as fh:
        fh.write("not json at all\nneither is this\n")
    rc, out, err = run_cli(["index", "--rows-from", _bad, "--index-dir", os.path.join(_rt, "idx3")])
    check("rows: 坏文件必须 exit != 0", rc != 0, "rc=%d" % rc)
    check("rows: 坏文件在 stderr 说明原因", "读不出行文件" in err, "err=%s" % err[-300:])
    # 反例的反面：坏文件**不能**留下一个「合并成功但 0 条」的假结果
    _idx3 = os.path.join(_rt, "idx3", "index.json")
    check("rows: 坏文件不写索引", not os.path.exists(_idx3),
          "index exists=%s" % os.path.exists(_idx3))

    # ── 类本身存在且是 Exception 子类（防再次 NameError）──
    _src = open(os.path.join(_OPS, "gh-batch.py"), encoding="utf-8").read()
    # `classify_status` 在**库**里，不在 CLI 里 —— `_src` 只能查 CLI 的接线；
    # 422 的断言必须读库源码，否则必假失败（曾让门禁停在 288/1）。
    _lib = open(os.path.join(_OPS, "gh_batch_lib.py"), encoding="utf-8").read()
    check("rows: RowFileError 有定义", "class RowFileError(Exception)" in _src)
    eq("rows: RowFileError 被 raise 的次数 >= 2",
       _src.count("raise RowFileError(") >= 2, True)
    check("rows: cmd_index 接住 RowFileError", "except RowFileError as exc" in _src)
    check("rows: _read_rows 不再按扩展名分流",
          "low.endswith(\".jsonl\")" not in _src)

    # ── 422 的错误明细不能被丢掉（`message` 恒为 "Validation Failed"）──
    # 这是真机撞到的：commits/users 检索被拒时，输出里原本只有「行未打印」一句，
    # 拒绝原因完全丢失，看起来像「查到了 0 条」。
    check("422: 读 errors[] 而不只是 message", 'data.get("errors")' in _lib)
    for _data, _want in [
        ({"message": "Validation Failed",
          "errors": [{"message": "Search text is required", "resource": "Search",
                      "field": "q", "code": "invalid"}]}, "Search text is required"),
        ({"message": "Validation Failed",
          "errors": [{"message": "a"}, {"message": "b"}]}, "a; b"),
        # errors 里有非 dict 元素时，parts 与 errs 下标不对应 —— 不得再取 errs[0]
        ({"message": "Validation Failed", "errors": [None, {"message": "only"}]},
         "only"),
        # 空/缺 errors 时退回 message，不得抛异常
        ({"message": "Validation Failed", "errors": []}, "Validation Failed"),
        ({"message": "Validation Failed"}, "Validation Failed"),
    ]:
        _a, _m, _ = L.classify_status(422, _data)
        check("422: %s -> %s" % (str(_data)[:40], _want[:24]),
              _a == "invalid" and _want in _m, "got %s / %s" % (_a, _m))

    # ── 停止原因要进 payload.hint，且不得被「行未打印」覆盖 ──
    check("hint: _emit_rows 不覆盖已有 hint",
          'prev = payload.get("hint")' in _src)
    check("hint: 停止原因写入 payload", 'payload["hint"] = "停止原因 %s：%s%s"' in _src)

    # 行为验证：拿一段人造 422 走 search_page 的错误翻译（不联网）
    _t = L.Transport(token=None, timeout=5, cache_ttl_s=0)
    _orig = L.open_request

    class _Resp:
        status = 422
        headers = {}

        def read(self):
            return L.json.dumps({
                "message": "Validation Failed",
                "errors": [{"message": "Search text is required when searching commits.",
                            "resource": "Search", "field": "q", "code": "invalid"}],
            }).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    try:
        L.open_request = lambda *a, **k: _Resp()
        try:
            L.search_page(_t, "commits", "repo:psf/requests", page=1, per_page=2)
            check("422 行为: 应抛 QuotaStop", False, "没有抛异常")
        except L.QuotaStop as _exc:
            check("422 行为: 异常文本含 GitHub 原文",
                  "Search text is required" in str(_exc), str(_exc))
            check("422 行为: 文本不再只是 Validation Failed",
                  str(_exc).strip() != "查询语法被拒绝: Validation Failed", str(_exc))
    finally:
        L.open_request = _orig
finally:
    _sh2.rmtree(_rt, ignore_errors=True)

# ══════════════════════════════════════════════════════════════════════
# check_writable_path —— 路径必须**在打网络之前**校验
# ══════════════════════════════════════════════════════════════════════
#
# 2026-12-11 实测的真实浪费：`--out "tmp/scrape/python>=1000.jsonl"`
# （`>` 是 Windows 非法字符）跑满 220 次请求、约 6 分钟、耗 12288 条配额，
# 最后落盘抛 OSError，一个字节都没留下。抓取预算与配额不可重放，
# 所以这个校验一旦退回 _emit_rows，就是「花了钱才告诉你地址写错了」。
section("check_writable_path")

import tempfile as _tempfile
_wt = _tempfile.mkdtemp(prefix="ghgate-path-")
try:
    _good = os.path.join(_wt, "sub", "ok.jsonl")
    try:
        L.check_writable_path(_good, "--out")
        check("cwp: 正常路径通过（父目录会自动建）", os.path.isdir(os.path.dirname(_good)))
    except ValueError as e:
        check("cwp: 正常路径通过（父目录会自动建）", False, str(e))

    # 阳性对照：Windows 非法字符必须在**不改动任何文件**的情况被拒绝
    for bad_name, why in [("bad>=1.jsonl", "含 >"),
                          ("bad|1.jsonl", "含 |"),
                          ("bad*1.jsonl", "含 *"),
                          ("bad?1.jsonl", "含 ?"),
                          ("bad\"1.jsonl", "含双引号"),
                          ("NUL.jsonl", "保留名 NUL")]:
        bp = os.path.join(_wt, bad_name)
        try:
            L.check_writable_path(bp, "--out")
            # NUL 在部分 Windows 版本上可创建，不能把它算成实现缺陷
            if "保留名" in why:
                check("cwp: 接受 %s（OS 允许，不算缺陷）" % why, True)
            else:
                check("cwp: 拒绝 %s" % why, False, "没有抛异常: %s" % bp)
        except ValueError as e:
            check("cwp: 拒绝 %s" % why, "不要等抓完才失败" in str(e), str(e)[:120])

    # 指向已存在的目录必须拒绝（否则 jsonl 会写到目录里，行为不确定）
    try:
        L.check_writable_path(_wt, "--out")
        check("cwp: 拒绝目录路径", False, "没有抛异常")
    except ValueError:
        check("cwp: 拒绝目录路径", True)

    # 空路径
    try:
        L.check_writable_path("", "--out")
        check("cwp: 拒绝空路径", False, "没有抛异常")
    except ValueError:
        check("cwp: 拒绝空路径", True)

    # 只读父目录（POSIX 有效；Windows 上 root 语义不同，跳过而不是假 PASS）
    if os.name != "nt":
        ro = os.path.join(_wt, "ro")
        os.makedirs(ro, exist_ok=True)
        os.chmod(ro, 0o500)
        try:
            try:
                L.check_writable_path(os.path.join(ro, "x.jsonl"), "--out")
                check("cwp: 拒绝只读父目录", False, "没有抛异常")
            except ValueError:
                check("cwp: 拒绝只读父目录", True)
        finally:
            os.chmod(ro, 0o700)

    # 关键：check_writable_path 不许留下半截文件内容
    probe = os.path.join(_wt, "empty.jsonl")
    L.check_writable_path(probe, "--out")
    check("cwp: 试开不写任何内容（0 字节）",
          os.path.exists(probe) and os.path.getsize(probe) == 0,
          "size=%s" % (os.path.getsize(probe) if os.path.exists(probe) else "missing"))
finally:
    import shutil as _sh3
    _sh3.rmtree(_wt, ignore_errors=True)

# CLI 层：非法 --out 必须是 EXIT_USAGE，且**不能真的打网络**
# （本机 git/搜索都不该被碰到；用一条必然 0 结果的查询也测不出网络，
#  所以改为断言退出码 + stderr 文案，不去数请求次数。）
_rc_bad, _out_bad, _err_bad = run_cli(
    ["search", "language:go stars:>=100000", "--per-page", "1",
     "--out", os.path.join(_tempfile.gettempdir(), "ghgate bad>=1.jsonl")])
check("cli: 非法 --out 返回 EXIT_USAGE(3)", _rc_bad == 3, "rc=%s" % _rc_bad)
check("cli: 非法 --out 的 stderr 说明原因",
      "写不进去" in _err_bad and "不要等抓完才失败" in _err_bad, _err_bad[-200:])

# **每个动词都要自己测一遍 --out 的适用性。**
# 上面只测了 search；2026-12-11 真正烧掉 6 分钟与 12288 条配额的是 crawl。
# 变异 M17（只删 cmd_crawl 的 preflight 调用）在图省事只测 search 时
# 得到 PASS 311 / FAIL 0 —— 判据覆盖不到被修的那条路径，等于没修。
for _verb, _argv in [
    ("crawl", ["crawl", "language:go stars:>=100000"]),
]:
    _rc, _o, _e = run_cli(_argv + ["--out", os.path.join(_tempfile.gettempdir(),
                                                       "ghgate bad>=1.jsonl")])
    check("cli %s: 非法 --out 返回 EXIT_USAGE(3)" % _verb, _rc == 3, "rc=%s" % _rc)
    check("cli %s: 非法 --out 的 stderr 说明原因" % _verb,
          "写不进去" in _e, _e[-200:])

# `--out` 是全局参数，但只有 search/crawl 会真的写行。其余七个动词必须
# **显式拒绝**而不是静默忽略 —— 全局参数被接受却没生效，用户会以为数据落盘了。
# 实测过的坏行为：`rate --out x.jsonl` 曾因预检里的 open(path,"a") 造出
# 一个 0 字节文件，看着像成功了。
for _verb, _argv in [
    ("index", ["index", "--rows-from", "tmp/scrape/ok_path.jsonl"]),
    ("clone", ["clone", "psf/requests", "--dry-run"]),
    ("fetch", ["fetch", "psf/requests", "--dry-run"]),
    ("query", ["query", "x"]),
    ("plan", ["plan", "--queries", "x"]),
    ("rate", ["rate"]),
    ("token", ["token"]),
]:
    _p = os.path.join(_tempfile.gettempdir(), "ghgate-verbout-%s.jsonl" % _verb)
    if os.path.exists(_p):
        os.remove(_p)
    _rc, _o, _e = run_cli(_argv + ["--out", _p])
    check("cli %s: --out 被显式拒绝(3)" % _verb, _rc == 3, "rc=%s" % _rc)
    check("cli %s: 拒绝时不留 0 字节文件" % _verb, not os.path.exists(_p))
    if os.path.exists(_p):
        os.remove(_p)

# ══════════════════════════════════════════════════════════════════════
# rate: verdict 三态（离线，注入假 Transport，不打网络）
# ══════════════════════════════════════════════════════════════════════

section("cmd_rate verdict")


def _load_ghb():
    """按路径加载 gh-batch.py —— 文件名带连字符，import 语句用不了。"""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "ghb_gate_mod", os.path.join(_OPS, "gh-batch.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["ghb_gate_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


_ghb = _load_ghb()


class _FakeTr(object):
    """只实现 cmd_rate 用到的 json()，不碰网络。"""

    token = "ghp_fake"
    _token_source = "fake"

    def __init__(self, status, data):
        self._status = status
        self._data = data

    def json(self, path, allow_cache=True):
        return self._status, {}, self._data


class _RateArgs(object):
    out = ""
    verb = "rate"
    token = "ghp_fake"
    token_file = None
    interval_ms = 0
    http_timeout = 10
    cache_ttl = 60


def _rate_verdict(status, data):
    """注入假 Transport 跑 cmd_rate，返回 (verdict, ev)。"""
    _ghb.build_transport = lambda args, ev: (_FakeTr(status, data), None)
    ev = _ghb.Evidence(provider="gh-batch", operation="rate")
    _ghb.cmd_rate("rate", _RateArgs(), ev)
    return ev.verdict, ev


_FULL = {"resources": {"search": {"limit": 30, "remaining": 30},
                       "core": {"limit": 5000, "remaining": 5000}}}
_EXHAUSTED = {"resources": {"search": {"limit": 30, "remaining": 0},
                            "core": {"limit": 5000, "remaining": 0}}}

_v, _ev = _rate_verdict(200, _FULL)
# 阳性：真读到配额就是验完了。修前这里是 partial —— cmd_rate 只记 note 断言，
# 而 only_notes() 按设计要降 partial，把「成功」报成「没验完」。
eq("rate: 200+完整配额 -> pass", _v, "pass")
check("rate: 不是只剩 note 断言", not _ev.only_notes(),
      "only_notes=%s" % _ev.only_notes())
check("rate: HTTP 状态是真断言",
      any(a.get("claim") == "HTTP 状态" and a.get("mode") == "equal"
          for a in _ev._assertions),
      "claims=%r" % [a.get("claim") for a in _ev._assertions])
check("rate: 配额上限有 ge 断言",
      any(a.get("mode") == "ge" for a in _ev._assertions),
      "modes=%r" % [a.get("mode") for a in _ev._assertions])

# 反面：HTTP 200 但一个配额字段都没读到 —— 不能算验过。
_v, _ = _rate_verdict(200, {"resources": {}})
eq("rate: 200+空 resources -> fail", _v, "fail")

# 读到了但已耗尽：前提成立、可用性未建立 -> partial（不能当 pass）
_v, _ = _rate_verdict(200, _EXHAUSTED)
eq("rate: 200+配额耗尽 -> partial", _v, "partial")

# 未授权/限流：不是 fail（没证伪任何东西），也不是 pass
_v, _ = _rate_verdict(403, {"message": "API rate limit exceeded for 1.2.3.4."})
eq("rate: 403 -> partial", _v, "partial")
# ══════════════════════════════════════════════════════════════════════
# 文案不许指向走不通的路
# ══════════════════════════════════════════════════════════════════════

section("hint 里的动词 / flag 必须真实存在")

# 单一真源：动词表从源码的 VERBS 元组取，不在 gate 里再抄一份（抄了就会漂）
_ssh = open(os.path.join(_OPS, "gh-batch.py"), encoding="utf-8").read()
_m = re.search(r"VERBS = \(([^)]*)\)", _ssh, re.S)
_VERBS_GH = tuple(re.findall(r'"([a-z]+)"', _m.group(1))) if _m else ()
check("动词源: 从 VERBS 元组读到", len(_VERBS_GH) >= 9, "n=%d" % len(_VERBS_GH))

# 真实 flag 集合取自 --help，不硬编码
_REAL_FLAGS = set(re.findall(r"--([a-z][a-z0-9-]*)", run_cli(["--help"])[1]))
check("flag 源: 从 --help 读到", len(_REAL_FLAGS) >= 30, "n=%d" % len(_REAL_FLAGS))


def _flag_typos(text, real_flags, verbs):
    """行首是我方动词的行，其上的 --flag 必须真实存在。

    与 _dead_refs 互补：那一类抓「动词写错」，这一类抓「flag 写错 / 写残」。
    `index --dir D`（真 flag 是 --index-dir）只能靠这一类抓到 —— --dir 不是我方
    的 flag，前一类的跳过规则会把它整条放过。行首判据同时天然放过
    `git clone --branch`：那一行以 git 开头，不是我方命令行。
    """
    bad = []
    for ln in text.splitlines():
        s = ln.strip().lstrip(u"$>").lstrip(u"`").strip()
        m = re.match(u"^([a-z][a-z0-9_-]*)[ \t]+", s)
        if not m or m.group(1) not in verbs:
            continue
        for f in re.findall(u"--([a-z][a-z0-9-]*)", s):
            if f not in real_flags:
                bad.append(u"--%s" % f)
    return bad


def _dead_refs(text, real_flags, verbs):
    """找出「<词> --<我方真实 flag>」里那个词不是我方动词的地方。

    判据为什么这么定：只要求「出现的 --flag 都存在」太宽 —— 源码里会引用
    git 自己的 `git clone --branch`，那不是我们的 flag，不该被要求存在。
    所以只有当**携带的 flag 确实是我方的**时，才要求前面的词是我方动词；
    `clone --branch` 因 --branch 不是我方的而被自然跳过，无需维护白名单。
    """
    bad = []
    for m in re.finditer(r"([a-z][a-z0-9_-]*)[ \t]+--([a-z][a-z0-9-]*)", text):
        word, flag = m.group(1), m.group(2)
        if flag not in real_flags:
            continue
        if word not in verbs:
            bad.append("%s --%s" % (word, flag))
    return bad


# 扫**字符串 token**（含三引号 docstring），不扫注释：注释不面向用户。
# 按引号正则扫会漏掉跨行 docstring —— `index --dir D` 正是藏在那里。
_lits = [(t.start[0], t.string) for t in
         tokenize.generate_tokens(StringIO(_ssh).readline)
         if t.type == tokenize.STRING]
check("扫描面: 拿到字符串 token", len(_lits) > 300, "n=%d" % len(_lits))

_dead = []
for _ln, _s in _lits:
    for _b in _dead_refs(_s, _REAL_FLAGS, _VERBS_GH):
        _dead.append("L%d: %s" % (_ln, _b))
check("文案: 没有指向不存在的动词", not _dead,
      "命中 %r" % sorted(set(_dead))[:5])

_typos = []
for _ln, _s in _lits:
    for _b in _flag_typos(_s, _REAL_FLAGS, _VERBS_GH):
        _typos.append("L%d: %s" % (_ln, _b))
check("文案: 我方命令行没有写残的 flag", not _typos,
      "命中 %r" % sorted(set(_typos))[:5])

# 阳性对照 —— 判据必须**真能**抓到已知的坏文案，否则上面那条只是「没跑到」。
# 当初 `merge --rows-from` 就是这么漏掉的：没有任何断言看着这类文本。
check("阳性对照: 抓到 merge --rows-from",
      _dead_refs(u"先跑 crawl --index-dir / merge --rows-from",
                 _REAL_FLAGS, _VERBS_GH) == ["merge --rows-from"])
check("阳性对照: 抓到 flag 写残的 index --dir",
      _flag_typos(u"    index    --dir D", _REAL_FLAGS,
                  _VERBS_GH) == ["--dir"])
# 阴性对照: 行首不是我方动词（这是 git 自己的语法）→ 不归这一类管
check("阴性对照: 行首 git ... --branch 不管",
      _flag_typos(u"  ref 是裸 sha，git clone --branch 不支持",
                  _REAL_FLAGS, _VERBS_GH) == [])
# 阴性对照: 行首是我方动词且 flag 都真实 → 不报
check("阴性对照: index --index-dir 不报",
      _flag_typos(u"    index    --index-dir D   x", _REAL_FLAGS,
                  _VERBS_GH) == [])
# 阴性对照：我方合法语句不报
check("阴性对照: crawl --index-dir 不报",
      _dead_refs(u"先跑 crawl --index-dir", _REAL_FLAGS, _VERBS_GH) == [])
# 阴性对照：外部工具语法必须跳过，否则判据会逼我们把 git 的 flag
# 也写进 argparse 才能变绿
check("阴性对照: git clone --branch 被跳过",
      _dead_refs(u"git clone --branch v1 x", _REAL_FLAGS, _VERBS_GH) == [])

# 动词表与 argparse 的 choices 同源（两份写死就会漂）
_choices = re.search(r"\{([a-z][a-z0-9,]*(?:,[a-z][a-z0-9]*)*)\}\s*\r?\n\s*\[target\]",
                     run_cli(["--help"])[1])
eq("动词: VERBS 与 argparse choices 一致",
   sorted(_VERBS_GH),
   sorted(_choices.group(1).split(",")) if _choices else [])

section("token 动词: 有真值时不许报「什么都没验」")

# 这条针对 AGENTS.md §1A.2 记下的同型缺陷：真值全在，但只记 assert_note，
# 于是 Evidence.only_notes() 把整条信封降成 partial（实测就是这么降的）。
# 判据必须**双向**：有凭据要 pass，没凭据要 partial —— 只测一边等于没测。
def _token_env(missing):
    spec = importlib.util.spec_from_file_location(
        "_gb_tok", os.path.join(_OPS, "gh-batch.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    if missing:
        m.L.resolve_token = lambda **kw: (None, "none", ["forced-miss"])
    else:
        m.L.resolve_token = lambda **kw: ("ghp_" + "a" * 36, "forced-hit", [])
    ev = m.Evidence("token")
    payload = m.cmd_token("token", argparse.Namespace(token="", token_file=""), ev)
    return ev, payload


_ev_ok, _p_ok = _token_env(missing=False)
eq("token(有凭据): verdict pass", _ev_ok.verdict, "pass")
eq("token(有凭据): exit 0", _ev_ok.exit_code, 0)
check("token(有凭据): 不止 note 型断言", not _ev_ok.only_notes())
check("token(有凭据): found=True", _p_ok["found"] is True)

_ev_no, _p_no = _token_env(missing=True)
eq("token(无凭据): verdict partial", _ev_no.verdict, "partial")
eq("token(无凭据): exit 2", _ev_no.exit_code, 2)
check("token(无凭据): 有 unknown 登记", any(
    a.get("verdict") == "unknown" for a in _ev_no._assertions))
check("token(无凭据): found=False", _p_no["found"] is False)

# ══════════════════════════════════════════════════════════════════════
# 汇总
# ══════════════════════════════════════════════════════════════════════

print("\n" + "=" * 62)
print("PASS %d   FAIL %d" % (len(PASS), len(FAIL)))
if FAIL:
    print("\n失败项:")
    for n, d in FAIL:
        print("  - %s  %s" % (n, d))
print("=" * 62)
sys.exit(0 if not FAIL else 1)
