> 从 AGENTS.md 移出（2026-12-14）。原文逐字保留，未做删改。
> 移出原因：AGENTS.md 每轮都注入（上限 65244 字节），而本节是历史证据，按需读即可。

### 1A.2 Answers the CLI can lie about (cold audit 2026-12-11, all five fixed)

A cold read-only audit (`RUN-20261211T090142Z-e6f29e`) found five ways `gh-batch.py`
reported something it had not actually established. Each was verified independently
before fixing, and each now has a gate assertion **plus** a mutant that fails the gate
when the fix is reverted. Do not "simplify" any of these back:

- **`Authorization` is stripped on cross-origin redirect** by `_CrossHostAuthStrip`,
  which compares the `(scheme, hostname, port)` triple. stdlib copies headers put in
  `headers[...]` onto the 302 target, so the token used to reach any host the redirect
  named. Compare the **triple**: comparing only `hostname` lets `127.0.0.1:10395 →
  :10396` through (measured). The token stays in `headers[...]`, not
  `add_unredirected_header` — the latter is not copied on *any* redirect, including a
  same-origin missing-slash 301, which turns a leak into a silent 404 on private repos.
- **One outbound seam: `open_request(req, timeout=)`.** Every HTTP call goes through it
  (`_opener()` + `build_opener`, never `install_opener`). Patching `urlopen` in a test
  cannot see redirect behaviour — that is exactly how the leak survived 356 checks.
  Assert on the seam or on a real two-port local server, never on a `urlopen` stub.
- **`incomplete_results` is never silently dropped.** GitHub flags a search response as
  partial; `search` and `crawl` both fold it into `stop_reason="incomplete"`. Fold it
  **before** the payload dict is built, or the report still says `complete`.
- **`--ref` is honoured by `fetch` and `clone`**, and `clone` writes it back into the
  repo spec (`sp["ref"] = ref`) so the git path and the codeload fallback pull the same
  snapshot. Verified end-to-end: `clone ... --ref v14.0.0` lands `package.json`
  `version = 14.0.0`.
- **`stop_reason` is derived from structured fields, never from message substrings.**
  `QuotaStop` carries `action`/`status` and exposes `is_rate_limit` and `stop_reason`
  (`quota` / `secondary_limit` / `upstream` / `invalid` / `notfound` / `fail`). The old
  `"限流" in str(exc)` guess was wrong in all three directions tested — a 5xx storm
  reported as rate limiting, and real throttling reported as invalid.
- `_TERMINAL_STOPS` is the only interrupt set in `bisect_crawl`; adding a new
  `stop_reason` value without adding it there makes a crawl spin through every
  remaining window after a fatal error.

Reproduce the whole thing with `python tmp/gate_gh_batch.py` (currently **PASS 455 /
FAIL 0**) and `python tmp/mut/run_mutants2.py` (every mutant must be KILLED; currently
**17/17**). A mutant
that keeps surviving is not a gap in the suite — the last one turned out to be dead
code (`unredirected_hdrs.pop`, unreachable because stdlib never copies that dict
across a redirect); find out which it is before adding assertions.

**2026-12-13 补**：`tmp/mut/run_mutants.py` 的 `tar-drop-dotdot` 与 `extract-no-inside`
长期 SURVIVED，查明**不是缺口而是样本分不出两层闸**：`safe_extract_tar` 有两条互不覆盖
的越界闸（① 字面 `..` 检查、② 落点 `_inside(target)` realpath 归一后比较），而原来的四条
阴性对照（`myrepo-main/../evil.txt` 等）**两道都命中**，删掉任一条另一道还在兜。补两个各自
恰好只命中一道的场景才形成判别力：

- `r/a/../b.txt` —— 含 `..`（① 拒），归一后仍在 `<dest>/r/b.txt`（② 放行）
- 目标目录里**预置**一条指向外部的软链 `esc`，成员写 `r/esc/pwn.txt` —— 路径无 `..`
  （① 放行），realpath 落在目标外（② 拒）

第二条必须真造软链；Windows 建不出来时记 **SKIP 而不是 PASS**（没造出前提就声称拦住了
是假绿）。两条补完 → gate **PASS 428 / FAIL 0**，`run_mutants.py` **KILLED 7 / SURVIVED 0**。

**2026-12-14：`rate` 动词报「读到了配额」却说自己没验完。** `cmd_rate` 成功分支只记了
`assert_note`（凭据轨迹、配额摘要），而 `Evidence.only_notes()` 的设计是「整条信封只剩
note 型断言 = 什么都没真验」→ `verdict()` 降 `partial`、`exit 2`。实测 `rate --envelope`
在 HTTP 200、search 30/30、7 条断言全 pass 的情况下输出 `verdict: partial`。这是**判据
缺失**而不是判据过严：成功路径本来就有真值可判（HTTP 必须 200；`search.limit` 必须 > 0）。
修法 = 补两条真断言（`record(..., mode="equal")` + `assert_count(rl["limit"], 1, ...)`），
配额耗尽时补 `assert_unknown`（前提成立、可用性未建立 → partial 是对的）。真机验后
8 条断言、`verdict: pass`、exit 0。

`cmd_rate` 是**离线可测**的：`ops/gh-batch.py:126 build_transport(args, ev)` 是唯一的
出网接缝，monkeypatch 它注入一个只实现 `json(path, allow_cache=True)` 的假对象即可。
gate 里四个 case 分别覆盖 200+完整配额→pass、200+空 resources→fail、200+配额耗尽→
partial、403→partial；四个变异体（去掉 HTTP 断言／配额断言退化成 note／耗尽不判
unknown／读不到也记成功）各自打掉**不同的** case，所以是有判别力而不是整体碰巧变红。
注意两个 API 细节：`Evidence.verdict` 与 `exit_code` 都是 **`@property` 不是方法**
（写 `ev.verdict()` 会得到 `TypeError: 'str' object is not callable`）；`gh-batch.py`
靠 `from recli import Evidence` 才使 `m.Evidence` 可用（`gh_batch_lib` 里没有）。

**2026-12-14：`token` 是 `rate` 的孪生缺陷**（同一个 `only_notes()` 机制）。
`cmd_token` 把来源与指纹 `len/prefix/fp` 全记成 `assert_note`，真值都在 payload 里，
信封却只剩 note 型断言 → 实测 `found=true
source=dsh:overall-mcp/github-auth.json fp=295efdbabe2f` 仍报 `partial`/exit 2。
修法：命中时 `assert_count(fp["len"], 1, ...)` + `assert_nonempty(fp["prefix"], ...)`，
全 miss 时 `assert_unknown("凭据存在", ...)`。gate 里**双向**验（有→pass/exit 0；
强制全 miss→partial/exit 2），只测一边等于没测。**形状**：`assert_note` 恒 pass，
凡「读到了真值」都必须落成断言，否则成功会被报成没验完。

**2026-12-14：文案不许指向走不通的路。** 两处文案把人指向不存在的入口：
`ops/gh-batch.py:406` 的 hint 写 `merge --rows-from`（`merge` 不是动词，真动词是
`index`）；模块 docstring 写 `index --dir D`（真 flag 是 `--index-dir`）。两处
**零断言覆盖**，435 条判据全绿也照样漏。判据必须扫**字符串 token**（`tokenize`，
天然排除注释并覆盖跨行 docstring）—— 按引号正则扫会整段漏掉三引号 docstring，
第二处正藏在那里。两条互补，缺一不可：

- `_dead_refs`（动词）：只当携带的 flag 确实是我方时，才要求前面的词是动词 ——
  `git clone --branch` 因此被自然跳过，无需白名单。
- `_flag_typos`（flag）：**行首**是我方动词的行，其上每个 `--flag` 必须真实。
  `index --dir D` 只能靠这条抓到（`--dir` 不是我方的，第一条会整条放过）。

四条对照：`merge --rows-from`、`index --dir` 必须抓到；`crawl --index-dir`、
`git clone --branch` 必须不报。各配一个变异体把坏文案放回去 —— gate 必须变红，
否则判据只是「碰巧没命中」。
