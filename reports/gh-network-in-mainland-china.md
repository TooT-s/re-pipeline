> 从 AGENTS.md 移出（2026-12-14）。原文逐字保留，未做删改。
> 移出原因：AGENTS.md 每轮都注入（上限 65244 字节），而本节是历史证据，按需读即可。

### 1A.1 Mainland-China network: assume it fails intermittently

Measured on this box. The raw measurements live in the source, next to the constants
they justify, and the full narrative is in the skill's own reference
(`~/.dsh/skills/github-batch-search-crawl/references/gh-crawl-internals.md` —
§4 for 403-vs-transport classification, §5 for truncation/`TransportError`, §8.2 for
the three misleading artefacts that once made "git is broken" look like a network fact).
Read them there rather than trusting this summary:

| Fact | Where the evidence is |
|---|---|
| IP-level intermittent blocking, interleaved A/B table | [ops/gh_batch_lib.py:447-461](ops/gh_batch_lib.py#L447-L461) |
| Transport retries + `per_page` degradation | [ops/gh_batch_lib.py:437-445](ops/gh_batch_lib.py#L437-L445) |
| gzip 7.8× measurement (ok=4/断=2 → ok=6/断=0) | [ops/gh_batch_lib.py:1064-1069](ops/gh_batch_lib.py#L1064-L1069) |
| `--archive-only` 存在的原因（TLS 层被重置） | [ops/gh-batch.py:595-604](ops/gh-batch.py#L595-L604) |

Treat every rule below as a fact, not a hedge:

- **`github.com`/`api.github.com` close for minutes at a time.** curl (Schannel) and
  python urllib were refused *and* recovered together in an interleaved A/B, so this is
  source-IP blocking, not TLS fingerprinting and not client-specific. No client setting
  fixes it; only waiting crosses the window.
- **`git clone` against GitHub is usable but not reliable.** After the 404 fix it was
  12/12 clean, then hit `Failed to connect to github.com:443 after 21109 ms`. For a batch,
  pass `--archive-only` (codeload tar.gz) — it skips git's long hang and fails fast.
- **Big search pages truncate.** A ~555 KB `per_page=100` response aborted mid-body about
  50 % of the time (`IncompleteRead`). The lib retries, then degrades `per_page`
  (100 → 50 → 25) and records `truncations[].degraded_to`; a `stop_reason: transport` at
  `per_page=25` means the window really is closed, so wait rather than retry.
- **Do not loop on `rate` or `403`.** `payload.retry_after_ms` is the only honest wait.
- Fetching a single file: prefer
  `https://raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>` or the codeload tarball
  over the HTML page (HTML search is 10 results/page, 4–6.8 s, and 404s past page 100).
