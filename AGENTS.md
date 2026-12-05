# AGENTS.md — workspace rules for AI agents

## 1. Code & documentation search: route it, never dump it

Two local engines are mounted. Pick **one** per question — the router beats asking both
(§1.1: the union costs 2× tokens for one extra hit).

- **XERJ** (`xerj` MCP, `http://127.0.0.1:9200`) — ES-compatible index, definition-first
  lexical ranking, structured DSL, durable across sessions. Covers what is autoindexed
  (§2).
- **semble** (`mcp__semble__search` / `mcp__semble__find_related`) — tree-sitter chunks +
  static code embeddings + BM25/RRF, then a code-aware re-rank. Indexes any path on
  demand (~3 s for 280 files, cached per session), so it also reaches folders XERJ never
  indexed.

| Need | Use | Not |
|---|---|---|
| "Which code implements X", plain words, unfamiliar tree | `mcp__semble__search` (`query` + `repo`) | grep across the tree |
| What does symbol `foo` look like (go-to-definition) | `xerj_def` | `grep "foo"` |
| Other implementations / callers / tests of a known anchor | `mcp__semble__find_related` (`file_path`+`line`) | manual reading |
| Value/name match, or a tree XERJ has not indexed | `xerj_search` (plain query, `index: *-docs`) | grep |
| Many IDs/questions at once | `xerj_batch_search` | looped greps |
| Structured filter (field=value, date range) | `xerj_search` with `query_dsl` | grep + manual filtering |
| What fields exist in an index | `xerj_map` | guessing column names |
| Memory across sessions | `xerj_memory_store` / `xerj_memory_recall` | re-reading everything |
| Exact literal / regex, or the file is already open | `grep` tool, then `read` | another search engine |
| More than ~20 lines of output | `ctx_execute` (§4) | dumping the raw result |

Rules of thumb:

- **One engine, then read.** Both return `file:line`; open the file and read that region.
  Do not re-run the same query on the other engine "to be safe" — that is the union
  strategy, which measured 2× the tokens for a single extra hit.
- **semble is the first call for unfamiliar code**; `xerj_def` is the first call when the
  symbol name is already known — known-symbol questions are where XERJ wins outright.
- **grep is still correct** for an exact literal/regex, a file you already have open, or
  code changed since the last index (neither engine sees uncommitted edits until it
  reindexes).
- XERJ hits carry `path:match_line` — cite as `file:line`. semble returns `file_path` +
  `start_line`/`end_line`; cite the same way, and treat its `score` as relative within one
  response only (~0.01–0.02, not a probability).
- Index names follow the autoindex prefix: pass an `index` pattern (`*-docs`, `plugs-*`);
  the default `ax-*` matches nothing here. An `index_stale` hint means re-run
  `xerj autoindex <folder>` before concluding something is missing.

### 1.1 Measured division of labour (n=17, `plugs` corpus, k=10)

From `reports/semble-vs-xerj-bench.md` — quote these, do not re-derive by feel:

| Engine | hit@1 | hit@5 | hit@10 | median tokens | latency |
|---|---|---|---|---|---|
| semble | 12/17 | 14/17 | 16/17 | 1 984 | 1.6 s CLI (~2 ms warm) |
| `xerj_search` | 9/17 | 14/17 | 15/17 | 5 733 | 0.59 s |
| union of both | 12/17 | 15/17 | 16/17 | 7 538 | — |
| grep + read | 12/17 | — | — | 32 518 | 5 rounds |

- Natural language: semble wins rank 1 (3/8 vs 0/8) at a quarter of the tokens.
- Known symbol: `xerj_def` wins (9/9 at rank 1, 1 714 tokens).
- **`xerj_semantic_search` is not usable on this node**: `xerj_map` reports
  `semantic_text` coverage 0.005 (14 of 2 849 records), so that arm silently degrades to
  lexical + definition boost. Use `xerj_search` there; send true semantics to semble.
- semble `content` default is `code`. With `all`, docs and config reach the top 5
  (observed `docs/02-Usage.md`, `conf/001-settings.json`) without changing rank 1; even
  with `code` a stray `.json` can appear. Pass `content: "all"` only when hunting prose.

semble install notes (all three failures were real):

- The MCP server is `semble` **with no subcommand** — `cli.py` dispatches only
  `search|clear|find-related|file-types|savings|install|uninstall`, and `semble mcp`
  fails with `unrecognized arguments: mcp`. It is registered in `~/.claude.json`
  `mcpServers` and picked up live by the overall-mcp scanner (no DSH restart).
- `HF_ENDPOINT=https://hf-mirror.com` is required in its env: `huggingface.co` is
  unreachable here and the server checks the model repo at startup.
- It needs the `semble[mcp]` extras (starlette/uvicorn/sse-starlette/mcp), else it exits
  with `MCP dependencies are not installed`.

## 2. Index inventory & how to search it

Indexed per-folder on 2026-11-17, one index per folder (`<prefix>-*`). When calling
`xerj_search`/`xerj_def`, pass an `index` pattern — the default `ax-*` matches nothing
here. Useful patterns:

- All code/prose datasets: index `*-docs` (covers bn-extract-docs, jeb-out-docs,
  re-docs, plugs-docs, ops-docs, skill-merge-*-docs, frax-docs, ida-tests-docs, …)
- Reverse-engineering type headers: `bn-extract-docs` (49k records: BN platform types,
  jni.h, clang headers)
- Frida/hook evidence: `frax-*`; decompiled Java: `jeb-out-docs`; RE notes: `re-docs`
- Ops/evidence logs: `ops-*`; agent skills source: `skill-merge-*-docs`
- Inspect what exists anytime with `xerj_map` (index pattern `*-docs` or `*`).

Never indexed (too big / low value): workspace root dumps, `17sui`, `reqable_re`,
`jeb`, `bn_personal`, `intehub`. To add one later, run one folder per command with its
own prefix: `xerj autoindex "C:\Users\20484\Documents\Default Project\<dir>" --prefix <name>`.
Re-running the same command re-indexes only changed files (incremental).

## 3. Local services

- XERJ node: `http://127.0.0.1:9200` (ES-compat; also native REST 8080, gRPC 8081). Binary
  `C:\Users\20484\.xerj\bin\xerj.exe`, data dir `C:\Users\20484\xerj-data`. It runs
  `--insecure` (no auth) on loopback only — never expose it beyond localhost; this is a
  single-user machine.
- **Starting/probing it**: the Startup-folder script `xerj-node.cmd` no longer starts the
  binary directly — it calls `C:\Users\20484\.xerj\xerj-watchdog.ps1`, which is the single
  copy of the logic (health probe → stale-lock handling → zombie kill → start → wait for
  health). A scheduled task `XERJ Node Watchdog` re-runs the same script every minute
  (single-instance: `MultipleInstances = IgnoreNew`) so a node that dies mid-session
  recovers without a reboot. Both exits are silent when the node is healthy; the log is
  `C:\Users\20484\.xerj\watchdog.log` (bounded, ~1500 lines). Both entry points launch
  through `C:\Users\20484\.xerj\xerj-watchdog-hidden.vbs` (`wscript.exe //nologo` with
  `Run(..., 0, ...)`): a task whose action is `powershell.exe` gets a console, which made
  a black box flash once a minute (reported 2026-11-20 03:17). Keep the indirection — do
  not point the task back at PowerShell directly.
- **`xerj mcp` is a client, not a node**: every MCP connection spawns `xerj.exe mcp`, a
  stdio proxy that listens on nothing. Kill it and that client's xerj tools die (it
  respawns on demand). So identify nodes by `--data-dir` on the command line, **never by
  process name** — a name-based sweep killed the live proxy once a minute until 2026-11-20
  03:13. The health probe inside the watchdog is likewise retried (3×, 2 s apart): one
  false negative is enough to spawn a rival node that then waits forever on the data dir.
- **Probe `/_cluster/health`, never `/`** — the root path drops the connection (curl
  reports `000`), which reads as "node is down" when it is fine.
- **Liveness invariant**: a live node holds `node.lock` *exclusively*, so the file cannot
  even be read while it runs; a stale lock left by a killed node stays readable, and a new
  node can sit forever waiting on it (CPU ≈ 0, no listener — indistinguishable from dead).
  Measured 2026-11-20. So: `Stop-Process -Force` on a node ⇒ delete
  `C:\Users\20484\xerj-data\node.lock` (+ `.pid`) before starting a replacement, or just
  run the watchdog, which does exactly that.
- context-mode: DSH bundle `@local/context-mode-mcp` at
  `C:\Users\20484\Documents\Default Project\plugins\context-mode-mcp`, launching
  `node C:\Users\20484\AppData\Roaming\npm\node_modules\context-mode\cli.mjs server --agent codex`.
  Per-project index DB lives in `~/.context-mode`.

## 4. Bulky output: context-mode first, raw dumps last

The `ctx_*` tools exist so a 500-line log never becomes 500 lines of context. Treat
this as a default, not an option.

Trigger — any one of these means "use `ctx_execute`, do not dump":

- the result will print more than ~20 lines: logs, test/build output, recursive
  listings, generated code, big JSON/CSV, scraped pages;
- the step only needs a count, sum, top-N, or "does X appear at all";
- the file is too big to read whole (`Read` is refused above the limit) — pass it as
  `file=` and print only the slice you actually need.

| Need | Use | Not |
|---|---|---|
| count / sum / filter / find inside >20 lines | `ctx_execute`, print only the answer | `bash` / `pwsh` dumping everything |
| several commands + several questions in one shot | `ctx_batch` | a parade of separate calls |
| recover a fragment that got cut out of a big result | `ctx_search` | re-running the command |
| reference material consulted repeatedly | `ctx_index` once, then `ctx_search` | re-reading the file every turn |
| carry a decision / state across turns | `ctx_resume` | re-deriving it from scratch |
| prove the savings | `ctx_stats` | trusting a README |
| self-check the install | `ctx_doctor` | guessing why tools are missing |
| delete indexed data | `ctx_purge` (destructive — ask first) | — |

Rules of thumb:

- **Print the answer, not the evidence.** A script that prints one line beats a grep
  that prints 300. Set `intent` when output may be large: matching sections come back
  and the full text stays indexed for `ctx_search`.
- Pick the language to fit the job: `shell` for pipeline one-liners, `python` for
  parsing/arithmetic, `javascript`/`typescript` for JSON.
- **Security boundary — do not forget.** `ctx_execute` spawns its own subprocess and is
  **not** covered by DSH's permission presets or file sandbox. Use it for read-only or
  idempotent computation inside the workspace. Anything destructive, anything that
  should hit an approval prompt, or anything outside the workspace → use `pwsh` (the
  mounted shell tool) or a DSH terminal session, so the DSH policy actually applies.
  `bash` is not mounted as a tool here; see §5.
- If every `ctx_*` tool is missing, the MCP server failed to start: confirm
  `C:\Users\20484\AppData\Roaming\npm\node_modules\context-mode\cli.mjs` exists and
  that the interpreter in `plugins/context-mode-mcp/cordis.patch.yml` is Node ≥ 24.15.
- `--agent codex` is required, not cosmetic: without an agent id the server answers
  every call with `Error: Project source --agent is missing.` DSH has no id of its own,
  so `codex` is passed for its CLI-agent semantics; the hook half of context-mode stays
  uninstalled and unused here — only the MCP tools are live.

## 5. Shell habits: pwsh first, bash on demand

Measured 2026-11-20 on this box (pwsh 7.6.6, Git Bash 5.3.15). Harness:
[reports/shell-interop-bench.ps1](reports/shell-interop-bench.ps1); full write-up:
[reports/shell-bench.md](reports/shell-bench.md). Re-run
`pwsh -NoProfile -File reports/shell-interop-bench.ps1 -Quick` before trusting a number.

| entry | median spawn |
|---|---|
| `pwsh -NoProfile -NonInteractive` | 162 ms |
| `bash -lc` (login shell) | 239 ms |
| `bash -c` + explicit `PATH` (or `bash --noprofile --norc`) | 20 ms |

- **Default to `pwsh`** for anything that is a Windows-native program (git, node, python,
  xerj, ffuf, jadx, jeb…): paths pass through unmodified. Do not port commands to bash
  "for speed" — a login bash is 77 ms *slower* than pwsh, and on this 24k-file tree
  `find | wc` took 16.2 s against 11.2 s for `Get-ChildItem`.
- **POSIX pipeline on demand, without profiles**:
  `bash -c 'export PATH=/usr/bin:/bin:$PATH; …'` (20 ms). Bare `bash --noprofile --norc`
  is a trap: `tail/grep/sed/awk` are MISSING and `find`/`sort` silently resolve to
  `C:\WINDOWS\system32\find.exe` / `sort.exe` — Windows' text utilities. Use `bash -lc`
  (239 ms) only when you need the login `PATH`; that is what puts `D:\jq` on it.
- **Never hand a `/xxx` argument to a native exe from bash.** MSYS rewrites argv:
  `/etc/passwd` → `D:/Git/etc/passwd`, `/tmp/x` → `C:/Users/…/Temp/x`, and
  `--path=/a/b` → `--path=A:/b` (the flag then fails). Pass `C:/forward/slash`, or prefix
  the command with `MSYS2_ARG_CONV_EXCL='*'` (verified; `MSYS_NO_PATHCONV=1` also works).
- **Quote paths; backslashes are not literal.** Unquoted `C:\Windows\win.ini` arrives as
  `C:Windowswin.ini`.
- **Only argv is converted.** A POSIX path inside program text (`python -c`, heredoc,
  config value) stays POSIX and will not open on a native Windows tool; the same path as
  an argument arrives as `C:/Windows/win.ini`.
- **Non-ASCII output needs an explicit encoding.** `cmd` echo round-trips, but native
  Python printing Chinese through a pipe mojibakes — identically under both shells —
  until `PYTHONIOENCODING=utf-8` is set. Route non-ASCII output through that env var or a
  file, never a bare pipe.
- **Exit codes**: both propagate `exit N`; a missing command is 127 under bash but
  collapses to 1 under pwsh, so "exit code 1" is not evidence the program ran.
- **Do not compare counts across shells.** Same tree: `find . -name "*.md" -type f` =
  24 369, `find -iname` = 24 370, `Get-ChildItem -Recurse -File -Filter *.md` = 24 380 —
  case sensitivity, symlink/reparse entries, directories. Align the predicate first.
- **No policy dividend:** `bash` and `pwsh` are both `SHELL_TOOLS` in the workspace guard
  ([v3/out/plugin/index.js:129](v3/out/plugin/index.js#L129)); switching shells changes
  nothing about approvals or sandbox.
- Bulk output still belongs to `ctx_execute` (§4) — it runs Git Bash internally
  (`/usr/bin/bash`), so every interop rule above applies to the commands sent there.
