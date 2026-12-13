> 从 AGENTS.md 移出（2026-12-14）。原文逐字保留，未做删改。
> 移出原因：AGENTS.md 每轮都注入（上限 65244 字节），而本节是历史证据，按需读即可。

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
