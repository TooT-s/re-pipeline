# AGENTS.md — workspace rules for AI agents

## 0. 先读这一节：这是逆向工程工作区

**这个工作区的主题是逆向工程，不是普通写代码。** 分布在磁盘根目录的项目里，
`.apk` / `.so` / `.exe` / `.dex` / `.i64` 才是主要素材；`ops/` 是驱动层，`corpus/`
是样本库。**在写任何脚本之前**，先看下面这两条命令能不能用——大概率能，
而且比你自己拼命令行快一个数量级。

### 0.1 一条命令看到全部后端

```powershell
# MCP 侧（推荐）：11 个后端 / 216 个动词，0.3 秒内省，不 spawn 任何进程
stack_list({})                              # 后端清单
stack_list({ backend: "cli-ida" })          # 某后端的元数据
stack_help({ backend: "cli-uc", tool: "sturb" })   # 该工具的 inputSchema —— 先 help 再 call，别猜
stack_call({ backend: "cli-uc", tool: "sturb",
             args: { binary: "<so>", min_len: 8 } })
stack_chain({ steps: [
  { backend: "cli-ida",  tool: "funcs",      args: { binary: "<exe>" } },
  { backend: "cli-ida",  tool: "decompile",  args: { binary: "<exe>", target: "0x401000" } },
] })                                        # 顺序多步，遇错即停
```

等价 CLI（脚本里用，或在 MCP 未启动时）——**注意文件名是下划线 `cli_backends.py`**：

```powershell
python ops/cli_backends.py list                       # 全部后端 -> 动词
python ops/cli_backends.py list -v                    # 带上驱动名 / 超时 / 备注
python ops/cli_backends.py schema cli-uc sturb        # 该动词的 JSON Schema
python ops/cli_backends.py call cli-uc list '{"binary":"<so>","limit":3}'
python ops/cli_backends.py call cli-uc sturb '{"binary":"<so>","min_len":8}' --envelope
python ops/cli_backends.py selfcheck                  # 注册表 vs 驱动源码一致性
```

### 0.2 后端清单（这才是本工作区的真正工具面）

| MCP 后端 | 驱动 | 动词 | 什么时候用 |
|---|---|---|---|
| `cli-ida` | `ida-batch.py` | 18 | IDA GUI 已连（8737）：反编译、xref、microcode、ctree、lvars、deobf、patch |
| `cli-idalib` | `ida-lib.py` | 28 | **headless IDA**（不用开 GUI），含 disasm/insns/operands/flowchart |
| `cli-ghidra` | `ghidra-batch.py` | 32 | Ghidra：funcs/methods/search/decompile/IR/datatypes/bookmark |
| `cli-bn` | `bn-batch.py` | 36 | Binary Ninja：ssa/mlil/cfg/stack-layout/calling-conv/defuse/expr |
| `cli-jeb` | `jeb-batch.py` | 32 | JEB：dex 反编译、emulate、find-dynamic-library、unpack |
| `cli-jadx` | `jadx-batch.py` | 30 | jadx：smali/resources/components/nodes-at/method-detail |
| `cli-kuna` | `kuna-batch.py` | 8 | Kuna：轻量 decompile |
| `cli-triage` | `triage-batch.py` | 9 | **入口必跑**：capa/floss/die/yara/goresym/de4dot/apk |
| `cli-android` | `android-batch.py` | 10 | adb：decode/build/sign/devices/frida-ps |
| `cli-angr` | `angr-batch.py` | 7 | 符号执行 |
| `cli-uc` | `uc-batch.py` | 6 | **unicorn 模拟**：`list`/`run`/`sweep`/`hunt`/`plt`/`sturb` |

**为什么值得用（实测，不是设计承诺）**：`cli_call` 返回**结构化 JSON**
（`{ok, verdict, exit, json, stdout, stderr_tail, argv}`），不用你 `json.loads` 一段
字符串；参数经 schema 校验，拼错立刻报 `does not take 'xxx'; accepted: ...`；
`--envelope` 给出 pass/partial/fail 判据。同一次 `sturb` 调用走 MCP **2.51 秒**，
而手工比参数、处理输出编码、解析 JSON 通常要 5-10 轮工具调用。

**`stack_list({})` 的 `note` 字段是血泪教训，别跳过它。** 每个后端的坑都写在里面，
下面是最容易踩的几条（2026-12-06 实测抄录）：

- `cli-idalib`：**所有动词先 stage_copy**，因为 IDA MCP 占着样本时 idalib 打不开；
  写动词默认 dry-run，必须 `--apply` 才落盘。
- `cli-triage`：`floss` 的 vivisect 后端**非确定性崩溃**（同一 notepad.exe 连跑三次
  → `0xC0000005` / 0 / 0），已内置 `--retries 3`，全崩才算 unknown；
  `floss` 的 `--only` 必须写在 sample **之后**（`nargs='+'` 会吞掉路径）；
  `de4dot` 对非 .NET 会抛异常且 rc 是 4e9 级无符号，应判 `applicable=false`；
  `capa` 对本机样本常 0 命中，**0 命中是结论不是失败**。
- `cli-kuna`：**不要打开项目**，SLEIGH 规格编进二进制；函数名不存在是
  `rc=1 + 合法 JSON(unknown)`，不是失败；`strings` 默认 `--termination nul`，
  否则 `.text` 机器码会混进字符串列表。
- `cli-android`：`build` 产物**必然未签名**（apktool 不签名），`verify` 报
  `applicable=false` 是结论；`adb devices` 空列表 = 模拟器没开，记 not-applicable；
  `frida-ls-devices` 无设备时会**挂死**（实测 >60 s），硬超时 20 s 记 unknown。
- `cli-jadx`：**CLI 层按产物判 verdict，不信 exit code**（84 class errors、exit 1、
  却产出 5169 个文件）；`rename-variable` 用两遍法。
- `cli-bn`：`xrefs` 与 `refs-from` **形状不对称**（前者给 `ReferenceSource`，
  后者给裸 `int`）；~4 ms/函数（12.6 s 加载之后）。
- `cli-jeb`：真反编译路径是 `decompileClass(sig, DecompilationContext)` +
  `getDecompiledClassText(sig)`。
- `cli-uc`：存在的理由是 **JEB 的 EEmulator 跑不了 arm64 的
  `mrs xN, tpidr_el0`**（stack canary 序言），报 `eval() fails: untranslated
  instruction @ <ea>`；系统 unicorn 能正确执行。它会自动把未重定位的 PLT 外部调用
  （`br x17`）当返回 0，并自动补未映射读页。
- `cli-angr`：必须用 `angr-venv` 解释器。

**`stack_chain` 遇错即停**，适合「上一步的输出决定下一步参数」的场景。不要用它跑
互不依赖的任务——那种情况应该并行调 `stack_call`。

### 0.3 样本库：不要用单个样本下结论

```powershell
python ops/samples-batch.py index                  # F-Droid 索引（走清华镜像，6 秒 / 79MB）
python ops/samples-batch.py plan --abi arm64-v8a --native-only --limit 20
python ops/samples-batch.py fetch                  # 按 plan 下载，逐个 sha256 校验，断点续传
python ops/samples-batch.py so                     # 从 APK 抽 arm64 .so → corpus/native/arm64-v8a/
python ops/samples-batch.py exe                    # PE 样本（MSVC/MinGW/.NET/NSIS 各一种特征）
python ops/samples-batch.py stat                   # 盘点（离线）
python ops/samples-batch.py verify                 # 重算全部 sha256，抓篡改/损坏
```

已建库状态见 §0.5。**新样本先 `verify` 再用**——判据建立在被替换的二进制上是最贵的错误。

### 0.4 逆向纪律（都是这个工作区用血换来的）

1. **判据要有阳性对照**。阴性结论的价值上限 = 判据的阳性验证强度。没造出对照之前，
   「工具说不是 X」和「工具坏了」在证据上**完全等价**——2026-12-05 就是这样发现
   `ida-batch.py` 的 `m_goto` 只取了 `mop_z`、33 条边全丢却一路输出 `verdict: clean`。
2. **一个 bug 可以整段失效而不留痕迹**。块数、边数、圈复杂度都能是合理数字，
   而结论全错。看判据的**输入量**（`verdict_basis`），不要只看结论。
3. **阈值必须标定**。同一个时期凭感觉定的阈值和写坏的统计会互相自洽，谁都发现不了对方。
4. **先 triage 再深入**：`cli-triage` 的 `capa`/`floss`/`die`/`yara` 决定值不值得花时间，
   别一上来就 `decompile` 整个 bin。
5. **`--envelope` 是判据，不是日志**：`pass`/`partial`/`fail` 决定下游能不能按退出码门控。
   `assert_unknown`（前提没建立）与 `assert_not_applicable`（结构上不适用）**不能混用**，
   混用会把「判据完全成立」误读成「没验完」。
6. **改 `ops/` 前先 `git init` 的白名单仓库**（工作区 20GB 不能整仓纳入，
   见 `.gitignore`）。改动走「开分支 → 单独改 → gate 通过 → 合并」，
   gate 必须是**输出比对**，不是「没报错就算过」。

### 0.5 现状（2026-12-06 04:25）

样本库已建成并压测过一轮：

| 桶 | 数量 | 体积 | 校验 |
|---|---|---|---|
| `corpus/android/` APK | 60 | 490.5 MB | sha256 全通过 |
| `corpus/windows/` 真 PE | **2** | **3.3 MB** | sha256 全通过 |
| `corpus/windows/` 分发包 ZIP | 3 | 493.7 MB | sha256 全通过 |
| `corpus/native/arm64-v8a/` .so | 138 | 81.0 MB | 138/138 是 aarch64 |

- 来源：F-Droid（清华 TUNA 镜像，5094 应用 / 2996 含 native code）+ 5 个公开
  下载条目（其中 2 个是真 PE：7z2408-x64.exe / putty.exe；另 3 个是**分发包
  ZIP**：notepad++-portable.zip / SysinternalsSuite.zip / PowerShell-7.4.6-win-x64.zip）。
- **`stat` 于 2026-12-08 改为按真实 magic 分桶（commit `9271b12`）**：原实现完全
  信任 `manifest.items[*].kind`，而 `cmd_exe` 对 PE_SAMPLES 5 条一律写
  `"kind": "pe"` —— 于是报 `pe n=5 / 497.1 MB`，真相是 **2 / 3.3 MB**：计数虚高
  2.5x、体积虚高 **149.3x**。现在新增 `_magic_kind()`（magic 优先，扩展名只在
  zip 内区分 apk；`MZ` 必须叠 `PE\0\0`@e_lfanew 才算 pe，否则 `mz-stub`），并把
  「声明与真实不符」作为 `declared_wrong` 字段 + `assert_note` **持续报出来**。
  gate `tmp/gate_magic_kind.py` **PASS 31 / FAIL 0**，六分支各有人造阳性对照
  （库里只覆盖 pe/zip 两支，apk/so/mz-stub/other 零样本 —— 不造对照，
  「它认得 apk」就是未验证的声明）。
- **`cmd_exe` 仍写 `"kind": "pe"`**（历史 manifest 已按此归档，改它会让 `verify`
  的 65 条对不上）；分发包的 `kind` 留到下次重跑 `fetch` 时修，`declared_wrong`
  会一直把这件事报出来。
  `corpus/manifest.json` 是真账（65 条），已纳入 git；二进制不入 git，靠它复现。
- **压测结论见 [reports/sample-stress-findings.md](reports/sample-stress-findings.md)**：
  138 个真实 .so 翻出 1 个真缺陷（空符号表被当成 error，已修 → `fix/hunt-empty-candidates`），
  并证明 **`hunt` 的命中判据在本库上误报率 100%**（唯一 hit 来自 `mersenne_twister_engine`，
  伪随机数被报成"藏着明文"）。
- **`hunt` 的命中判据已修（2026-12-07，commit `533cd01`），而且是两头都坏**：
  判据太松（`strs` 非空就算命中，minlen=4 每 MB 约 7400 个假阳性）**并且**
  收集太窄（`on_write` 只看单次 store，`strb` 逐字节写 size=1 < minlen=4，
  逐字节拼出的明文永远收不到 —— 那正是 sturb 混淆的形态）。现在用
  `_sturb_score`（词表/URL/语言结构三选一，`--hunt-min-score` 默认 3）判命中，
  并把写入区间合并后整体重读。全库复测：命中 1 个，是 libsodium 的
  `expand 32-byte k`（Salsa20 sigma 常量，真串）；被拒 64 个唯一串全部 0 分。
  **报告里「换 seed 跑两遍」的建议是错的**——unicorn 确定性，两次运行完全一样。
  阳性对照是人造样本 `tmp/hunt_positive.so`（`tmp/make_hunt_positive.py` 用
  struct 手拼 arm64 ELF，无 NDK 也能造），33 次 `strb` 拼出已知明文。
  用它的输出前先读 [reports/sample-stress-findings.md](reports/sample-stress-findings.md) §8。
- `sturb` 已全库压测并**修好判据**（→ `fix/sturb-score`，已合并）：原来只数一份 44 词硬编码
  词表，阳性对照证明 `SELECT password FROM ...` 100% 正确还原却被丢弃（score=1 < min_score=3）。
  现改为「词表 | URL 方案名 | 语言结构」三选一 + 解码结果不得含 `\x00`。
  四段 gate 全 PASS：自造 25 条 24/25、**金标准 7/7**（`libsaasCorePlayer.so` 上报告人工确认过
  的 7 条密文，delta 与长度逐条吻合）、全库误报 **1 个唯一串**（`OuSy[w_zavcx`，跨 2 库 ×
  2 个 minlen = 4 行）、138 库扫描面逐样本不变。
  诚实边界：**判据修好后 corpus 138 库上并没有多检出真串**（全库 n=2，两条都是同一误报串
  `OuSy[w_zavcx`）——逐字节 `sturb` 是对 `libsaasCorePlayer` 定向使用的手法，不是编译器共性。
- `sturb` 的 **envelope 判据**也已修（→ `fix/sturb-verdict`，已合并）：原来 137/138 个库报
  `verdict=fail` / `exit=1`，因为「解出至少 1 条字符串」对阴性样本恒 fail —— 而「这个库没有
  这类混淆」是**正确结论**。现按前提分档：无槽位 / 无连续段 / 无 `ldrb->sub` 环 都判
  `not_applicable`；有环但默认 delta 未命中判 `unknown`（partial/exit 2，诚实的不确定）；
  加 `--sturb-exhaustive` 穷举 256 个 delta 仍 0 命中才降为 `not_applicable`（**证明不存在**）。
  138 库分布：`fail/rc1` ×137 → **`pass/rc0` ×126 + `partial/rc2` ×12**；金标准仍 7/7。
  三个量不要混：`funcs_with_sturb`（含零散槽位，历史指标，改了会让基线失效）、
  `funcs_with_runs`（其中存在连续段的那部分，只有它进解码）、`n_delta`（有解密环，是嫌疑
  不充分 —— 12 个 partial 穷举 256 delta 后真漏判 0 个，`ldrb->sub` 在 base64/CRC/哈希里遍地都是）。
- `ops/` 49 个已注册 .py；`uc-batch` 实测：`sweep --budget 40` **26.89 s → 0.77 s**，
  `build_uc` **635 ms → 3.4 ms**。已放弃的审计脚本收在 `ops/_abandoned/`（只入库 README）。
- 已知未做：`sturb_scan` 对「完全 strip 且无 `.eh_frame`」的库静默返回 `funcs=0/n=0`
  （本库 138 个里 0 例，是理论情形而非已观测缺陷）；**PE 侧只跑了 `die`，而且是 2 个
  真 PE**（`7z2408-x64.exe` / `putty.exe`）—— 原措辞「5 个 PE 只跑了 `die`」是错的，
  那 5 条里有 3 条是分发包 ZIP，见本节上面的 magic 分桶。
  （`hunt` 的命中判据已于 2026-12-07 修好，见上。）
- **60 个 APK 的 dex/Java 侧已于 2026-12-08 压测并修好一个真缺陷**（commit `2f43474`，
  分支 `fix/dex-legal-bytes`）。`_dex_headers` 原写 `legal = hsize + d_size`，漏掉
  `data_off - hsize` 那一整段 ID 表，于是 `appended_bytes = zip_size - legal` 把
  **正常 APK 的 ID 表**当成「壳追加上去的加密载荷」：
  - 72/72 个 corpus dex 同时满足 `naive != decl` **且** `true == decl`（答案唯一）
  - 修前 60/60 无壳 APK 都印「另外 N MB 是壳追加上去的」，虚报合计 **48.8 MB**
  - 判别力反而变好：正常样本 `rA` 从 0.671–0.875 变成**恰好 1.000**，壳 0.0676
    → 分离度 10.9x → **14.8x**；壳样本改后仍 `fail`（没漏判）
  - gate `tmp/gate_dex_legal.py` **PASS 20 FAIL 0**；全量回归 60/60 `rA=1.000`、
    `appended=0`，`biz=0` 恰好 7 个（与驱动注释逐字吻合）
  - 新增 `ids_bytes` 字段把 ID 表单独暴露，证据里能区分「ID 表」与「真追加」
  - 修这个缺陷时我自己又犯了两个错，都留档在 commit message 里：语义方向判反
    （把壳的签名 `legal < decl` 判成 unknown）、`mode="eq"` 该写 `"equal"`
    （`_compare` 落到兜底 False，被 record 的矛盾守卫抓成 fail）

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

## 1A. GitHub: always `ops/gh-batch.py`, never the built-in plugins

**This is not a preference, it is the only route.** `dsh-github-repo-search` is disabled
and `dsh-free-search`'s `github` platform is removed from the profile
(`~/.dsh/profiles/desktop/cordis.patch.yml`, `web-search-free.config.platforms`), so
`platform_search(platform="github")` no longer answers. Do not re-enable either one to
"just look something up".

| Task | Command |
|---|---|
| Search repos (any size, past the 1000 cap) | `python ops/gh-batch.py crawl "<query>" --index-dir tmp/gh-idx` |
| One page, when 100 results are genuinely enough | `python ops/gh-batch.py search "<query>" --per-page 100` |
| Look at a query string before spending requests | `python ops/gh-batch.py plan "<query>" --pages 3` |
| Repo metadata + README | `python ops/gh-batch.py fetch owner/name` |
| Pull source (git, auto codeload fallback) | `python ops/gh-batch.py clone owner/name[@ref] --dest tmp/repos` |
| Many repos at once | `python ops/gh-batch.py clone "a/one,b/two c/three@v1.2.0" --archive-only` |
| Code / issues / commits | same verbs with `--kind code` / `issues` / `commits` |
| Quota and token state | `python ops/gh-batch.py rate` |

Always add `--envelope` when a script will read the result: it prints
`{verdict, payload, envelope}` and `payload.stop_reason` distinguishes
`complete` from `quota` / `secondary_limit` / `transport` / `capped` — never report a
crawl as complete without checking it. Add `--print-rows` or `--out FILE` to see rows
(otherwise only counts come back).

Skill (read before a non-trivial run): `github-batch-search-crawl` in
`~/.dsh/skills/github-batch-search-crawl/`.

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

Reproduce the whole thing with `python tmp/gate_gh_batch.py` (currently **PASS 422 /
FAIL 0**) and `python tmp/mut/run_mutants2.py` (every mutant must be KILLED). A mutant
that keeps surviving is not a gap in the suite — the last one turned out to be dead
code (`unredirected_hdrs.pop`, unreachable because stdlib never copies that dict
across a redirect); find out which it is before adding assertions.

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
- **`Read` refuses non-UTF-8 bytes** — `invalid UTF-8 text` is an error, not a truncation,
  and `ctx_execute(file=…)` hits the same wall. `iconv -f GBK -t UTF-8`, or decode bytes
  inside the subprocess (`open(p,'rb').read().decode('utf-8','replace')`).
- **`.asar` is one file, not a directory** — `cd` fails with `Not a directory`, and `rg -a`
  returns nothing near a NUL run, so "grep found nothing" proves nothing. Read by byte
  offset (`re.finditer`, then `data[n-450:n+450].replace(b"\x00", b" ")`); offsets must be
  ints or `int() argument must be a string, a bytes-like object or a number`.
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
  file, never a bare pipe. Any character the GBK code page lacks (e.g. `\u01c6`) is worse
  than mojibake: `UnicodeEncodeError: 'gbk' codec can't encode character` kills the call.
  Under `ctx_execute`, print to a file, or `sys.stdout.reconfigure(encoding='utf-8')`.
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
