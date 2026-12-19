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
   **对照造不出来时，改代码让它可以被造出来。** 2026-12-14 实例：`localToolDescription`
   的家目录闸在真文件系统上无法证伪（`C:\Users\20484` 恰好没有 `package.json`），
   删掉整条闸门，11 条断言依然全绿（变异体 SURVIVED）。修法不是加更多断言，而是给
   函数开一个 `deps.readDescription` 注入点，用「任何目录都返回描述」的假读取器造对照
   —— 删掉闸门立刻 RED 3。**可注入性本身是判据的一部分**，所以门禁里有一条断言就盯着
   `deps?.readDescription` 是否还在。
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

### 0.5 样本库现状（详情见 [reports/sample-library-state.md](reports/sample-library-state.md)）

| 桶 | 数量 | 体积 |
|---|---|---|
| `corpus/android/` APK | 60 | 490.5 MB |
| `corpus/windows/` 真 PE / 分发包 | 2 / 0 | 3.3 MB |
| `corpus/native/arm64-v8a/` .so | 138 | 81.0 MB |

真账是 `corpus/manifest.json`（62 条已登记且**全部在盘上**，已入 git；二进制不入 git，靠它复现）。
另有 3 条分发包（notepad++-portable / SysinternalsSuite / PowerShell）**从未落盘**，已移入 manifest 的 `retired` 段并保留 sha256 与 url —— 上游仍可达但本机写盘失败，`tmp/gate_corpus_integrity.py` 会持续检查「登记的都必须存在」。
**新样本先 `verify` 再用** —— 判据建立在被替换的二进制上是最贵的错误。
`stat` 按**真实 magic** 分桶（2026-12-08 起），`declared_wrong` 会持续报「声明与真实不符」。

### 0.6 格式家族碰撞（详情见 [reports/format-family-collision.md](reports/format-family-collision.md)）

**真值只能来自独立实现。** 「两家后端数字相同」不是判据（可以一起错），
「两家 == 第三个独立实现」才是。`cli-bn` 曾把 zip 容器当裸 x86 解析并报 `verdict=pass`；
现在 `ops/bn-batch.py` 有 `_container_kind()`，非映像输入判 `not-applicable`。

### 0.7 门禁：按需跑，不要每次全量（详见 [reports/gate-ledger-defects.md](reports/gate-ledger-defects.md)）

**成本是硬事实**：80 条全量实测约 **199 分钟**，前 15 条占 89.1%，
而 43 条 fast 档（<=20s）合计只占约 1.1%（130 秒）。每次全量 = 3.3 小时换不来更多信息。
**这些数字由 `tmp/gate_count_claims.py` 看守 —— 手改散文里的计数会被判红**（台账才是真值）。

| 命令 | 跑什么 | 耗时 |
|---|---|---|
| `D:/python.exe tmp/run_all_gates.py` | **默认**：fast 档 43 条 | **约 2 分钟** |
| `D:/python.exe tmp/run_all_gates.py --changed` | 只跑 deps 与 git 改动相交的 | 秒级~分钟级 |
| `D:/python.exe tmp/run_all_gates.py --only a,b` | 点名 | 视情况 |
| `D:/python.exe tmp/run_all_gates.py --tier medium` | 中档 23 条 | 约 26 分钟 |
| `D:/python.exe tmp/run_all_gates.py --full` | 全量 80 条 | **约 199 分钟** |

**每次提交后必须跑默认（2 分钟）**；改到哪些 `ops/*.py` 就 `--changed` 补中/慢档；
发版或动 runner/manifest 才 `--full`。**未执行的不是绿** —— runner 会明写
「本轮 GREEN n 条，未执行 m 条」，别把它读成通过。

gate 的描述不在本文档里，在 **`tmp/gates.json`**（机器可读：tier / cost / deps / desc）。
查某条守什么：`D:/python.exe tmp/build_gate_manifest.py`（重算）或直接读 json。
**加 gate 的规则**：必须有 `deps`、有 docstring、有实测耗时。上限分两个数，各自盯一件事：**默认档总耗时 <= 3 分钟**（每次提交真正要付的代价，现 36 条 / 128.7 s）与**全量总耗时 <= 240 分钟**（发版才付，现 73 条 / 199 分钟）。原来的「总数 <= 72」把这两件事混成一个数 —— 结果是一条 0.1 s 的只读判据和一条 60 分钟的反编译判据占同样预算，于是「先删再增」会把人推向**删便宜的覆盖面、留贵的**，方向正好反了。
`tmp/gate_manifest_check.py` 会把不合规的判红 —— 加 gate 的边际成本由所有人承担，
收益只由加的人享受，所以必须先删再增。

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
| More than ~20 lines of output | 先 `\| wc -l` / `\| head`；只读才 `ctx_execute`（§4） | 把原始结果整段倒出来 |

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

### 1.1 实测分工（n=17，`plugs` 语料，k=10）

| 引擎 | hit@1 | hit@5 | hit@10 | 中位 token |
|---|---|---|---|---|
| semble | 12/17 | 14/17 | 16/17 | 1 984 |
| `xerj_search` | 9/17 | 14/17 | 15/17 | 5 733 |
| 两者并集 | 12/17 | 15/17 | 16/17 | 7 538 |
| grep + read | 12/17 | — | — | 32 518 |

结论：**自然语言 → semble**（rank1 3/8 vs 0/8，token 只要 1/4）；**已知符号 → `xerj_def`**（9/9 rank1）。
并集只多 1 个命中却要 2 倍 token，**别两个引擎都问**。
完整报告：[reports/semble-vs-xerj-bench.md](reports/semble-vs-xerj-bench.md)。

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
| Quota state | `python ops/gh-batch.py rate` |
| Where the token comes from (never prints it) | `python ops/gh-batch.py token --envelope` |
| Extend / stat / list an existing index | `python ops/gh-batch.py index --index-dir tmp/gh-idx` |
| Merge a JSONL you already have into an index | `python ops/gh-batch.py index --rows-from rows.jsonl --index-dir tmp/gh-idx` |
| See the exact query string a crawl would send | `python ops/gh-batch.py query "<query>" --pages 3` |

`index` 一个动词三种入参：`--rows-from` 并入文件、`--index-dir` 增量更新、
无入参则读 `DEFAULT_INDEX` 做统计。`rate` 看配额，`token` 只看**来源与指纹**，
两者都不打印密钥。

### 1A.0 MCP 入口（`mcp__gh__*`，6 个工具）

同一个内核还有第二种调用形态：`ops/gh-mcp.py` 把它包成 stdio MCP server，注册在
`~/.claude.json` 的 `mcpServers.gh`（`overall_mcp_scan` 实时发现，无需重启 DSH）。
**必须用 `D:\python.exe`** —— 系统 python 没有 `mcp` 包（实测 `ModuleNotFoundError`），
而 `gh-batch.py` 本身纯 stdlib，两个解释器都能跑。

| 工具 | 对应 CLI | 什么时候用它而不是 CLI |
|---|---|---|
| `gh_plan` | `plan` | 纯本地估算窗口/请求数，零网络。最安全，先探路。 |
| `gh_search` | `search` | 要结构化返回（rows 已归一、默认截断自曝）时 |
| `gh_crawl` | `crawl` | 同上；**但要先算时间**（见下） |
| `gh_clone` | `clone` | 要 `status/via/files/caveats` 逐仓库结果时 |
| `gh_fetch` | `fetch` | 要看 README 但不想落盘 |
| `gh_rate` | `rate` | 查配额。**别循环调**，看 `retry_after_ms` |

外壳只做参数翻译 + 结果归一化，一条判定逻辑都没搬（阈值/退避/窗口二分仍在
`gh_batch_lib`）。所以 **`verdict` 与 `stop_reason` 是 CLI 的原判**，不是外壳算的：
真机验证 `gh_fetch` 不存在的仓库 → `verdict=partial exit=2`，因为 404 既可能是
「仓库不存在」也可能是「私有库没权限」，CLI 判 `unknown` 是对的。

**MCP 客户端的超时比 crawl 短。** 实测 `language:python --min-stars 5000` 收到
2382 个唯一仓库、25 个窗口、0 次截断，**耗时 131.4 秒**；同样的调用走 MCP 会被
客户端自己的请求超时掐断（`Error: Request timed out`）。所以：

- 小爬取（十几秒内，如 `language:zig --min-stars 9000` → 0.9 s / 5 条）走 MCP 没问题；
- 大爬取先 `gh_plan` 看 `eta_seconds`，超过约 60 秒就用 **CLI + 后台 job**
  （`ops_bash` 的 `run_in_background`，再 `job_output` 收），别指望 MCP 扛住。

判据：`tmp/gate_gh_mcp.py`（PASS 35 / FAIL 0，不碰网络）与
`tmp/mut/run_mutants_gh_mcp.py`（KILLED 7 / SURVIVED 0）。后者有两个变异体第一轮
存活，处置不同，别当成一回事：`false-becomes-flag` 是**等价变异**（去掉
`or val is False` 后 `False` 仍走 `isinstance(val,bool)` 分支、`if val:` 为假而不追加；
实测 9 种取值 0 差异）→ 换成针对 bool 分支的变异；`drop-stderr` 是 **gate 的真缺口**
（只在空 stdout 路径验 stderr，正常路径 case 全是 `stderr=""`）→ 补判据后杀掉。

Always add `--envelope` when a script will read the result: it prints
`{verdict, payload, envelope}` and `payload.stop_reason` distinguishes
`complete` from `quota` / `secondary_limit` / `transport` / `capped` — never report a
crawl as complete without checking it. Add `--print-rows` or `--out FILE` to see rows
(otherwise only counts come back).

Skill (read before a non-trivial run): `github-batch-search-crawl` in
`~/.dsh/skills/github-batch-search-crawl/`.

### 1A.1 大陆网络：默认它随时会断（证据见 [reports/gh-network-in-mainland-china.md](reports/gh-network-in-mainland-china.md)）

- **IP 级间歇封锁**：curl 与 urllib 同拒同恢复，不是 TLS 指纹问题，任何客户端设置都治不了，只能等窗口。
- **`git clone` 可用但不可靠**：批量一律 `--archive-only`（codeload tar.gz），失败快。
- **大页会截断**：`per_page=100` 约 50% 概率 `IncompleteRead`；库会退化 100→50→25 并记 `degraded_to`。
  `stop_reason: transport` 在 25 上 = 窗口真关了，等，不要重试。
- **别循环调 `rate`/`403`**：`payload.retry_after_ms` 是唯一诚实的等待依据。

### 1A.2 gh-batch 曾谎报的五件事（细节见 [reports/gh-batch-lie-fixes.md](reports/gh-batch-lie-fixes.md)）

每条都已修，且各有 gate 断言 + 变异体。**不要「简化」回去**：

1. `Authorization` 在跨源重定向时剥离 —— 比 `(scheme, hostname, port)` **三元组**，只比 hostname 会漏 `:10395→:10396`。
   token 放 `headers[...]`，不放 `add_unredirected_header`（后者任何重定向都不复制，会把泄漏变成私有库静默 404）。
2. **唯一出网接缝 `open_request(req, timeout=)`** —— patch `urlopen` 看不见重定向行为，那正是漏洞活过 356 项检查的原因。
3. `incomplete_results` 绝不静默丢 —— 折叠进 `stop_reason="incomplete"`，且要在 payload 构建**之前**。
4. `--ref` 被 `fetch`/`clone` 尊重，且写回 repo spec（git 路径与 codeload 回退取同一快照）。
5. `stop_reason` 只从结构化字段推导，**绝不从消息子串猜**（`"限流" in str(exc)` 三个方向全错过）。

复现：`tmp/gate_gh_batch.py`（PASS 455 / FAIL 0）+ `tmp/mut/run_mutants2.py`（17/17 KILLED）。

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

## 3B. 两层上下文工具（详见 [reports/context-tool-layers.md](reports/context-tool-layers.md)）

| | **billion-context** | **context-mode** |
|---|---|---|
| 管什么 | **已进上下文的历史**（事后折叠，可逆） | **还没产生的输出**（事前在子进程算完只回一行） |
| 工具 | `compress` / `decompress` / `search_context` / `acp_status` | `ctx_execute` / `ctx_batch` / `ctx_search` / `ctx_resume` |
| 代价 | fold 让折叠点之后的前缀缓存失效，当轮一次性重付 | 原始输出不进上下文；但**执行路径不在 DSH 权限预设内**（§4） |

**顺序规则（这才是本节的价值）：**

1. **先判膨胀在哪一层**：历史已堆很多 → bili；马上要跑一条吐 500 行的命令 → 先砍量，必要时 `ctx_execute`。
2. **mid-task 不要自行折叠**：当前子任务在读的段落要保持可见；只有「已被消费」之后才折。
   判据是 `acp_cache` 的 `n*`（回本轮数），不是「折了没有」—— `n*` 超过剩余轮数就是折亏了。
3. **破坏性 / 要写文件 / 要审批 / workspace 之外** → `ops_bash` 或 `pwsh`，**永不 `ctx_execute`**。
4. 同一份内容别两边重复付：`ctx_execute` 省「新内容」，`compress` 省「历史」，两笔账。

## 4. 大输出：先砍量，再按「谁在管」选通道

`ctx_*` 只解决一件事：让 500 行日志不要变成 500 行上下文。**它不是通用 shell。** 两层分工
（bili 管历史、ctx 管输出）见 §3B。三条执行通道选错的代价不是慢，而是把命令送出了 DSH 的策略范围：

| 通道 | 实际引擎 | 谁在管 | 用在哪 |
|---|---|---|---|
| `ops_bash` | dsh-ops → niubash（`niu.exe`，BASH 5.3.20） | 宿主 sandbox / approvals / 后台 job | **workspace 内一切 shell 活，默认走这里**（§5） |
| `pwsh` | PowerShell 7.6.6 | 同上 | Windows 原生语义：cmdlet、注册表、服务、COM |
| `ctx_execute` | **Git Bash 5.3.15**（`/usr/bin/bash`），自带子进程 | **无**——不受 DSH 权限预设与文件 sandbox 约束 | 只用于「只读计算 + 压缩输出」 |

铁律：**破坏性操作、应当触发审批的操作、workspace 之外的操作，一律不进 `ctx_execute`**，否则
DSH 的策略根本没机会生效。三条通道**不是同一个 shell**（2026-12-12 实测）：`ctx_execute` 里 `jq`
缺失、`rg` 落在 `/c/Tools`，工作目录是 `~/.dsh/profiles/desktop` **不是** workspace（用绝对路径或
先 `cd`）；它的上一层起在 `cmd.exe` 之上，但交给命令的是 **Git Bash 5.3.15**（`$0=/usr/bin/bash`，
`MSYSTEM=MINGW64`），所以下面的路径规则说的是 Git Bash。

**静默改写的准确归属**（2026-12-12 五次对照，别把两件事并成一条）：

| 行为 | niubash（`ops_bash`） | Git Bash（`ctx_execute`） |
|---|---|---|
| 位置操作数 `/etc/passwd` | `…\winuxcmd\etc\passwd` | `D:/Git/etc/passwd` |
| `--flag=value` 的值 | **不改写** | **改写**（`--out=/etc/y`→`--out=D:/Git/etc/y`） |
| `awk '/x/{…}'` 用 **MSYS gawk** | 正常 | 正常 |
| `awk '/x/{…}'` 用 **winuxcmd 原生 `awk.exe`** | 正常 | `/x/`→`X:/` → `syntax error` |

关键区分：**awk 被破坏不是 Git Bash 的问题，而是「MSYS argv 转换」撞上「winuxcmd 原生 exe」的跨工具链
错误。** 唯一触发条件是**在 Git Bash 里 exec 到 winuxcmd 的 `awk.exe`**
（`~/.dsh/dsh-ops/shells/niubash-prepared/<hash>/winuxcmd/usr/bin/awk.exe`），它把 `'/x/{…}'` 当路径
改写。所以判据是**解析到哪个 awk**：2026-12-12 22:22 复测 `ctx_execute` 的 `command -v awk` 就是
`/usr/bin/awk`（`PATH` 首段 `/mingw64/bin:/usr/bin`），默认探针 `awk '/x/{…}'` 连跑三次全 `OK_default`
——之前那次崩是 PATH 里 winuxcmd 排在前面，不是默认行为。三种修法都验证过：改用 `/usr/bin/awk`、
`MSYS2_ARG_CONV_EXCL='*'`（`OK_excl`）、`bash -lc`。niubash 自己的 `awk.exe` 由它直接 exec，不经
MSYS 转换；反过来**在 `ops_bash` 里显式调 Git Bash 的 `bash.exe` 再跑 awk 才会崩**——这就是 §5
「别嵌套」的具体代价之一。`--flag=value` 那行归属无疑（四组对照：`ops_bash` 直跑未改写；`ctx_execute`
与 `ops_bash` 里再套 `bash.exe` 被改写）。同一句命令两边结果可以不同，**不要拿 `ctx_execute` 的输出
当作 `ops_bash` 的事实**。

Trigger——命中任意一条就**先砍量**（`| wc -l`、`| head`、`Select-Object -First N`）；纯只读且输出本身
就是负担时，才交给 `ctx_execute`：结果会打印 >20 行（日志、测试/构建输出、递归列表、生成代码、大
JSON/CSV、抓来的页面）；只需要一个计数/求和/top-N/「X 到底出现没有」；文件大到 `Read` 拒绝整读——用
`file=` 只打印真正需要的切片。

| Need | Use | Not |
|---|---|---|
| count/sum/filter/find in >20 lines，且只读 | `ctx_execute`，只打印答案 | 把原始输出整段倒出来 |
| 同样的统计，但要写文件/要审批/workspace 外 | `ops_bash` 或 `pwsh`（先 `\| wc -l`、`\| head`） | `ctx_execute` |
| 几条命令 + 几个问题一次问完 | `ctx_batch` | 一连串分开的调用 |
| 找回被大结果切掉的片段 | `ctx_search` | 重跑命令 |
| 反复查阅的参考资料 | `ctx_index` 一次，之后 `ctx_search` | 每轮重读文件 |
| 跨轮携带决策/状态 | `ctx_resume` | 从零重推 |
| 证明省了多少 | `ctx_stats` | 相信 README |
| 自检安装 | `ctx_doctor` | 猜为什么工具不在 |
| 删除已索引数据 | `ctx_purge`（破坏性，先问） | — |

- **Print the answer, not the evidence.** 打一行的脚本胜过打 300 行的 grep。输出可能大就设 `intent`：
  匹配段落回来、全文留在本地索引里供 `ctx_search`。语言按任务选：`shell` 管道一行、`python` 解析/算术、
  `javascript`/`typescript` 处理 JSON。
- **Security boundary — 本节存在的理由。** `ctx_execute` 自带子进程，**不在** DSH 权限预设与文件
  sandbox 之内，只接受「只读或幂等、且在 workspace 内」的计算；破坏性/需审批/workspace 外 → `ops_bash`、
  `pwsh` 或 DSH terminal session。`bash` 不是独立挂载的工具，但 `ops_bash` 本身就是 bash（niubash，见 §5）
  ——把「bash 没挂载」读成「只能走 `ctx_execute`」正是绕道的来源。
- **`Read` 拒绝非 UTF-8 字节**（`invalid UTF-8 text` 是错误不是截断，`ctx_execute(file=…)` 同样撞墙）：
  用 `iconv -f GBK -t UTF-8`，或在子进程里 `open(p,'rb').read().decode('utf-8','replace')`。
- **`.asar` 是一个文件不是目录**：`cd` 报 `Not a directory`，`rg -a` 在 NUL 串附近什么也不返回，所以
  「grep 没找到」什么都不能证明。按字节偏移读（`re.finditer` 后 `data[n-450:n+450].replace(b"\x00", b" ")`），
  偏移必须是 int（否则 `int() argument must be a string, a bytes-like object or a number`）。
- 若 `ctx_*` 全缺：MCP server 没起——确认
  `C:\Users\20484\AppData\Roaming\npm\node_modules\context-mode\cli.mjs` 存在，且
  `plugins/context-mode-mcp/cordis.patch.yml` 里的解释器是 Node ≥ 24.15。
- `--agent codex` 是必需而非装饰：没有 agent id 服务器对每次调用都回 `Error: Project source --agent is
  missing.`。DSH 没有自己的 id，故用 `codex` 取其 CLI-agent 语义；hook 那一半从未安装也未被使用——只有
  MCP 工具是活的。

## 5. Shell habits: `ops_bash` first, `pwsh` only for Windows-native

实测 2026-12-12（从 `ops_bash` 内部计时，n=8×3 轮，**报范围不报点值**）。
**`ops_bash` 已经不是 Git Bash**：它的引擎是 dsh-ops 的 niubash（`niu.exe`，BASH 5.3.20，
winuxcmd 工具链），所以下面这条整体结论与 2026-11-20 那版相反：

| 路径 | 每次（三轮区间） |
|---|---|
| `git` **直接**在 `ops_bash` 里跑 | **32–93 ms** |
| 同一条命令再套一层 `bash -lc` | 131–306 ms（≈4–5x） |
| 同一条命令改用 `pwsh -NoProfile -NonInteractive -Command` | 329–550 ms（≈10x） |

区间不是误差，是真实抖动（同一脚本连跑三轮：native `32/65/40`、`bash -lc` `134/131/213`、
pwsh `341/360/329`）。**要引用就报量级和比例，别抄绝对毫秒。**

结论：**不要为了"用 bash"再嵌一层 bash，也不要为了跑 `git`/`node`/`python` 去换 pwsh。**
在 `ops_bash` 里直接写命令就是最快的路径；`pwsh` 只留给真正的 Windows 原生语义
（cmdlet、注册表、服务、COM）。

- **默认 `ops_bash`**：workspace 内的 shell 活（git / node / python / xerj / jadx / jeb /
  管道 / 循环 / heredoc）都在这里直接写。它的 POSIX 语义比 Git Bash 严格更好：
  36/39 探针通过，且**不会**改写 `--flag=value` 的值
  （见 [reports/shell-engine-comparison.md](reports/shell-engine-comparison.md) §2.1–2.2）。
  `awk` 程序文本的差异见 §4 那张表——**那是跨工具链的 exec 差异，不是 shell 差异**，
  别简化成「niubash 的 awk 更好」。
- **niubash 的路径改写比 MSYS 窄，但不是没有**（2026-12-12 实测同一条命令跑两边）：
  `python -c ... /etc/passwd --out=/etc/y --path=/a/b` →
  - `ops_bash`（niubash）：`…\winuxcmd\etc\passwd`、`--out=/etc/y`（**未改写**）、`--path=/a/b`（未改写）
  - `ctx_execute`（Git Bash）：`D:/Git/etc/passwd`、`--out=D:/Git/etc/y`、`--path=A:/b`

  即：**位置操作数两边都被映射到各自的虚拟根**（只是根不同），而**只有 Git Bash 还会改写
  `--flag=value` 里的值**——后者是 `MSYS2_ARG_CONV_EXCL='*'` 存在的原因，niubash 不需要。
  niubash 的 `/usr`、`/etc`、`/opt`、`/var` 是**它自己的**虚拟根（映射到
  `~/.dsh/dsh-ops/shells/niubash-prepared/<hash>/winuxcmd/`），不是 Git 的。要真实盘符
  就用 `/c`、`/d`。
- **`/proc` 两边答案相反，且 `test -e` 会骗你**（2026-12-12 各复测两次）。
  niubash（`ops_bash`）：`ls -d /proc` → `No such file or directory`；
  `cat /proc/self/cmdline` → `niu: line 1: cat: /proc/self/cmdline: No such file or directory`；
  但 `test -e /proc/self/cmdline` 返回**真**——假阳性。Git Bash（`ctx_execute`）里反过来：
  `ls -d /proc` 成功、`wc -l < /proc/self/status` → 17，**而原生 `python` 的
  `os.path.isdir('/proc')` → `False`**——MSYS 的 `/proc` 只对 MSYS 编译的程序可见。
  两处都是同一条规律（虚拟根只对本工具链生效），**别交叉引用结论**。
  判存在性要看 `ls`/`cat`/`stat` 的实际返回值，不要只看 `test -e`（`[ -f ]` 同理）；
  2026-12-05 那版报告写的"不存在"仍然成立。
- **`jq` 在 `ops_bash` 里不在 PATH**（`command -v jq` → 空），`bash -lc` 才把 `D:\jq`
  带进来。`rg` 同理落在 niubash 自己的 `winuxcmd/usr/bin/`。需要它们时用绝对路径或
  `bash -lc`，不要假设 PATH 与 Git Bash 一致。
- **`LC_CTYPE` 仍未设置**（实测 `lc=unset`），所以 `${#中文}` = **6**（按字节）、
  `${v:0:1}` 是乱码。修法见
  [reports/shell-engine-comparison.md](reports/shell-engine-comparison.md) §4 第 3 条：
  在**启动 DSH 的环境**里设 `LC_CTYPE=C.UTF-8`（不是 `LC_ALL=C`），一行即可。
  在那之前，任何 CJK 长度/截断计算都不要用 `${#v}` / `${v:0:n}`，用 python。
- **别在 `ops_bash` 里再套一层 Git Bash**：显式调用 `bash.exe` 会把 Git Bash 那套
  argv 改写（含 `--flag=value` 的值）重新引入，还要多付一次解释器启动（量级见上表）。
  要用就写明是哪一层，别假设两层规则相同。
- **Non-ASCII output needs an explicit encoding.** `cmd` echo round-trips, but native
  Python printing Chinese through a pipe mojibakes — identically under both shells —
  until `PYTHONIOENCODING=utf-8` is set. Route non-ASCII output through that env var or a
  file, never a bare pipe. Any character the GBK code page lacks (e.g. `\u01c6`) is worse
  than mojibake: `UnicodeEncodeError: 'gbk' codec can't encode character` kills the call.
  进程内的等价做法（`ctx_execute` / `python -c` 里都适用）：开头
  `sys.stdout.reconfigure(encoding='utf-8')`，或干脆写文件再读。
- **Exit codes**: `ops_bash` 传播正确（未知命令 127、`false`→1、`sh -c 'exit 42'`→42）；
  `pwsh` 里缺失命令塌缩成 1，所以 pwsh 下的"exit code 1"不能当作程序跑过的证据。
- **Do not compare counts across shells.** Same tree: `find . -name "*.md" -type f` =
  24 369, `find -iname` = 24 370, `Get-ChildItem -Recurse -File -Filter *.md` = 24 380 —
  case sensitivity, symlink/reparse entries, directories. Align the predicate first.
- **No policy dividend:** 工作区 guard 的 `SHELL_TOOLS` 只登记了 `['bash', 'pwsh']`
  （[v3/out/plugin/index.js:129](v3/out/plugin/index.js#L129)），**不包含 `ops_bash`**，
  但这不代表 `ops_bash` 没有策略——它的 sandbox / approvals / job 管控在 dsh-ops 驱动层
  自己实现（`ops/bash` 的返回里带 `[cwd: resolvedFrom=…]`、`effectState`、`retry` 就是
  那一层）。换了引擎，换的只是 shell 实现，不是审批链。真正的越界风险在 `ctx_execute`（§4）。
- **旧基准脚本已不可用**：`reports/shell-interop-bench.ps1`、
  `reports/shell-compat-probe.sh`、`reports/shell-quality-probe.sh` 现在全是
  **`.WNCRY` 加密样本**（WannaCry 分析残留），`pwsh -File reports/shell-interop-bench.ps1`
  会直接报文件不存在。要重测就照 [reports/shell-engine-comparison.md](reports/shell-engine-comparison.md)
  的探针方法重写，不要引用不存在的路径。
