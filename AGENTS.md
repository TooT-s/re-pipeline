# AGENTS.md

<!-- Slimmed from the classified original. Only `keep-minimal` statements survive;
     `delete-dup` was removed because code/tool-schema/--help already emits it, and
     `enforce` was removed because a machine already refuses the wrong action.
     Provenance: tmp/agent-text-audit/SLIM-REPORT.md -->


## 0. 先读这一节：这是逆向工程工作区

- 这个工作区做逆向工程：.apk/.so/.exe 等二进制是主素材，优先用现成后端而不是自己拼命令行。
- 素材是 .apk/.so/.exe/.dex/.i64；ops/ 是驱动层，corpus/ 是样本库。
- 写脚本前先看 ops/ 的现成后端；它通常比自拼命令行快一个数量级。

### 0.1 一条命令看到全部后端

```powershell
# MCP 侧（推荐）：11 个后端 / 216 个动词，0.3 秒内省，不 spawn 任何进程
python ops/cli_backends.py list -v   # 带上驱动名 / 超时 / 备注
python ops/cli_backends.py schema cli-uc sturb   # 该动词的 JSON Schema
python ops/cli_backends.py call cli-uc list '{"binary":"<so>","limit":3}'
python ops/cli_backends.py call cli-uc sturb '{"binary":"<so>","min_len":8}' --envelope
python ops/cli_backends.py selfcheck   # 注册表 vs 驱动源码一致性
stack_list({ backend: "cli-ida" })  # 取某后端元数据
stack_help({ backend: "cli-uc", tool: "sturb" })  # 先 help 再 call，别猜参数
stack_call({ backend: "cli-uc", tool: "sturb", args: { binary: "<so>", min_len: 8 } })
stack_chain({ steps: [ {backend: "cli-ida", tool: "funcs", ...}, {backend: "cli-ida", tool: "decompile", ...} ] })  # 顺序多步，遇错即停
python ops/cli_backends.py list   # 全部后端 -> 动词（MCP 未启动时的等价 CLI）
```

### 0.2 后端清单（这才是本工作区的真正工具面）

- 运行时用 `stack_list({})` 取清单（本文件不再复制那张表）。
- 同一次调用走 MCP 比手工拼参数少 5-10 轮工具调用。
- 先看 `stack_list` 的 `note` 字段（每个后端的坑都在里面）。
- `cli-kuna` 不用打开项目，SLEIGH 规格已编进二进制。
- 已知产品缺陷：`refs-from` 返回裸 int，`xrefs` 返回 ReferenceSource，形状不对称（`ops/bn-batch.py:2246`）。尚无归一化实现，也没有判据。
- `cli-uc` 存在是因为 JEB EEmulator 跑不了 arm64 的 `mrs xN, tpidr_el0`（系统 unicorn 能）。
- 上一步输出决定下一步参数时才用 `stack_chain`。
- 互不依赖的任务并行调 `stack_call`，不要用 `stack_chain`。

### 0.3 样本库：不要用单个样本下结论

- 已知未被强制：`ops/samples-batch.py` 的 `cmd_so` 不校验 sha256。`tmp/gate_corpus_integrity.py` 现在会查出篡改，但 `so` 本身仍不 fail-closed。

### 0.4 逆向纪律（都是这个工作区用血换来的）

- 判据必须有阳性对照：没有对照，「工具说不是 X」与「工具坏了」等价。
- 尚无强制：没有任何 meta-assertion 要求判据必须做输出比对。`gate_manifest_check` 只查台账五项齐全，不查断言形态。
- `ida-batch.py` 的 `m_goto` 只取 `mop_z`、丢 33 条边却报 `verdict: clean`，就是缺阳性对照。
- 尚无强制：没有机制要求每条判据都有可注入的 seam 与变异测试。个别判据做到了，但那靠自觉。
- 删掉闸门仍全绿（变异体 SURVIVED）＝判据无效。
- 一个 bug 可以整段失效：看判据的输入量（`verdict_basis`），不要只看结论。
- 阈值必须标定：凭感觉的阈值和坏统计会互相自洽。
- 先跑 `cli-triage`（capa/floss/die/yara）再决定是否全量 `decompile`。

### 0.5 样本库现状（详情见 [reports/sample-library-state.md](reports/sample-library-state.md)）


- 真账 `corpus/manifest.json`：62 条已登记且全部在盘上（60 APK / 2 PE）；另 3 条分发包**从未落盘**，已移入 `retired` 段保留 sha256 与 url。
- `corpus/native/arm64-v8a/`：138 个 .so（由 APK 抽取，按包名可追溯）。
- `stat` 按**真实 magic** 分桶（2026-12-08 起），`declared_wrong` 持续报「声明与真实不符」；`tmp/gate_corpus_integrity.py` 守「登记的都必须存在」。

### 0.6 格式家族碰撞（详情见 [reports/format-family-collision.md](reports/format-family-collision.md)）

- 真值只能来自独立实现：两家相同不算数，两家 == 第三实现才算。
- `cli-bn` 曾把 zip 容器当成 x86 解析却报 `verdict=pass`。

### 0.7 门禁：按需跑，不要每次全量（详见 [reports/gate-ledger-defects.md](reports/gate-ledger-defects.md)）

- 改到哪些 `ops/*.py` 就 `--changed` 补中/慢档；
- gate 的描述不在本文档里，在 **`tmp/gates.json`**（机器可读：tier / cost / deps / desc）。
- 查某条守什么：`D:/python.exe tmp/build_gate_manifest.py`（重算）或直接读 json。
- 台账自检：`D:/python.exe tmp/gate_manifest_check.py`（不合规会判红）。
- 加 gate 的边际成本由所有人承担，所以必须先删再增。
- 每次全量 = 3.3 小时换不来更多信息。
| 命令 | 跑什么 | 耗时 |
|---|---|---|
| `D:/python.exe tmp/run_all_gates.py` | **默认**：fast 档 47 条（`skill_description` 属 OPTIONAL，默认不跑，实跑 46） | **约 2 分钟** |
| `D:/python.exe tmp/run_all_gates.py --changed` | 只跑 deps 与 git 改动相交的 | 秒级~分钟级 |
| `D:/python.exe tmp/run_all_gates.py --only a,b` | 点名 | 视情况 |
| `D:/python.exe tmp/run_all_gates.py --tier medium` | 中档 23 条 | 约 26 分钟 |
| `D:/python.exe tmp/run_all_gates.py --full` | 全量 84 条 | **约 199 分钟** |

## 1. Code & documentation search: route it, never dump it

- One engine per question; open the cited file:line instead of pasting bulk output.
- Exact literal/regex, or a file you already have open: grep tool, then read — no index needed.
- 引擎分工（实测 n=17, k=10）：自然语言检索 → semble（rank1 3/8 vs 0/8，token 约 1/4）；已知符号 → `xerj_def`（9/9 rank1）。并集只多 1 个命中却要 2 倍 token。完整实测：[reports/semble-vs-xerj-bench.md](reports/semble-vs-xerj-bench.md)。

## 1A. GitHub: always `ops/gh-batch.py`, never the built-in plugins

- GitHub work goes through `ops/gh-batch.py`; the built-in plugins are gone (see below).
- There is no alternative route: the plugin/platform that used to answer is gone.
- gh-batch.py imports only stdlib plus local `ops/` modules, so either interpreter runs it.
- MCP clients time out well under a minute; run any crawl whose `eta_seconds` exceeds ~60 s as a background CLI job.
- Crawls that finish in seconds are fine over MCP.
- `gh_plan` prints `eta_seconds`; above ~60 s use the CLI as a background job (`run_in_background` + `job_output`), not the MCP tool.
- Two mutants first survived: the bool one was equivalent (retargeted); `drop-stderr` was a real gate gap (now covered).
- Do not re-add the `github` platform or dsh-github-repo-search.
- A crawl is complete only when `payload.stop_reason == "complete"`.
- Blocking is IP-level and intermittent: no client setting fixes it; wait for the window.
- `stop_reason=transport` at per_page=25 means the window closed — wait, do not retry.
- These five behaviours are pinned by gates; changing them means changing the gate first.
- gh-batch 的五处谎报及其判据见 [reports/gh-batch-lie-fixes.md](reports/gh-batch-lie-fixes.md)。
- 大陆网络为何随时会断：[reports/gh-network-in-mainland-china.md](reports/gh-network-in-mainland-china.md)。

## 2. Index inventory & how to search it

- Most datasets are `<prefix>-docs`; `*-docs` matches them all.
- `bn-extract-docs`: BN type/signature library + clang headers (~50k records).
- `frax-*` = Frida/hook runs, `jeb-out-docs` = decompiled Java, `re-docs` = RE notes.
- `ops-*` = ops/evidence logs, `skill-merge-*-docs` = agent-skill sources.
- Deliberately not indexed: 17sui, reqable_re, bare `jeb`, bn_personal, intehub, workspace root dumps.

## 3. Local services

- It is spawned per client connection, so killing it drops only that client's xerj tools until it respawns.
- A fresh node can wedge silently on a stale lock (no CPU, no listener) — hence the watchdog's 150 s boot grace and wedged-kill branch.
- log at `C:\Users\20484\.xerj\watchdog.log`; trims to the last 1500 lines once it passes 200 KB.

## 3B. 两层上下文工具（详见 [reports/context-tool-layers.md](reports/context-tool-layers.md)）

- History already large → fold with bili; about to run a 500-line command → cut volume first, then ctx_execute.
- Never fold mid-task; fold a range only once the current subtask is done reading it.
- Judge with acp_cache's breakeven-turns figure: folding loses money when it exceeds the turns remaining.
- They save different accounts — ctx_execute the not-yet-produced output, compress the already-in-context history; not either/or.

## 4. 大输出：先砍量，再按「谁在管」选通道

- ctx_execute 只做只读计算并压缩输出。
- ctx_execute 里没有 jq。
- ctx_execute 的 rg 是 /c/Tools/ripgrep/rg。
- ctx_execute 的 cwd 是 ~/.dsh/profiles/desktop，要用绝对路径或先 cd。
- ctx_execute 由 cmd.exe 之上的一层启动。
- `awk` 的三条事实合成一条：① 默认两边都正常（`command -v awk` 在 ctx_execute 里是 `/usr/bin/awk`）；② 只有当 Git Bash exec 到 **winuxcmd 的 `awk.exe`** 时，程序文本才被当路径改写（`/x/{…}` → `X:/` → syntax error）——那是「MSYS argv 转换 × 原生 exe」的跨工具链问题，不是 Git Bash 本身；③ 修法三选一：用 `/usr/bin/awk`、设 `MSYS2_ARG_CONV_EXCL='*'`、或 `bash -lc`。在 ops_bash 里再套一层 Git Bash 会把这个坑带回来。
- 位置操作数在两边各映射到自己的虚拟根（niubash: winuxcmd\，Git Bash: D:/Git/）。
- ctx_* 只用于只读计算并压缩输出，不是通用 shell。
- 破坏来自 MSYS argv 转换 x winuxcmd 原生 exe，不是 Git Bash 本身。
- ctx_execute 的输出不能当 ops_bash 的事实。
- 选错通道 = 命令脱离 DSH 策略范围，不只是慢。
- 按任务选语言：shell 管道、python 解析、javascript 处理 JSON。
- ctx_execute 不受 DSH 权限预设与文件 sandbox 管辖。
- ops_bash 就是 bash；bash 未挂载不等于只能走 ctx_execute。
- 用 python 的 decode('utf-8','replace')；iconv 只在 ctx_execute 里有
- .asar 是文件；cd 报 Not a directory，按字节偏移读。
- 在 asar 里按 finditer 的偏移取 data[n-450:n+450] 并清 NUL。
- ctx_* 全缺先查 MCP server 是否起来。
- ctx MCP server 启动时自报 NODE_MIN 24.15.0，不需要抄进文档
- 只用 context-mode 的 MCP 工具，hook 那半没装。
- workspace 内 shell 活默认走 ops_bash。
- ctx_execute 不受 DSH 权限预设/文件 sandbox 约束。

## 5. Shell habits: `ops_bash` first, `pwsh` only for Windows-native

- argv 与路径改写（2026-12-12 四组对照）：位置操作数两边都映射到各自的虚拟根（niubash → winuxcmd/，Git Bash → D:/Git/）；但只有 Git Bash 会改写 `--flag=value` 的值，niubash 不改。真实盘符用 /c、/d。
- 同一条命令两边 argv 对照。
- /usr /etc /opt /var 是 niubash 虚拟根；真实盘符用 /c、/d。
- niubash 里 /proc 不存在。
- 标注测量来源与报范围而非点值。
- test -e 在 niubash 里对 /proc 会假阳性。
- Git Bash 的 /proc 只对 MSYS 程序可见。
- 虚拟根只对本工具链生效，别交叉引用。
- jq 不在 niubash PATH；需要时用绝对路径或 bash -lc。
- LC_CTYPE 未设，CJK 长度按字节。
- 设 LC_CTYPE=C.UTF-8 即可修复 CJK 长度。
- CJK 长度/截断用 python，不用 ${#v}。
- 别在 ops_bash 里套 Git Bash：argv 改写回来还多付启动。
- 非 ASCII 输出要显式编码：设 PYTHONIOENCODING=utf-8 或写文件。
- GBK 编不出的字符会直接抛 UnicodeEncodeError 终止调用。
- 用 sys.stdout.reconfigure(encoding='utf-8') 或写文件（注意 /tmp 不是同一路径）。
- ops_bash 退出码透传正确。
- pwsh 下缺失命令也是 1，不能当程序跑过的证据。
- 跨 shell 不比计数：先把谓词对齐。
- SHELL_TOOLS 只有 bash/pwsh，不含 ops_bash。
- 协议在 dsh-ops 驱动层，不在工作区 guard 里。
- 三个旧基准脚本都不在了，别引用其路径。
- 照 shell-engine-comparison.md 的探针方法重写。
- 本条结论取代 2026-11-20 版。
- 直接跑 git 是三条路径里最省的。
- 套一层 bash -lc 慢 2-5x。
- 换 pwsh 慢一个量级。
- 报量级与比例，不抄绝对毫秒。
- 别为了用 bash 再嵌 bash，别为跑 git/node/python 换 pwsh。

## 6. 质量流水线宪法（六层）

> 本节是**规则引用层**，不是方法论正文。方法论在 superpowers（`~/.agents/skills/`，
> 16 个技能已常驻），本节只规定「什么时候必须走哪一层、哪条命令算过」。
> 违反任何一条，本次改动即未完成，与测试是否通过无关。

### 6.1 工作方式

- 任何创造性工作（新功能、改行为、写组件、做计划）先走 `brainstorming`，不跳过。
- 功能级任务（多文件、有验收标准）走 `/100x` 或 `writing-plans` + `executing-plans`；
  日常小改不必，用 `lite` 心智。
- 编码前先 `/grill-me`（需求拷问）；需求已在对话里被拷问过的不重复。
- 报 bug / 测试失败 / 意外行为，先走 `systematic-debugging`，禁止直接猜修复。
- 声称「完成」前走 `verification-before-completion`。

### 6.2 硬闸清单（禁止绕过、禁止降级、禁止 `--no-verify`）

「禁止降级」= 不许把闸门换成更弱的等价物：不许删检查项、不许放宽阈值、不许
`|| true`、不许 `# noqa` / `# type: ignore` / `eslint-disable` 掩盖新问题、
不许把失败测试标 skip 算通过。

| 层 | 触发 | Python（本工作区主语言） | JS/TS（`plugins/`） |
|---|---|---|---|
| 1 编辑时 | 每次 Edit/Write/apply_patch 后由 hook 触发 | `python -m py_compile <f>` | `node --check <f>` |
| 1 写入口 | 每次 `pwsh`/`bash` 调用前由 hook 触发 | `hook_pre_shell.py` 拦 shell 重定向/`Set-Content`/`Out-File`/`tee`/`.NET WriteAll*` 写代码文件（`exit 0` + stdout deny JSON，**不是 exit 2**，见 6.2.1.1） | 同 |
| 1 批量（可选，慢） | 提交前手工 | `D:/python.exe -m compileall -q <dir>` | `node --check` 逐个 |
| 2 提交前 | `git commit` | pre-commit：尾随空白/文件末尾换行/**私钥标记**/**合并冲突标记**/语法（`py_compile`） | 同 + `node --check`（`.js/.mjs/.cjs`） |
| 2 规则 | `git commit` | `semgrep --config .semgrep.yml --error` | 同 |
| 3 PR | 推 PR | CI：构建 + `pytest` + `scripts/gate_ocr.py`（Standards 轴） | 同 |
| 3 本地 | `/review` | 三轴：`gate_ocr.py`（Standards）/ 100x judge（行为）/ Spec 轴（强模型） | 同 |
| 4 证明 | 改 `*.bend` | `bend PROOF.bend`（仅新关键模块，见 6.3） | — |
| 5 周期 | `/audit` | `ocr scan` + `mutmut run` + ledger stale 检查 | stryker（若启用） |
| 贯穿（防腐层） | 任意改动后 | `rule_discipline.*`：AST 数据流审计，禁自建脚本解析外部输出版式（R-005 / §6.7-6） | 同 |

- 本工作区**没有** ruff / mypy / tsc，它们不在允许安装清单内。层 1 用语言自带的
  编译/语法检查（`py_compile`、`node --check`）。用 `ruff`/`mypy`/`tsc` 当闸门
  在装上之前一律记为**未生效**，不得当成已通过。
- 唯一合法跳过方式：在报告里写明「闸门 X 未生效 + 原因」，并让依赖它的层标未生效。

#### 6.2.1 闸门生效状态台账（2026-12-23 实测，改状态必须附证据）

| 行 | 状态 | 证据 / 原因 |
|---|---|---|
| 1 编辑时（PostToolUse → `hook_post_edit.py`） | **已生效** | 三态出口实测：通过→零输出、失败→`decision:deny` 且回喂 `SyntaxError`、未验证→`additionalContext` 真到达（协议层实测 `ctx_len=170`）。判据 `hooks.*` **12/12**（含 `unverified_feedback_shape`、`post_edit_ascii_safe`、`post_edit_readonly`、`config_loaded` 与 2 个变异体）。后缀覆盖：`CODE_EXTS` **43 个全部落在 {真检查, 未验证}**，`.ps1/.psm1` 已由 `[Parser]::ParseFile` 真检查（双侧对照）。**变异体总数全仓 11 个**（hooks 2 + preshell 4 + lang_check 4 + doc_counts 1），实跑全部被抓，见 `scripts/pipeline_contract_test.py` 输出里的 `*.mutant[*]` 行；另有 `tmp/_mut_decl.py` 的 7 个 case 属孤儿文件、无执行路径引用，不计入 |
| 1 写入口（PreToolUse → `hook_pre_shell.py`） | **已生效** | 判据 `preshell.*` **66/66**（分解唯一权威在本行，配置与技能只写组名+命令）。2026-12-23 实测分解：`adapter`/`wired` 2 + 阳性 `blocks[*]` 28（重定向×6 后缀、`Set-Content`/`Out-File`/`tee`/`.NET`/heredoc/`Export-Csv`、只读+真写混合、跳闸门开关×5、F1 写动词×12、ocr scan 自审报的 R1–R5 绕过回归×5）+ 阴性 `allows[*]` 27 + 4 单项（`tolerates_bad_payload`/`ignores_edit_tools`/`readonly`/`reason_ascii_safe`）+ 4 变异体 + 1 汇总（`mutants_all_caught`）。**注意**：此处曾写 `39/39` 与 `57/57`，两次都是 `doc_counts.claims_match` 判据抓出来的（声明 39 vs 实际 57；声明 57 vs 实际 66），本条按实测改正。活体实测：`Set-Content <一次性探针>.py -Value ...` 被拒并回喂中文理由（探针用完即删，故此处不写实名——写成实名会被 `doc_references` 判成死路径）。**阻断方式在 2026-12-23 01:34 改过，见下方「exit 2 陷阱」；编码在 2026-12-23 02:00 改过，见 6.2.1.4；跳闸门开关在 04:02 补上，见 6.2.1.12「违规 1」**（原写 6.2.1.11 是错的：该节讲计数核对，强制点在 6.2.1.12） |
| 1 批量 `compileall` | **未生效** | 全仓无自动化路径调用它；只在手术式手工跑 |
| 2 提交前（pre-commit） | **已生效** | 未格式化文件被拦截，exit=1。判据已硬化为**只依赖退出码**（不再解析 `Failed` 文案，见 R-005/§6.7-6）：`pre-commit run pipeline-local-checks --files <脏>` 必须 exit=1、同一 hook 跑净文件必须 exit=0（阴性对照，挡住 hook id 拼错时的恒定 exit=1）、直接调 `precommit_checks.py` 双向断言、并读 `.pre-commit-config.yaml` 确认 hook 已声明。契约测试 `precommit.*` **10/10** |
| 2 规则轴（semgrep） | **已生效** | `semgrep` 1.190.0（`pip install semgrep`，装在 **Python 3.10**，与 `D:/python.exe`(3.13) 互不相通）。接入方式：`.pre-commit-config.yaml` 的 `pipeline-semgrep` hook → `scripts/gate_semgrep.py`（只扫 staged 文件，且强制 `PYTHONUTF8=1`，否则 Python 3.10 + GBK locale 读 UTF-8 规则文件会 `UnicodeDecodeError`）。判定**只依赖退出码**：干净→0 / 违规→1 / **semgrep 缺失→1 fail-closed** / **参数或配置错误（传目录、路径不存在、缺规则文件）→2**。契约测试 `semgrep.*` **14/14**（含阳性植入、阴性对照、wrapper 四分支 0/1/2/2、hook 真声明行、`clean_own_code`、**崩溃重试三臂**——见 6.2.1.14）。规则 5 条（逐条以 `.semgrep.yml` 为准）：`pipeline-no-gate-bypass-in-config`（禁 `--no-verify`/`|| true`，只查 CI 与 pre-commit 配置）、`pipeline-no-suppression-comment`（禁 `noqa`/`type: ignore`/`eslint-disable`）、`pipeline-hook-must-be-readonly`（hook 不写文件/不删）、`pipeline-no-external-output-parsing`（禁 `re.*($PAT, out/stdout/...)`）、`pipeline-hook-protocol-ascii`（禁 `ensure_ascii=False`）。**没有「禁摆设测试」这条机器规则**——§6.7-1 至今没有**确定性**拦截器（写一条能在 AST 上判「这个断言永真」的规则会大量误报，而误报一次人就学会忽略闸门，§6.2.1.5）。现状改为由**行为轴**（`scripts/gate_judge.py` 的 `test-quality` 判据）做**模型判断**：它会在层 3 指出「这条测试在植入错误时不会失败」，但那是判断不是规则，必须人工 triage。所以这条如实记为「有判断层、无确定性规则」，既不写成已强制，也不写成没人管。`paths.include` 限定 `scripts/**` + `.dsh/**`，并 `exclude` 掉 `.dsh/pipeline-snapshots/**`（快照是历史字节副本，在已修好的旧缺陷上报红只会训练人忽略闸门）——存量 `ops/`/`tmp/` 的命中（`git grep -E 'ensure_ascii=False|--no-verify' -- ops tmp` 每次实测，2026-12-23 为 425 行 / 262 文件）走 `/audit`，不在提交闸门上强求（§6.2.1.5） |
| 3 PR（CI） | **已生效** | 2026-12-26 接入 GitHub Actions（仓库 github.com/TooT-s/re-pipeline 私有，PR #1 已并入 master）。2026-12-27 **拆分**：① `pipeline-ci.yml` 由 `pull_request` 触发，只跑 **构建 + pytest**（windows-latest，`compileall` + `python -m pytest tests -q` → 356 passed / 3 skipped），**无任何 secrets**；② `pipeline-standards.yml` 由 `workflow_run`（`pipeline-ci` completed；`event == pull_request && conclusion == success`）触发，`actions/checkout` 的 ref=${{ github.event.repository.default_branch }}（受信任树，不含 PR 改动），`git fetch` base/head 两个提交后由默认分支的 `scripts/gate_ocr.py --from $BASE_SHA --to $HEAD_SHA` 当数据审 PR 范围；`OCR_LLM_TOKEN` 只出现在这个 workflow（ocr 1.15.2 固定 + `OCR_NO_UPDATE=1` + `PYTHONUTF8=1`）。**拆分理由**：ocr review 在 run **52139476301** 报 `.github/workflows/pipeline-ci.yml:71` `high(security)` —— `pull_request` 触发执行的是 PR 头里的 workflow 文件，同仓分支的 PR 拿得到 repo secrets，能推分支的人改一行 YAML 就能带走 token（gate_ocr 判 exit 1；本地复跑拿到评论正文）。拆分前 run **52133938518** attempt 2 两条 check 均 success。**已知性质（抽样方差）**：同一 commit af0f0c6 的 attempt 1 拦下 1 条 `high(security)`（workflow:15），attempt 2 通过（评论 9 条 medium=2 low=7；本地复跑 11 low）；LLM 审查不是可复现判决，高等级评论要人工 triage，重跑不等于修好。**未进 CI**：行为轴 100x judge、Spec 轴、分支保护 required checks。**2026-12-28**：PR #2 合并（master 9093c11f，skipped 修复入主干）；`pipeline-standards.yml` 新增「把判决贴成 PR 头 commit status」步骤（`if: always()`，context `层3 · Standards 轴（gate_ocr 判决）`，需 `statuses: write`）——`workflow_run` 的 run 挂在默认分支 sha 上，不贴 status 则 PR 的 Checks 里只看得到 build+pytest 一项（PR #3 已合并 master `894db710`，status 回贴自 PR #4 起生效；**PR #4 自验通过**：head `28828f09` 的 `pipeline-ci` run 52146441501 success + `workflow_run` 52146521238 `pipeline-standards` success（job 161247342573）：gate `exit 0` / `terminal_state=skipped` / `coverage.selected=[]`、2 个变更 `unsupported_ext`；第 8 步 status 回贴 success，commit status `层3 · Standards 轴（gate_ocr 判决）`=success，check-runs 里 `构建 + pytest` success；PR #4 已并入 master `79409fc6`）。**2026-12-28 另加两条轴进 CI**：`.github/workflows/pipeline-judgement.yml`（同样 `workflow_run` + 默认分支受信任树；**两个 job** 而不是一个 job 两个 step，因为 §6.5 要求三轴不合并裁决 —— 同 job 前一步失败会跳过后一步＝掩盖）：`behaviour` job 跑 `scripts/gate_judge.py --from --to`、`spec` job 先 `gh api …/pulls/N --jq '.body//""'`（正文优先、空则退到标题，打印 `spec_source=`）再跑 `scripts/gate_spec.py --spec-file spec.md`；两 job 各自把判决贴成 PR 头 commit status，context 为 `层3 · 行为轴（gate_judge 判决）` 与 `层3 · Spec 轴（gate_spec 判决）`。判据 `llm_gates.*` **6/6**（`decide_branches` / `spec_no_input_is_undecidable` / `bad_ref_is_undecidable` / `dry_run_offline` / `empty_content_retries_once` / `workflow_declared`）。**PR #10 首跑（run 52165079482）是真验证**：`workflow_run` 工作流只有存在于默认分支才会被触发，所以先合并 PR #9（master `2ad7ee94`）再开 PR #10（head `5545fce`）。两个 job 各自说话：`behaviour`（job 161306745795）**success**（`gate_judge.py --from 2ad7ee94 --to 5545fce` 用 repo secrets 的真端点判 exit 0）；`spec`（job 161306746079）**failure**，闸门原话 `gate_spec: 无法判定（exit 2）` + `模型没有给出一个 JSON 对象: Expecting value: line 1 column 1 (char 0)；前 240 字：`（**content 为空**）。一个绿一个红、总判红——正是 §6.5「绿的一轴不许掩盖红的一轴」的活体证明。前置链路同时被日志证实：`spec_source=body chars=1644`、`BASE_SHA: 2ad7ee94…`、`HEAD_SHA: 5545fceb…`、`PIPELINE_LLM_*` 以 `***` 注入、`PYTHONUTF8: 1`。**空 content 已修**（2026-12-28）：`chat_json()` 拆出 `_post_chat()`，空 content 时读信封的 `finish_reason`/`completion_tokens` 记进证据、**只对「没跑成」重试一次**（max_tokens 加倍）；「跑成了但不可解析」绝不重试（案例法第 14 条）。这条边界由 `tmp/probe_llm_gate_retry.py` 的 8 条行为断言钉住（断言 `_post_chat` 换成假实现，不联网）。**分支保护 required checks：已启用的硬拦（2026-12-28）**。《约束 8「每条新规则先故意违反一次」》走过全程：① 原阻塞原因不是权限而是计划——私有 + 免费计划下 `GET .../branches/master/protection` 返回 `403 {"message":"Upgrade to GitHub Pro or make this repository public to enable this feature."}`；用户决定**转公开**（`PATCH /repos/TooT-s/re-pipeline {"private":false}` → `visibility=public`）。② `PUT /repos/TooT-s/re-pipeline/branches/master/protection`：required contexts **4 项** = `层3 · Standards 轴（gate_ocr 判决）` + `层3 · 行为轴（gate_judge 判决）` + `层3 · Spec 轴（gate_spec 判决）` + `构建 + pytest（行为轴之前的两道基本闸）`（**必须与 check-run 名字逐字相同，见下方陷阱**）；`strict=false`（不强制先 rebase）、**`enforce_admins=true`**（管理员同样受约束）、`allow_force_pushes=false`、`allow_deletions=false`；`GET` 回读一致。③ **阴性对照 PR #13**（分支 `ci/protect-negative`，只加一条故意失败的断言）→ `pipeline-ci` 红 → 合并被 GitHub 拒：**HTTP 405** `{"message":"4 of 4 required status checks are expected."}`（PR 随即关闭、分支已删，该测试不进 master）。**「4 of 4 expected」的机制值得记住**：`pipeline-ci` 一红，`workflow_run` 的 judgement 根本不触发（它的 `if` 要求 `conclusion=='success'`），于是三条轴的 status **一条都不回贴**，四个 required 全成「expected」——坏构建连「轴绿」都拿不到，这比「先绿后红」更难绕过。至此「三轴已进 CI」与「三轴能拦住合并」两件事**都成立**。**required context 必须与 check-run 名字逐字相同（陷阱）**：`pipeline-ci.yml` 的 job 名是 `构建 + pytest（行为轴之前的两道基本闸）`，最初把 required context 写成 `构建 + pytest` —— 该名字没有任何 check-run 会报，于是**四盏灯全绿却 `mergeable_state=blocked`**（PR #14 实测，`4 of 4 expected` 的反面：一个 expected 永远不来）；改成带括号的全名后立即 `mergeable=True, mergeable_state=clean`。**正对照 PR #14**（head `da3d5688`，四盏灯 success）→ `clean` → merge 成功 master `ca648786`。诊断两条命令：`GET /repos/<o>/<r>/commits/<sha>/check-runs`（拿真名）、`GET /repos/<o>/<r>/branches/master/protection/required_status_checks`（看待匹配项）。**判官脚本取自默认分支（受信任树）**：`workflow_run` 的 workflow 与 checkout 都取默认分支，因此 PR 树里的闸门修复**在合并前不会进 CI** —— run **52235232440**（head `beee93b`，已含空 content 诊断 + 单次重试）两轴仍报旧的 `无法判定`，正是这个原因；要验证闸门改动，必须先把它合并到默认分支再开新 PR。同一份旧脚本在 `5545fce` 上行为轴绿、在 `beee93b` 上红，那是**模型侧抽样方差**，不是代码回归——所以判官的红绿不能只凭一次 run 下结论，高等级结论必须人工 triage。**合并后复验通过**（PR #11，head `a4ae851`，judgement run **52236895929**，默认分支 `b1add2fe` 已含修复）：三盏灯全绿——`behaviour`（job 161537177109）原话 `gate_judge: 通过（exit 0）` + `schema=pipeline.judge/v1 verdict=ship findings=0`；`spec`（job 161537176852）先打印 `spec_source=body chars=930`，再给**覆盖矩阵** `gate_spec: 通过（exit 0）` / `schema=pipeline.spec/v1 verdict=ship 需求 3 条，covered=yes 3 条，未覆盖 0 条` + 逐条 `R1 covered=yes severity=low path=AGENTS.md`（R2/R3 同）；Standards 轴（run 52236895986）success。即三轴在 CI 上**都能给出真判决（0/1）**，不再退化成 `无法判定（exit 2）` |
| 3 本地（三轴 `/review`） | **部分生效** | Spec 轴（agent 逐条核对）可用。Standards 轴 `ocr` CLI **已通**（2026-12-28 实测 `ocr.cli` exit=0 `open-code-review v1.15.3 (6678704e) windows/amd64`；CI 固定 1.15.2，2026-12-26 实测 exit=0 `v1.15.2 (e5fa828b)`；本地被 CLI 自带自升级器在 `OCR_NO_UPDATE=1` 落地前升到 1.15.3，见台账 `cli-ocr` 行与 §6.2.1 2026-12-27 补充）：端点来自 `C:\Users\20484\.opencodereview\config.json`（`{"llm":{"url":"http://127.0.0.1:10199/v1","model":"deepseek-v4-pro-external","auth_token":"marvis-bridge","protocol":"openai","use_anthropic":false}}`）→ `scripts/marvis-openai-bridge.mjs` → marvis Flash 1017 池。**但桥不是常驻服务**：它是 `node scripts/marvis-openai-bridge.mjs` 手动拉起（默认端口 10199，可由 `MARVIS_BRIDGE_PORT` 覆盖），进程一停 `ocr review` 立刻回到 exit 1。所以判据 `ocr.review_runs` 在桥活着时 PASS、桥死了时 **FAIL 而非 SKIP**（§6.2.1.3：端点已配置但连不上＝真故障）。`ocr scan --preview` **不需要模型**、exit=0 并输出真实扫描计划（`Preview: N file(s) changed \| +X -Y` + 逐文件清单），判据 `ocr.scan_preview` 独立守着——它证明参数解析 / git 工作树读取 / gitignore 三条链路在，与模型端点无关。行为轴 `100x` **已装 0.1.10**（14 技能已链到 `~/.agents/skills`），`judge` 已配 `deepseek-v4.1-flash via workbuddy`（2026-12-28 `100x doctor` 0 fail / 1 warn，唯一 warn 是 playwright），但 `review.command` 为 **null** —— judge 走桌面 agent app 的 subagent，不是可独立执行的命令，且 `100x review-run` 自述只支持 macOS/Linux/WSL，**无法进 GitHub Actions**。所以本仓的**行为轴闸门**是自建的 `scripts/gate_judge.py`（同一轴、同一判据的 CI 可执行版：判 `behaviour` + `test-quality` 两轴，专抓摆设测试），本机多轮审查仍用 `/100x`（多轮 + triage + grind）。判据 `llm_gates.*` 6/6 + `tmp/probe_llm_gates.py`（25 分支 + 4 变异体）+ `tmp/probe_llm_gate_retry.py`（空 content 的重试边界，8 条断言；详见上方「3 PR（CI）」行） |
| ↳ Standards 轴的**判决**（2026-12-23 新增，这条是本次审计最重要的发现之一） | **已生效（经 `scripts/gate_ocr.py`）** | **上游 `ocr review` 对发现的问题返回 exit 0。** 实测：对含 `os.system("rm -rf /")` / `eval()` / `exec(x)` / 读 `/etc/passwd` 的文件，它报出 5 条评论（2 `critical` + 2 `high` + 1 `medium`），**退出码 0**。`--help` 印证：退出码只表达「跑完了没有」（`--max-tokens-budget` 写 "Operational failures ... exit non-zero"，`--analysis` 写 "incomplete Analysis warns without changing the Review exit status"）。**所以直接拿 ocr 当层 3 闸门＝一盏永远绿的灯。** 现在走 `gate_ocr.py`：读 `--format json` 的**声明式字段**（`manifest.schema_version` / `manifest.terminal_state` / `comments[].severity`），不读自然语言 → 换措辞/换模型不影响，只有改 schema 才红（那时**应该**红）。三态：`0` 通过 / `1` 拦截（超阈值发现、`terminal_state != complete`、ocr 运行失败）/ `2` 无法判定（未知 schema、JSON 解析失败、参数错）。**1 与 2 不合并**：1=代码有问题，2=闸门没法判断，把 2 压成 0 就是 §6.2.1.3 的同一形态。阈值 `--max-allowed` 默认 `medium` → 拦 critical+high、放行 medium/low（零 medium 会把人逼到忽略闸门）。双向实测：坏文件 **exit 1**（4 critical + 1 high，逐条给出 `path:line [severity] category`）、干净文件 **exit 0**（0 条评论）。判据 `ocr.gate_decide`（31 分支 + 6 变异体全被抓）+ `ocr.gate_wired`（技能调闸门且无「以退出码为判据」旧文案）→ ocr 组 **10 项**（`ocr.cli` / `review_runs` / `scan_preview` / `bridge_alive` / `bridge_portable` / `gate_decide` / `gate_wired` / `scan_gate_entry` / `gate_io` / `review_range`）。2026-12-26 加 `ocr.review_range`：`gate_ocr.py --from <base> [--to <head>]` 走 `ocr review --from/--to`（merge-base 范围审查，层 3 CI 用）；探针 8 分支 + 3 变异体全被抓（`--from/--to` 没透传＝在 CI 干净 checkout 上零改动＝永远绿）；`--scan` 与范围同用、范围模式带位置文件 → exit 2。**已知限制**：需要本地桥在跑；桥不在或上游风控 → exit 1（与「真有问题」同码，证据栏写明是哪一类，机器判定只看码）。**不接 pre-commit**：一次审查 30s+ 且依赖桥进程，放进提交闸门会让桥一停就整仓不能提交 |
| 4 证明（bend） | **已生效（含形式化裁决）** | `bend 2.0.41` 经仓库内 `.bend-bin/bend.cmd`（纯 ASCII wrapper）调用。判据 `bend.*` **4/4 PASS、SKIP 0**（2026-12-23 实测）：`bend.cli` exit=0（`bend 2.0.41`）；`bend.accepts_true` 真命题 exit=0（`ALL PROOFS CHECK`）；`bend.rejects_false` 必假命题 exit=1（`SOME PROOFS FAIL`）；**`bend.verdict` 两臂判定**——真命题须 0、假命题须非 0，两边都对才算过，并分出「两臂都拒＝只会 reject 无判别力」「两臂都过＝只会 accept 无判别力」「方向反了」三种 FAIL。层 1 的 `.bend` 后缀也走真检查（`--check-only`，只读，实测 139 ms）。**Lean 内核已装**：v4.34.0 在 `C:\Users\20484\.elan\toolchains\leanprover--lean4---v4.34.0`，`bendtt` 内核由 `scripts/build_bend_kernel.ps1` 编到 `%USERPROFILE%\.bend\kernel\bendtt.exe`（4.82 MB），wrapper 用 `if not defined BENDTT` 默认指向它（显式传入的永远优先，便于 A/B）。**绕过的两个上游 Windows bug**（在 bendlang/bend 的 `safe.ts`）：① 探 `<toolchain>/bin/lean`（无 `.exe`）永远 miss；② 建完 rename `<build>/bendtt` 实际是 `bendtt.exe` → ENOENT。解法走上游出口 `$BENDTT`，不改上游源码。`--verdict` 语义现在**真的**是「命题为真」（不是只验语法）。安装脚本端点 `https://bend-lang.com/install.sh` 实测 SSL 握手失败，故用仓库内 wrapper + 手动建内核，不用官方安装器 |
| 5 周期（`/audit`） | **部分生效** | `ledger.py check` 可用（`seal` 可重新验证）；**`ocr scan` 的判决也已收进 `scripts/gate_ocr.py`**（`--scan` 入口，2026-12-23 修）：实测 `ocr scan` 对 **2 critical + 3 high 返回 exit 0**，与 `review` 同一形态；且它的 JSON 形状**与 review 不同**——顶层是 `{"status": "success", "comments": [...]}`，**没有** `manifest`/`schema_version`/`terminal_state`。`decide()` 现按**声明字段的存在性**分形状（有 `manifest` → review 路径查 schema 白名单 + `terminal_state`；只有 `status` → scan 路径只认 `success`；两者都认不出 → exit 2 不猜），两条路径共用同一 `severity` 阈值。同一段真实 scan 输出：上游 **exit 0**，闸门判 **exit 1**，证据 `形状=scan status='success'` + `评论 5 条：critical=3 high=1 medium=1`。判据 `ocr.gate_decide` 扩到 **31 分支**（S1–S10 专测 scan 形状，含 `status=failed/partial` 必拦、`manifest` 优先于 `status`；7c–7g 专测 `terminal_state='skipped'` 形状）+ **6 变异体全被抓**（M4 只认 review 形状 → 7 case 红；M5 scan 不查 status → 6 case 红；M6 skipped 一律放行 → 4 case 红）。**2026-12-28 新增 skipped 语义（PR #2 实测）**：diff 里只有 `.md/.tsv`（`unsupported_ext`）时 `ocr review` 返回 `terminal_state='skipped'`、`coverage.selected=[]`、`excluded` 逐条 `exclude_reason='unsupported_ext'`——旧闸门把非 complete 一律拦，于是「只改文档的 PR」永远过不了 Standards 轴。现在仅当 manifest.coverage 能证明「范围内没有可审对象」时才放行（`scripts/gate_ocr.py:_skipped_is_empty_scope`），且仍走 severity 阈值；缺 coverage / selected 非空 / excluded 空 / 未知 exclude_reason 一律 fail-closed 判 exit 1。放行依据是声明字段，不是 message 文案；`ocr.gate_wired` 守技能不退回「读退出码」；`ocr.scan_gate_entry` 守 `--scan`/`--path`/位置参数三入口都真存在（dry-run 退出码，不解析文案）；`rule_discipline.exception_field_scope` 守 §6.7-6 例外只读声明式字段（AST 遍历全部字面量键 + 3 变异体）。**mutation 已生效**：`mutmut 3.10.0`（Python 3.10.11）覆盖 `scripts/lang_check.py` + `scripts/hook_pre_shell.py`，855 变异体、击杀率 **89.2%（357/400）**，剩余 43 存活体中 42 个是诊断字符串类等价变异、1 个经 545-token 穷举证明等价。判据 `mutation.*` **4/4**（含 2026-12-23 新增的 `mutation.baseline_fields`：盘上基线字段齐备 / 老基线可推出 uncovered / 缺 total·eligible 时不瞎猜，三臂）+ `tests.*` **2/2**（`tests.green` 已双向验证：植入必失败测试 → FAIL、移除 → PASS）。运行入口 `python scripts/mutation_report.py`（`--json` / `--check` / `--write-baseline`），基线 `verify/mutation-baseline.json`。**2026-12-23 修的真缺陷**：报告器原实现只读 `mutmut results` 的 stdout、忽略退出码，于是「mutmut 自身崩了」（缓存缺失，实测 exit=1 + traceback）与「上游输出格式变了」都被压成同一个 rc=3 SKIP —— 与 §6.2.1.3 同形态（把真故障压成 SKIP，等于让这条轴闭嘴）。现在 `collect()` 返回 `(names, exit_code)`：`exit != 0` → rc=2 FAIL，`exit == 0 且解析不到` → rc=3 SKIP。判据 `mutation.reporter_fault_is_not_skip` 守着：把报告器放到无 mutmut 缓存的空目录里跑，必须 rc=2、不得 rc=3。**仍缺**：LAWS 无适用对象（§6.3）；`ocr scan` 全仓一轮的成本未实测，故未纳入 `/audit` 的默认轮次 |

- 这张表是唯一权威的「哪层真的在拦」记录。**不得**因为某行写在 6.2 表格里就默认它
  已生效；新增或降级任一行必须同步改这里并附可复现命令。

- 2026-12-27 补充（CI 引入的硬约束）：`ocr` CLI **自带后台自升级器**（`bin/ocr.js`：
  `OCR_NO_UPDATE` 未设且距上次检查超过 `OCR_UPDATE_INTERVAL` 分钟就 spawn
  `npm i -g <pkg>@latest`），实测把本机全局安装改到一半卡住、留下 `.ocr-<rand>`
  改名件、正牌 `ocr.cmd` 消失。`scripts/gate_ocr.py` 与 CI 步骤都设
  `OCR_NO_UPDATE=1`；版本升级走台账 / 升级手册，闸门不许边跑边换自己。
  CI 里带 `OCR_LLM_TOKEN` 的步骤只执行默认分支（受信任树）里的
  `scripts/gate_ocr.py`（`workflow_run` 的 workflow 文件同样取自默认分支，
  checkout 的也是默认分支），不执行 PR 树里的脚本；PR 的提交只作为 git 对象
  被 `--from/--to` 当数据审。

#### 6.2.1.1 案例法索引（15 条判据设计规则，细节见外部报告）

本节原有 15 段实测案例，已外置到 [reports/pipeline-gate-cases.md](reports/pipeline-gate-cases.md)
—— AGENTS.md 是启动时注入的文件（预算 48 KB，由 `manifest_check` C8 守着），案例法属按需查阅。
下表是**结论**，每条都能独立执行；实测数据、踩坑过程、可复现命令在那份报告的对应小节。

| # | 规则（结论） | 违反的后果 |
|---|---|---|
| 1 | hook 要阻断必须 `exit 0` + stdout `permissionDecision: deny`，**不是** `exit 2` | 该拦却放行，且全程不报错 |
| 2 | 判据的「被抓」条件必须是**完整契约**，不是单一属性 | 一个属性坏了另一个还绿 → 判据静默失效 |
| 3 | 端点/前置条件读**输入侧**（环境变量、配置文件），不解析工具输出的文案 | 把真故障压成 SKIP，该轴闭嘴 |
| 4 | 往协议通道写中文必须 `ensure_ascii=True` | 拒绝理由是乱码，闸门说不出为什么 |
| 5 | 判据不许在干净代码上误报；每条都要有**阴性对照** | 误报一次，人就学会忽略闸门 |
| 6 | 任何「声称受某测试保护」的文本（台账、文档、注释），都要有判据去**双向**执行它 | 那只是愿望，而且会过期 |
| 7 | 三态优先级 **失败 > 未验证 > 通过**；未验证必须返回 3，不返回 0 | 把「只查了一半」当成「全查过了」 |
| 8 | 检查器可以读、算、报，**不许**改被 git 跟踪的状态 | 跑一次测试就弄脏工作树 |
| 9 | 验收器自身要有三态断言 + 显式编码；SKIP 不算通过 | 验收器自己说谎（曾 15/15 全绿，其中 5 条是 SKIP） |
| 10 | 「未验证」要走 `additionalContext`；裸 `reason` 会被合并逻辑丢掉 | 说了没人听见 |
| 11 | 文档里的计数声明必须由判据核对（见 §6.2.1 表里的 `N/N`） | 契约测试全绿，它背书的数字却是错的 |
| 12 | 改造者自己也会违规；违规档案要和强制点一起留档 | 只读「已生效」会把边界外当成边界内 |
| 13 | 当前环境（profile / DSH_HOME / 工具路径）必须从盘上核实，不从任务书推断 | 装到当前会话根本不加载的 profile |
| 14 | 区分「工具没跑成」与「跑成了并给出负面判决」；只对前者重试 | 重试真违规 = 换骰子直到过，就是拆闸门 |
| 15 | 探针要挑**完整形态**（`handle(req, res).catch(` 而非裸 `.catch(`） | 变异体永远「存活」，判据没有判别力 |

> 第 3、6、7、9、15 条对本仓库的存量脚本仍然有效：`/audit` 时按它们复查判据，
> 不是只在新增判据时适用。

### 6.2.2 五条核心原则（本宪法其余条款都由它派生）

1. **软约束绝不替代硬闸**；闸门只拦截、不放行。
2. **证据原则**：说「完成」必须附证据；验证结论标注等级（`exhaustive` / `bounded` / `sampled`）；
   没在植入错误上失败过的测试不算数。
3. **三轴审查不合并裁决**：任何一轴失败即失败，禁止用通过的轴掩盖失败的轴。
4. **规则有生命周期**：规则记录覆盖代码的哈希，代码改动后自动 stale，重新验证才恢复。
5. **可升级原则**：每个外部组件版本可查、契约可测、可独立回滚；自建代码不解析外部
   工具的输出格式细节，只依赖退出码与固定入口；所有流水线配置进 git，升级即提交。

### 6.3 Bend 模块指引

- 现状（2026-12-23 实测，权威口径在 §6.2.1「4 证明」行，本节只讲**怎么用**）：
  工具链**完整可用**，含形式化裁决。`bend 2.0.41` 经仓库内 `.bend-bin/bend.cmd`
  （纯 ASCII wrapper）调用，因为官方安装端点 `https://bend-lang.com/install.sh`
  是 SSL 握手失败（不是超时，重试无用）。
  - 层 4 闸门两种形态：`--check-only`（只验语法/类型，快，139 ms）与
    `--verdict`（Lean 形式化裁决，慢，出 `ALL PROOFS CHECK` / `SOME PROOFS FAIL`）。
  - **`--verdict` 已生效**：Lean v4.34.0 + 自建 `bendtt` 内核。
    内核由 `scripts/build_bend_kernel.ps1` 生成到 `%USERPROFILE%\.bend\kernel\`，
    wrapper 用 `if not defined BENDTT` 默认指向。**重建内核后必须跑它的两臂冒烟**
    （脚本内含：真定理须 exit 0、假命题须 exit 1，任一臂不对就 exit 4 并说
    「不要用它当闸门」）—— 内核坏掉时 `--verdict` 会**恒真**，那比没有裁决更糟。
- 本工作区目前**没有**支付/权限/账务类关键模块，所以「用 Bend 建模业务不变量」
  这件事按「按需暂缓」处理 —— 这不是能力缺失，是没有适用对象。
- 一旦引入关键模块：`LAWS.bend` 写在模块同目录，law 必须**可陈述**（一句自然语言）
  且**可检查**（`bend PROOF.bend` 能判真假）。改 `.bend` 或改其建模的代码，
  必须重跑 `PROOF.bend`，否则层 4 视为未通过。
- **不要**因为 `--check-only` 绿了就宣布「不变量已被证明」。它只证明文件能解析、
  类型自洽；命题真假要靠 `--verdict`。把这两件事混为一谈，就是案例法第 9 条
  「验收器自己说谎」的同一形态（见 `reports/pipeline-gate-cases.md`）。
- 「内核不在盘上」时 `bend.verdict` 才 SKIP；内核在盘上时**不许**SKIP ——
  那时它必须给出两臂判决。这条区分由 `bend.verdict` 判据守着。
- 维护入口 `/laws`（技能 `bend-laws`）。

### 6.4 完成标准（证据原则）

说「完成」必须同时给出**证据**，缺一即不算完成：

1. 实际跑过的命令 + 关键输出（不是「应该能过」）。
2. 验证等级标注，三选一：`exhaustive`（覆盖全部输入/路径）/
   `bounded`（有明确边界，边界要写出来）/ `sampled`（抽样，样本量与抽法要写出来）。
3. 新增或修改的判据，必须**先故意违反一次、确认被拦下**，再恢复。没在植入错误上
   失败过的测试不算有效测试（对应 §0.4「删掉闸门仍全绿＝判据无效」）。

### 6.5 审查规则（三轴分离，禁止合并裁决）

`/review` 输出三份**独立**结论，不许互相掩盖：

| 轴 | 谁跑 | 判什么 | 模型 |
|---|---|---|---|
| Standards | `scripts/gate_ocr.py`（内含 `ocr review`） | 是否遵守本仓库编码规范 | 必须强模型 |
| 行为 | `scripts/gate_judge.py`（CI + 本地；本机可另跑 `100x judge` 多轮） | 行为是否真的对（不只是「测试过了」）+ 测试是否摆设 | 必须强模型 |
| Spec | `scripts/gate_spec.py`（CI + 本地） | diff 是否覆盖需求每一条（输出覆盖矩阵） | 必须强模型 |

- **任一轴失败即整次失败。** 禁止用「另外两轴通过」来宣布可合并。
- 禁止单一裁决者把三轴揉成一个分数。
- **Standards 轴不许直调 `ocr review` 再读它的退出码**：上游对发现的问题返回
  exit 0（2026-12-23 实测，见 §6.2.1 对应行）。走 `gate_ocr.py`，它的 0/1/2
  三态才是判据。

### 6.6 模型分工

- 日常编码、重构、跑闸门：中档模型足够。
- `ocr review`、100x judge、Spec 轴：**必须强模型**。理由是三轴都是「判断」而非
  「执行」，判断力不足会给出自洽的假通过。

### 6.7 禁止事项

1. 摆设测试：从不失败的测试、只断言 `True`、把失败标 skip。
2. 无证据完成：只写「已完成」不附命令与输出。
3. 跳闸门：`--no-verify`、删检查、放宽阈值、`|| true`、把错误压成 warning。
4. 用 Bash 重定向（`>` / `>>` / `cat >` / `tee`）写代码文件来绕过 Edit/Write。
   代码文件只能经 Edit/Write/apply_patch 落盘，否则文件改动的版本护栏失效。
   **强制点**：`PreToolUse` → `scripts/hook_pre_shell.py`（`exit 0` + stdout `permissionDecision: deny`，**不是 exit 2**——见案例法第 1 条）。
   覆盖 `>` / `>>` / `Set-Content` / `Add-Content` / `Out-File` / `tee` /
   `Export-Csv` / `.NET [IO.File]::WriteAll*` 命中**代码扩展名**
   （`.py .js .ts .go .rs .c/.h .java .cs .sh .ps1 .bend` 等，见脚本内 `CODE_EXTS`）。
   **不覆盖**（如实记录，不算已强制）：`python -c "open('x.py','w')"`、
   `node -e "fs.writeFileSync(...)"` 这类解释器内写文件；以及 `.md` / `.txt` /
   `.tsv` 等非代码文件（放宽到配置文件会产生假阳性）。改 `CODE_EXTS` 或改判据
   必须重跑契约测试 `preshell` 组的阳性+阴性双对照。
5. 让 hook 脚本写文件、联网、安装——hook 不经沙箱与审批，必须**只读**。
6. 自建脚本解析外部工具的输出格式细节。优先只依赖**退出码**与**固定入口**。

   **例外（且必须按下面四条办）**：当外部工具的退出码**不承载判决**时
   （实测例：`ocr review` **和** `ocr scan` 都对 critical 级发现返回 0，
   见 §6.2.1 的层 3 / 层 5 两行），只能改读它在
   `--format json` / `--format sarif` 下**声明过的**结构化字段。此时：
   1. 只读声明式字段（`schema_version`、`terminal_state`、枚举值），
      **不读**任何自然语言字段（`content`、`message`、`reason`）；
   2. 加一个 `schema_version` 白名单，遇到不认识的值立刻 fail-closed，
      **绝不**「读不懂就当通过」；
   3. 该白名单的每条都要有实测依据，加新版本前先跑一遍看字段名；
   4. 契约测试里给这条读取路径配上「改坏必红」的变异体。

   **这四条目前由 `tmp/probe_gate_ocr_fields.py` 真实执行**（判据
   `rule_discipline.exception_field_scope`）：它用 AST 遍历 `scripts/gate_ocr.py`
   里**全部**字面量键（`obj["k"]` 与 `obj.get("k")` 两种形态，不做文本正则——
   那会把 docstring 里的 `content` 也算进去），断言禁止键集合为空、
   `MUST_READ={schema_version, terminal_state, severity}` 真实命中，并自带 3 个
   变异体（读 `content` / 删 `terminal_state` / 读 `message`）。实测 `gate_ocr.py`
   只读 **10 个键**且全在声明式白名单内。

   **新增一个外部判决层就要新增一个同类探针**——例外条款是逐工具开的，不是
   一次性的通行证。目前有三层享有它，各配一个探针：

   | 判决层 | 探针 | 判据 | 变异体 |
   |---|---|---|---|
   | `scripts/gate_ocr.py` | `tmp/probe_gate_ocr_fields.py` | `rule_discipline.exception_field_scope` | 3（读 `content` / 删 `terminal_state` / 读 `message`） |
   | `scripts/gate_judge.py` + `gate_spec.py` + `llm_gate.py` | `tmp/probe_llm_gate_fields.py` | `rule_discipline.llm_gate_field_scope` | 4（读 `notes` / 读 `reason` / 不读 `schema` / 传输键越界） |

   行为轴与 Spec 轴的判官是模型，它们的契约是**本仓库自己声明**的
   （`pipeline.judge/v1` / `pipeline.spec/v1`），所以探针额外钉三件事：
   ① 除 docstring 外**不得出现**自然语言字段字面量（`notes`/`reason`/`summary`/
   `thinking`/`existing_code`/`suggestion_code`/`title`/`body`）——连
   `for k in ("notes",)` 这种间接读法也挡住；② OpenAI 线格式的传输槽
   `choices`/`message`/`content` 只许在 `llm_gate.chat_json()` 里以**取值位置**
   出现（请求侧 `{"role": "system", "content": ...}` 的字面量不算读，本探针首版
   曾把它误判成违规）；③ 两个闸门必须真调用 `require_schema` / `require_verdict`
   —— 绕开校验器等于「读不懂也放行」。

   这条例外不是放宽 §6.7-6，而是把它讲清楚：禁的是**解析版式**，不是
   **读它自己声明的契约**。没有这条例外，「退出码不承载判决」的工具就只能
   被要么误用（永远绿的灯）要么完全弃用（该轴闭嘴）——两者都比读 schema 糟。
7. 安装允许清单以外的工具。有更优建议只能写进报告。
