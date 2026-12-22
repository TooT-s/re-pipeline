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
| 1 写入口 | 每次 `pwsh`/`bash` 调用前由 hook 触发 | `hook_pre_shell.py` 拦 shell 重定向/`Set-Content`/`Out-File`/`tee`/`.NET WriteAll*` 写代码文件（exit 2） | 同 |
| 1 批量（可选，慢） | 提交前手工 | `D:/python.exe -m compileall -q <dir>` | `node --check` 逐个 |
| 2 提交前 | `git commit` | pre-commit：尾随空白/文件末尾换行/**私钥标记**/**合并冲突标记**/语法（`py_compile`） | 同 + `node --check`（`.js/.mjs/.cjs`） |
| 2 规则 | `git commit` | `semgrep --config .semgrep.yml --error` | 同 |
| 3 PR | 推 PR | CI：构建 + `pytest` + `ocr review`（Standards 轴） | 同 |
| 3 本地 | `/review` | 三轴：OCR（Standards）/ 100x judge（行为）/ Spec 轴（强模型） | 同 |
| 4 证明 | 改 `*.bend` | `bend PROOF.bend`（仅新关键模块，见 6.3） | — |
| 5 周期 | `/audit` | `ocr scan` + `mutmut run` + ledger stale 检查 | stryker（若启用） |

- 本工作区**没有** ruff / mypy / tsc，它们不在允许安装清单内。层 1 用语言自带的
  编译/语法检查（`py_compile`、`node --check`）。用 `ruff`/`mypy`/`tsc` 当闸门
  在装上之前一律记为**未生效**，不得当成已通过。
- 唯一合法跳过方式：在报告里写明「闸门 X 未生效 + 原因」，并让依赖它的层标未生效。

#### 6.2.1 闸门生效状态台账（2026-12-23 实测，改状态必须附证据）

| 行 | 状态 | 证据 / 原因 |
|---|---|---|
| 1 编辑时（PostToolUse → `hook_post_edit.py`） | **已生效** | 坏 `.py` 经 `write` 写入被当场拦下并回喂 `SyntaxError`；契约测试 `hooks.*` 7/7 |
| 1 写入口（PreToolUse → `hook_pre_shell.py`） | **已接线，待在活会话生效** | 判据层已验证：契约测试 `preshell.*` 13/13（5 类阳性 exit 2 + 4 类阴性 exit 0 + 坏负载放行 + 非 shell 工具不管）。**但 2026-12-23 01:02 活体实测 `Set-Content tmp/x.py` 仍然落盘成功**，原因是 `hooks.json` mtime 00:57:25 晚于 harness 启动 00:32:19 —— 桥接插件只在进程启动时读一次配置。**必须重启 harness 后重测才可改为「已生效」**；在那之前本条按未生效对待，`§6.7 第 4 条` 仍只能靠自觉 |
| 1 批量 `compileall` | **未生效** | 全仓无自动化路径调用它；只在手术式手工跑 |
| 2 提交前（pre-commit） | **已生效** | 未格式化文件被拦截，exit=1 |
| 2 规则轴（semgrep） | **未生效** | 未安装（清单内允许，但当前未装）；`.semgrep.yml` 亦不存在 |
| 3 PR（CI） | **未生效** | 无 `.github/`、无 remote、无 `tests/`。整行只作目标，不是现状 |
| 3 本地（三轴 `/review`） | **部分生效** | Spec 轴（agent 逐条核对）可用；Standards 轴 `ocr` CLI 在但**无模型端点**，每次必 exit 1；行为轴 `100x` 未装 → UNREVIEWED |
| 4 证明（bend） | **未生效** | 按需暂缓，见 6.3 |
| 5 周期（`/audit`） | **部分生效** | `ledger.py check` 可用；`ocr scan` 同缺端点；`mutmut` / `stryker` 未装 |

- 这张表是唯一权威的「哪层真的在拦」记录。**不得**因为某行写在 6.2 表格里就默认它
  已生效；新增或降级任一行必须同步改这里并附可复现命令。

### 6.2.2 五条核心原则（本宪法其余条款都由它派生）

1. **软约束绝不替代硬闸**；闸门只拦截、不放行。
2. **证据原则**：说「完成」必须附证据；验证结论标注等级（`exhaustive` / `bounded` / `sampled`）；
   没在植入错误上失败过的测试不算数。
3. **三轴审查不合并裁决**：任何一轴失败即失败，禁止用通过的轴掩盖失败的轴。
4. **规则有生命周期**：规则记录覆盖代码的哈希，代码改动后自动 stale，重新验证才恢复。
5. **可升级原则**：每个外部组件版本可查、契约可测、可独立回滚；自建代码不解析外部
   工具的输出格式细节，只依赖退出码与固定入口；所有流水线配置进 git，升级即提交。

### 6.3 Bend 模块指引

- 现状：**未生效**。安装端点 `bend-lang.com/install.sh` 连接被重置，且本工作区
  目前没有支付/权限/账务类关键模块。按「按需暂缓」处理。
- 一旦引入关键模块：`LAWS.bend` 写在模块同目录，law 必须**可陈述**（一句自然语言）
  且**可检查**（`bend PROOF.bend` 能判真假）。改 `.bend` 或改其建模的代码，
  必须重跑 `PROOF.bend`，否则层 4 视为未通过。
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
| Standards | `ocr review` | 是否遵守本仓库编码规范 | 必须强模型 |
| 行为 | 100x judge | 行为是否真的对（不只是「测试过了」） | 必须强模型 |
| Spec | 人工/agent 逐条核对 | diff 是否覆盖需求每一条（输出覆盖矩阵） | 必须强模型 |

- **任一轴失败即整次失败。** 禁止用「另外两轴通过」来宣布可合并。
- 禁止单一裁决者把三轴揉成一个分数。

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
   **强制点**：`PreToolUse` → `scripts/hook_pre_shell.py`（exit 2 拦截）。
   覆盖 `>` / `>>` / `Set-Content` / `Add-Content` / `Out-File` / `tee` /
   `Export-Csv` / `.NET [IO.File]::WriteAll*` 命中**代码扩展名**
   （`.py .js .ts .go .rs .c/.h .java .cs .sh .ps1 .bend` 等，见脚本内 `CODE_EXTS`）。
   **不覆盖**（如实记录，不算已强制）：`python -c "open('x.py','w')"`、
   `node -e "fs.writeFileSync(...)"` 这类解释器内写文件；以及 `.md` / `.txt` /
   `.tsv` 等非代码文件（放宽到配置文件会产生假阳性）。改 `CODE_EXTS` 或改判据
   必须重跑契约测试 `preshell` 组的阳性+阴性双对照。
5. 让 hook 脚本写文件、联网、安装——hook 不经沙箱与审批，必须**只读**。
6. 自建脚本解析外部工具的输出格式细节。只依赖**退出码**与**固定入口**。
7. 安装允许清单以外的工具。有更优建议只能写进报告。
