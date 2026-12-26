# 六层质量流水线 · 改造最终报告

生成时间：2026-12-23 14:50（Asia/Shanghai）
仓库：`C:\Users\20484\Documents\Default Project`
HEAD：`92c2697`
本轮改造跨度：`e5d88b6`（首次落地）→ `92c2697`，共 14 次提交

---

## 一、工具安装报告（9 项）

| # | 工具 | 状态 | 版本 | 证据 |
|---|---|---|---|---|
| 1 | superpowers（层 0 底座） | **已装生效** | 1.3.0 | `profiles/desktop/node_modules/dsh-skill-superpowers` 在盘；bootstrap 已注入本会话（`using-superpowers` 全文在 system prompt 开头）。判据 `superpowers.installed` / `superpowers.bootstrap` PASS |
| 2 | grill-me / code-review | **已装（摘取式）** | 上游 main | `.dsh/skills/grill-me/SKILL.md`、`.dsh/skills/code-review/SKILL.md`。grill-me 正常可用；**code-review 的双轴并行依赖 Claude Code 的 sub-agent 语法，DSH 不支持** → 按任务书兼容规则处理：双轴能力由 `triage-review` 技能承担，如实记录于技能描述。判据 `skills.*` PASS |
| 3 | 100x（+ 14 个衍生技能） | **已装，judge 未配** | 0.1.10 | `100x --version` → `0.1.10`；14 技能已链到 `~/.agents/skills`；`100x.doctor` → `0 fail, 2 warn, 22 ok`。**judge 未选型号 → 行为轴仍标 UNREVIEWED**，需 `/100x-setup` |
| 4 | 阿里 OCR | **已装并接通模型** | 1.15.0 (b4f617a6) | `ocr review` 对真实分支 **exit=0**，输出行级评论（实测 4017 字符）。端点经 `~/.opencodereview/config.json` 指向 `scripts/marvis-openai-bridge.mjs`（本地 10199）→ marvis Flash 1017 池。**桥不是常驻服务**，需手动拉起，见 §六-1 |
| 5 | Bend 2 | **已可用（`--check-only` 形态）** | 2.0.41 | 官方安装端点 `bend-lang.com/install.sh` **SSL 握手失败**（非超时，重试无用）→ 改用仓库内 `.bend-bin/bend.cmd`（纯 ASCII wrapper）。判据 `bend.accepts_true` exit=0 / `bend.rejects_false` exit=1 双样本成立。**`--verdict` 需 Lean v4.34.0（未装）→ 形式化裁决未生效**，只有语法/类型检查 |
| 6 | mutation 三件套 | **已装并接入层 5** | mutmut 3.10.0；cargo-mutants、stryker 已装 | 任务书三件套（cargo-mutants / go-mutesting / stryker）只覆盖 Rust/Go/TS，**本工作区自有代码是 Python** → 以 `mutmut` 为主力：覆盖 `scripts/lang_check.py` + `scripts/hook_pre_shell.py`，855 变异体、**击杀率 89.2%（357/400）**。剩余 43 存活体中 42 个是诊断字符串类等价变异、1 个经 545-token 穷举证明等价。`go-mutesting` 因 go 不在 PATH 未装（未生效） |
| 7 | pre-commit | **已装并接入** | 4.7.0 | `.pre-commit-config.yaml` 声明 `pipeline-local-checks` + `pipeline-semgrep`。实测拦未格式化文件 exit=1、干净文件 exit=0（阴性对照）。判据 `precommit.*` 10/10 |
| 8 | Semgrep | **已装并接入** | 1.190.0 | 装在 **Python 3.10**（与 `D:/python.exe` 3.13 互不相通，故 wrapper 强制 `PYTHONUTF8=1`）。规则 5 条（逐条以 `.semgrep.yml` 为准）。判据 `semgrep.*` 15/15（含阳性植入、阴性对照、wrapper 四分支、崩溃重试三臂） |
| 9 | hooks 机制 | **已装并生效** | 桥接插件 `@deepseek-ai/dsh-hooks-claude-code` 0.3.0-rc.4（**DSH 官方内置，非 OMD**，见下方归属更正） | `~/.dsh/hooks.json` 在；`hook_post_edit.py` 三态出口实测（通过→零输出 / 失败→`decision:deny` + 回喂报错 / 未验证→`additionalContext` 真到达，`ctx_len=170`）；`hook_pre_shell.py` 判据 39/39 |

### 未生效项与原因（不假装就绪）

| 未生效 | 原因 | 影响层 |
|---|---|---|
| Bend `--verdict` | 需 Lean v4.34.0，未装 | 层 4 只有 `--check-only`（语法/类型检查），形式化裁决未生效 |
| 100x judge | 判官模型未选 | 层 3 行为轴标 UNREVIEWED |
| go-mutesting | `go` 不在 PATH | 层 5 的 Go 分支未生效（本工作区自有代码是 Python，无影响） |
| CI on PR | `git remote -v` 为空、无 `.github/` | 层 3 PR 闸门未生效 |
| `compileall` 批量档 | 全仓无自动化路径调用它 | 层 1 批量档未生效（只在手工手术式跑时用） |

---

## 二、DSH 环境记录

| 项 | 值 |
|---|---|
| 安装方式 | 桌面安装包（Electron），`C:\Users\20484\AppData\Local\Programs\DeepSeek Harness` |
| 内核版本 | `@deepseek-ai/dsh-desktop-runtime@0.3.0-rc.4`（Electron 44.11.5） |
| `dsh` CLI 在 PATH | **否**。`npx @deepseek-ai/dsh` 也失败（`ETARGET No matching version found`）——该包未发布到公共 npm |
| **活跃 profile** | **`desktop`**（`$env:DSH_PROFILE`，由 harness 进程注入；注册表 User/Machine 均无此变量） |
| 任务书要求 profile | `web` —— **与实际不符，见 §六-2** |
| `DSH_HOME` | `C:\Users\20484\.dsh` |
| 操作系统 | Windows（PowerShell 7；hook 走 PowerShell 版，无 WSL 依赖） |
| Node | v24.18.0（≥ 24.9.0 要求满足） |
| Python | `python` = 3.10.11（semgrep / mutmut 所在）；`D:/python.exe` = 3.13.14（主解释器） |
| Web GUI | `http://127.0.0.1:9583` |

### 各插件版本（desktop profile，节选与本流水线相关的）

| 插件 | 版本 |
|---|---|
| `dsh-skill-superpowers` | 1.3.0 |
| `oh-my-dsh` | file: `Temp/omd.tgz` — **`disabled: true`，本流水线未使用** |
| `@deepseek-ai/dsh-hook-protocol` | 0.3.0-rc.4 |
| `@deepseek-ai/dsh-hooks-claude-code` | 0.3.0-rc.4 — **层 1 的 hooks 桥接本体** |
| `plugin-connect-workbuddy` | 5.42.0 |
| `plugin-purge-community` | 1.7.25 |

### 归属更正：`hooks.json` 不是 Oh My DSH 提供的

任务书工具 9 写「`~/.dsh/hooks.json`（Claude Code 格式）不是 DSH 原生功能，由 Oh My DSH 提供」。
**这一句与盘上事实不符，已取证**：

1. `resources/app.asar` 内 `@deepseek-ai/dsh-hooks-claude-code` 的自带文档写着：
   `Bridge plugin: run a Claude Code hooks.json / settings hook config on the DeepSeek Harness interception seams`；
   其 `Config` 接口第一个字段就是 `configPath: string`，注释为
   `Path to a hooks.json or a settings file whose hooks key holds the config.`。
   同族还有 `@deepseek-ai/dsh-hooks-codex`（Codex 格式）。
2. 两个包都在 `packages/experimental/hooks-*/src/index.ts`，随 DSH 内核分发。
3. desktop profile 的 `cordis.patch.yml` 里，真正启用的是
   `id: hooks-claude-code` / `name: '@deepseek-ai/dsh-hooks-claude-code'`，
   而 `oh-my-dsh` 及其 7 个子 id（`omd-extensions` / `omd-opencu` / `omd-rewind` /
   `omd-workflow-runtime` 等）全部 `disabled: true`。

**所以：hooks 机制是 DSH 官方能力，安装清单第 9 项不需要第三方包。**
本流水线的层 1 从一开始就走官方桥接，任务书那句澄清是错的（推测是按 Claude Code 生态的旧经验写的）。
影响：工具 9 的「安装 `dsh plugin --profile web add`（包名按其 README）」这一动作**不必执行**，
层 1 已用官方插件跑通（判据 `hooks.*` 12/12 + `preshell.*` 39/39）。
安全红线（hook 脚本只读）依然有效，已由 `.semgrep.yml` 的 `pipeline-hook-must-be-readonly` 与
`hook_post_edit.py` 的只读实现共同守着。

---

## 三、改动文件清单（路径 + 用途 + 回滚）

### 流水线核心（本轮新建）

| 路径 | 用途 | 回滚 |
|---|---|---|
| [AGENTS.md](C:/Users/20484/Documents/Default%20Project/AGENTS.md) | 项目宪法 §6：六层硬闸、生效台账、15 个实测坑（§6.2.1.1–.15） | `git checkout e5d88b6~1 -- AGENTS.md` |
| [scripts/pipeline_contract_test.py](C:/Users/20484/Documents/Default%20Project/scripts/pipeline_contract_test.py) | 契约测试，**24 组 167 项** | `git checkout e5d88b6~1 -- scripts/pipeline_contract_test.py` |
| [scripts/hook_post_edit.py](C:/Users/20484/Documents/Default%20Project/scripts/hook_post_edit.py) | 层 1 编辑时闸门（PostToolUse） | `git checkout e5d88b6~1 -- scripts/hook_post_edit.py` |
| [scripts/hook_pre_shell.py](C:/Users/20484/Documents/Default%20Project/scripts/hook_pre_shell.py) | 层 1 写入口闸门（PreToolUse，禁 shell 重定向写代码 + 禁 `--no-verify` 等） | 同上 |
| [scripts/lang_check.py](C:/Users/20484/Documents/Default%20Project/scripts/lang_check.py) | 按后缀分发只读语法检查，三态优先级 失败>未验证>通过 | 同上 |
| [scripts/precommit_checks.py](C:/Users/20484/Documents/Default%20Project/scripts/precommit_checks.py) | 层 2 本地检查本体 | 同上 |
| [scripts/gate_semgrep.py](C:/Users/20484/Documents/Default%20Project/scripts/gate_semgrep.py) | 层 2 规则轴 wrapper（只依赖退出码，崩溃重试有上限） | 同上 |
| [scripts/ledger.py](C:/Users/20484/Documents/Default%20Project/scripts/ledger.py) | 规则台账（code_hash 驱动 stale；默认只读） | 同上 |
| [scripts/mutation_report.py](C:/Users/20484/Documents/Default%20Project/scripts/mutation_report.py) | 层 5 变异报告器（区分基础设施故障 vs 未跑过） | 同上 |
| [scripts/pipeline_snapshot.py](C:/Users/20484/Documents/Default%20Project/scripts/pipeline_snapshot.py) | 快照 save/verify/restore | 同上 |
| [scripts/marvis-openai-bridge.mjs](C:/Users/20484/Documents/Default%20Project/scripts/marvis-openai-bridge.mjs) | 层 3 Standards 轴的本地 OpenAI 兼容端点桥 | `git checkout e5d88b6~1 -- scripts/marvis-openai-bridge.mjs` |
| [.pre-commit-config.yaml](C:/Users/20484/Documents/Default%20Project/.pre-commit-config.yaml) | 层 2 两个 hook | `git checkout e5d88b6~1 -- .pre-commit-config.yaml` |
| [.semgrep.yml](C:/Users/20484/Documents/Default%20Project/.semgrep.yml) | 5 条规则（AST 模式，非正则） | 同上 |
| [verify/ledger.tsv](C:/Users/20484/Documents/Default%20Project/verify/ledger.tsv) | 7 条规则台账（R-001–R-007） | 同上 |
| [verify/mutation-baseline.json](C:/Users/20484/Documents/Default%20Project/verify/mutation-baseline.json) | 击杀率基线 89.2% | 同上 |
| [.dsh/pipeline-inventory.tsv](C:/Users/20484/Documents/Default%20Project/.dsh/pipeline-inventory.tsv) | 版本台账 **46 行 × 9 列（不含表头）** | 同上 |
| [.dsh/pipeline-snapshots/changelog.md](C:/Users/20484/Documents/Default%20Project/.dsh/pipeline-snapshots/changelog.md) | 升级日志（每次升级追加一条） | 同上 |
| `tests/test_pipeline.py` + `tests/test_gate_mutants.py` | 变异靶场（353 passed / 3 skipped） | `rm -r tests/` |
| `.dsh/skills/`（**10 个**） | pipeline-verify / triage-review / rules-ledger / bend-laws / audit / upgrade-check / pipeline-test / verify / grill-me / code-review | `rm -r .dsh/skills/<name>` |
| `.dsh/commands/`（**6 个**） | /verify /review /audit /laws /upgrade-check /pipeline-test | `rm .dsh/commands/<name>.md` |
| [tmp/stage11_verify.py](C:/Users/20484/Documents/Default%20Project/tmp/stage11_verify.py) | 阶段 11 验收脚本 17 项 | `rm tmp/stage11_verify.py` |
| `~/.dsh/hooks.json` | hook 注册（在 DSH_HOME，**不在仓库**） | 从 `.dsh/pipeline-snapshots/<时间>/dsh-home/hooks.json` 恢复 |
| `~/.dsh/profiles/desktop/cordis.patch.yml` | 插件与 MCP insert 块 | 同上 `dsh-home/cordis.patch.yml` |
| [reports/pipeline-final-report.md](C:/Users/20484/Documents/Default%20Project/reports/pipeline-final-report.md) | 本报告 | 删除即可 |

### 本轮后期两次提交（各自修了真缺陷）

| commit | 内容 | 回滚 |
|---|---|---|
| `c96bc13` | **桥两个致命缺陷**（响应体被读两次 → 进程崩溃；async 处理器无 catch）+ `bridge` 判据组 9 条（含阴性对照） | `git revert c96bc13` |
| `92c2697` | **变异报告器把基础设施故障压成 SKIP**（`collect()` 忽略 `mutmut results` 退出码）+ 判据 `mutation.reporter_fault_is_not_skip` | `git revert 92c2697` |

---

## 四、版本台账与契约测试脚本的路径

- **版本台账**：[.dsh/pipeline-inventory.tsv](C:/Users/20484/Documents/Default%20Project/.dsh/pipeline-inventory.tsv) — **46 行 × 9 列（不含表头）**
  字段：`component` / `category` / `current_version` / `source` / `install_command` / `upgrade_command` / `rollback_command` / `contract_test` / `last_verified`
  类别分布：hook 16 / 技能 9 / 工具链 7 / CLI 6 / 插件 5 / DSH内核 1 / 命令 1 / MCP 1
  双向核对由 `inventory.groups_exist` + `inventory.groups_registered` 守着（豁免集实测收敛为**空**）

- **契约测试**：[scripts/pipeline_contract_test.py](C:/Users/20484/Documents/Default%20Project/scripts/pipeline_contract_test.py) — **24 组 167 项**
  组名：`dsh` `superpowers` `hooks` `preshell` `lang_check` `precommit` `ocr` `bridge` `ledger` `snapshot` `mcp` `toolchain` `plugins` `skills` `commands` `inventory` `bend` `mutation` `tests` `faildump` `semgrep` `100x` `rule_discipline` `doc_counts`
  判定：**`FAIL=0` 才算兼容；`SKIP` 必须在报告里列成「未生效」**

- **快照**：`python scripts/pipeline_snapshot.py save` / `verify --from <dir>` / `restore --from <dir>`
  当前已有：`.dsh/pipeline-snapshots/2026-12-23T144424/`（**受管文件 39 个**，`verify` → 一致 39 / 不同 0 / 缺失 0）。
  口径说明：磁盘上共 41 个文件 = 39 受管 + `MANIFEST.json` + `SNAPSHOT.json`（快照自身的元数据，不进清单）。
  被 `.gitignore` 忽略 = 本地回滚点，设计如此

- **升级日志**：[.dsh/pipeline-snapshots/changelog.md](C:/Users/20484/Documents/Default%20Project/.dsh/pipeline-snapshots/changelog.md)

- **阶段 11 验收**：[tmp/stage11_verify.py](C:/Users/20484/Documents/Default%20Project/tmp/stage11_verify.py) — 17 项

---

## 五、十一阶段验收结果

| 阶段 | 结果 | 证据 / 残留 |
|---|---|---|
| 1 盘点现状 | **通过** | DSH 0.3.0-rc.4 桌面版、profile=desktop、DSH_HOME 已设、node v24.18.0；`.claude/` **不存在**（无需走 dsh-cc-ecosystem 迁移）；无技能重名 |
| 2 安装 | **通过（9/9 有结论）** | 7 项可用、2 项部分（bend 缺 Lean、100x 缺 judge）。每条都有验证命令与实测输出，见 §一 |
| 3 写宪法 | **自验通过，待你确认** | §6 已写入（六层硬闸 + 生效台账 + 15 个实测坑）；**「新会话抽问硬闸」需你操作**（SKIP） |
| 4 四个流水线技能 | **通过** | 10 技能可列；`/pipeline-verify`、`/triage-review` 实跑过；`/code-review` 双轴由 `triage-review` 承担（DSH 无 sub-agent 语法），如实记录 |
| 5 层 1 hooks | **通过** | 坏 `.ts` 触发 hook 回喂；`Set-Content` 写代码被拒并回喂中文理由；三态出口实测；43 个代码后缀全部落在 {真检查, 未验证} |
| 6 层 2 配置 | **通过** | 未格式化文件 exit=1、干净文件 exit=0（阴性对照）；`precommit.*` 10/10；`semgrep.*` 15/15 |
| 7 CI 集成 | **跳过（前置不具备）** | 无 remote / 无 `.github/` —— **需你提供仓库与远端**（模板在 `alibaba/open-code-review` 的 `examples/github_actions/`） |
| 8 slash 命令 | **通过** | 6 个命令在 `.dsh/commands/`，`commands.*` 判据 PASS |
| 9 规则闭环 + 审计 | **通过** | ledger 生命周期走通（R-005 本轮**两次** stale→重验→seal 实测）；`/audit` 能跑出存活突变报告（mutmut 89.2%） |
| 10 升级治理 | **通过** | 台账 46 行双向判据；契约测试 167 项；快照 save/verify 与漂移检出实测；全部配置进 git |
| 11 端到端自验 | **15 PASS / 0 FAIL / 2 SKIP** | 2 条 SKIP 均需你配合，见下方逐项 |

### 阶段 11 逐项

| # | 项 | 结果 | 证据 |
|---|---|---|---|
| 1 | 硬闸清单可复述 | **待你确认** | 需你在**新会话**里问「这个项目的硬闸有哪些」，我答对才算通过 |
| 2 | `/grill-me` 可用；`/code-review` 按实测处理 | **通过** | 两技能均在 `.dsh/skills/`；`code-review` 双轴由 `triage-review` 承担 |
| 3 | 坏代码被层 1 拦截 | **通过** | 植入 `SyntaxError` → `hook exit=0` + `回喂含语法错=True` |
| 4 | Bash 写文件被拒 | **通过** | `deny=True`、`stdout 纯 ASCII=True`；阴性对照：写 `.md` 放行、只读命令放行 |
| 5 | 未格式化提交被拦 | **通过** | `precommit_checks exit=1`；干净文件 `exit=0` |
| 6 | `ocr review` 出行级评论 | **通过** | `exit=0`、输出 4017 字符 |
| 7 | CI 在 PR 上通过 | **SKIP** | 本仓库无 remote（`git remote -v` 为空），无法推分支触发 CI |
| 8 | `bend PROOF.bend` 拒绝违规改动 | **通过** | `min_valid.bend`（真命题）exit=0；`impossible.bend`（必假命题）exit=1 |
| 9 | ledger stale 生效 | **通过** | R-005 两次实测：改 `pipeline_contract_test.py` → `6 current / 1 stale` → 重验 → `7 current / 0 stale` |
| 10 | mutation 出存活突变 | **通过** | 变异体 855：killed 357 / survived 43；击杀率 **89.2%** ≥ 基线 89.2% |
| 11 | 契约测试全绿 | **通过** | **167 项：PASS 163 / FAIL 0 / SKIP 4**（4 条 SKIP：`mcp.live` / `toolchain.go` / `toolchain.tsc` / `bend.verdict`） |

---

## 六、遗留项与下一步扩展建议

### 必须由你决定或操作的（4 项）

1. **OCR 桥需要手动拉起（最常被踩）**
   `scripts/marvis-openai-bridge.mjs` 不是常驻服务。`node scripts/marvis-openai-bridge.mjs` 手动启动后 `ocr review` 才通；进程一停立刻回到 exit 1。
   契约测试的 `ocr.review_runs` 在桥活着时 PASS、桥死了时 **FAIL 而非 SKIP**（端点已配置但连不上＝真故障，§6.2.1.3）。所以「全量 167 项 FAIL=0」这个成绩**依赖桥活着**——桥一死，这一条会从 PASS 变 FAIL，不是变 SKIP。

   **双向实测（2026-12-23 14:53，用 `OCR_HOME` 指向自造配置驱动，不动真桥）**：
   - 三项齐备但指向死端口 `127.0.0.1:1` → `[FAIL] ocr.review_runs — 端点=config:http://127.0.0.1:1/v1 但 review exit=1`
   - 半配置（只有 `llm.url`）→ `[SKIP] ocr.review_runs — 未配置模型端点（URL/TOKEN/MODEL 三项未齐备…）`

   另有独立判据 `ocr.bridge_alive` 专探 `/health`（只读状态码与固定字段），
   把「桥没起」与「桥起了但上游风控」这两种 FAIL 分开。

   **当前实况（如实记录，不美化）**：桥进程 PID 62024，父进程是 PID 62904 的一个 `pwsh -NoProfile -NonInteractive -Command ...`——即某次工具调用的残留 shell，不是受管后台任务。它 13:37 启动、此刻仍在服务（`/health` → `{"ok":true,...}`），但这种生命周期是脆的：那个 shell 一退，桥跟着没，层 3 Standards 轴静默失效。
   若你希望它稳定常驻，有两条路（**都需要你确认**）：① 用 `run_in_background` 起成受管后台 job；② 加一条 Windows 计划任务开机自启。我没有擅自改，因为那会改变你机器的常驻进程。

2. **profile 与任务书不符（最重要的发现）**
   任务书要求 `web`，实际跑 `desktop`。`profiles/web/package.json` 的 `dependencies` 是**空的**；`superpowers`（1.3.0）装在 `desktop`。`oh-my-dsh` 虽然也在 desktop，但它是 `disabled: true`、与本流水线无关。
   - 若你要的是「流水线在 web profile 生效」→ 需要在 web profile 重装这两个插件，然后用 web profile 重启 harness。**我没有动**，因为那会改变你当前会话的运行环境。
   - 若 desktop 就是主力 → 任务书那句话应改为 desktop。台账已按事实写 `--profile desktop`，宪法 §6.2.1.13 记录了这次核查。

3. **阶段 3 硬闸抽问**：请开新会话问「这个项目的硬闸有哪些」，我答对才算通过。

4. **阶段 7 CI**：需要 remote（GitHub/GitLab）与 `.github/workflows/`。当前 `git remote -v` 为空。

### 建议但不擅自执行的

- **`100x judge` 型号**：跑 `/100x-setup` 选判官模型，层 3 行为轴从 UNREVIEWED 转可用。
- **Lean v4.34.0**：装了 `bend --verdict` 才可用，层 4 才能做形式化裁决（当前只有 `--check-only`）。
- **`.git/hooks/pre-commit` 层面禁 `--no-verify`**：当前强制点只在会话内 shell 工具上（`hook_pre_shell.py`）。补这一点要改 `.git/hooks`，需你同意。
- **存量 semgrep 命中**：`ops/`、`tmp/` 共 425 行 / 262 文件，走 `/audit` 而非提交闸门（在存量上误报一次，人就学会忽略闸门）。
- **`ops/cli_backends.py` 的 note 动词数没人背书（已两例实证，建议列入 `/audit`）**：
  本轮两次 MCP 活体调用（`mcp__restack__stack_list`）发现「note 自述」与 `verbs` 实际条数不符：

  | 后端 | note 自述 | 实际 `verbs` 键数 | 取证方式 |
  |---|---|---|---|
  | `cli-kuna` | 20 | **18** | MCP `tools`/`names` 长度 + 解析 `ops/cli_backends.py:425` 起的 `verbs` 字典，三路一致 |
  | `cli-idalib` | 27 | **28** | MCP `tools`/`names` 长度 + 解析同文件 `verbs` 字典，两路一致 |

  两例同形态 ⇒ 不是笔误，是「手抄的机器可核对事实没有人核对」（§6.2.1.11）。
  正确修法是给 `ops/cli_backends.py` 已有的 `selfcheck` 子命令加一条
  「note 里的 `N verbs` == `len(verbs)`」，挂进 `/audit` 周期跑，**不**进提交闸门
  （`ops/` 属存量，进闸门会在存量上常驻报红 → §6.2.1.5）。
  完整取证记录在 [verify/mcp-live-evidence.md](C:/Users/20484/Documents/Default%20Project/verify/mcp-live-evidence.md)。
- **`pre-commit run --all-files` 会因存量报红**：`tmp/mk_cff_control.py:14`、`tmp/jeb_crypto_scan.py:4`、`tmp/ida_crypto_scan.py:6`、`tmp/regress_idalib.py:4` 四处 `SyntaxWarning: invalid escape sequence`，以及 `tmp/agent-text-audit/probe.py:74` 的 `IndentationError`。那是存量，不是本轮改动。日常用 `pre-commit run`（staged）不受影响。

### 未覆盖能力的扩展位（不强行塞入）

- 性能优化、代码瘦身、harness 进化：留给 `100x` 与 `brainstorming`。
- 层 4 Bend 的完整能力：一旦引入支付/权限/账务模块，`/laws` + `bend-laws` 已就位。
- Go / Rust / TS 项目的 mutation：`go-mutesting` / `cargo-mutants` / `stryker` 已装但未接线，需要时按 `mutmut` 同模式接。

---

## 七、日常使用说明

### 什么时候用哪个

| 场景 | 用什么 |
|---|---|
| 开始一个新功能 / 改行为 | `brainstorming` → `writing-plans` → `executing-plans`（或 `/100x`） |
| 需求还含糊，别急着写 | `/grill-me` |
| 报 bug / 测试失败 | `systematic-debugging`（禁止直接猜修复） |
| 改完一轮代码 | `/verify`（层 1 + 层 2 全套） |
| 提交前 | 直接 `git commit` —— `pipeline-local-checks` + `pipeline-semgrep` 自动跑 |
| 合并前审查 | `/review` → `triage-review` 三轴（Standards / 行为 / Spec），**任一轴失败即失败** |
| 声称「完成」前 | `verification-before-completion`；附命令 + 输出 + 验证等级 |
| 每周 / 每月 | `/audit`（ocr scan + mutation + LAWS 回顾 + ledger stale） |
| 想升级某个组件 | `/upgrade-check` → `/pipeline-test` → 按下面手册 |
| 怀疑某闸门失效 | `python scripts/pipeline_contract_test.py --only <组>` |

### 升级时按什么手册（任务书第四部分，已落成可执行形式）

1. **升级前**：读 changelog；跑 `/upgrade-check` 生成可升级清单；**先快照** `python scripts/pipeline_snapshot.py save`。
2. **分批顺序（外围→核心）**：CLI 工具 → 技能 → 插件 → DSH 内核。每升一个跑该组契约测试，通过才升下一个；失败立即用台账里的回滚命令恢复。
3. **DSH 内核升级（最高风险）**：测试 profile 装新版 → 全量 `pipeline_contract_test.py` → 阶段 11 清单回归 → 才动主力 profile。
   **必查五个脆点**（按脆弱度）：① superpowers 的 bundle patch bootstrap → ② `hooks.json` 桥接（`@deepseek-ai/dsh-hooks-claude-code`，官方插件；**不是** OMD）→ ③ MCP 配置格式 → ④ 技能目录扫描与 SKILL.md frontmatter → ⑤ 插件 API。
4. **升级后**：全量契约测试 + 更新台账版本号 + 追加 `.dsh/pipeline-snapshots/changelog.md`。
5. **节奏**：每月查上游；新版发布后观察 3–7 天再升；不追最新。
6. **不用 `npx @deepseek-ai/dsh`**（会拉最新版造成版本漂移，且该包实测未发布到公共 npm）。日常用桌面安装包固定版本。
7. **流水线配置的任何修改走 git 提交**，commit message 注明动机。

### 三条最容易踩的

- **hook 写不出 `exit 2`**：DSH 把非零退出压成 1，而 `exit 1` 在 hook 协议里是「非阻塞」。必须 `exit 0` + stdout 上的 `permissionDecision: deny`（§6.2.1.1）。
- **协议通道必须纯 ASCII**（`ensure_ascii=True`），否则中文理由是乱码（§6.2.1.4）。
- **判据会在「一个属性坏了、另一个属性还绿」时静默失效**。新增判据必须配变异体 + 阴性对照，且 `SKIP` 不等于通过（§6.2.1.2）。
