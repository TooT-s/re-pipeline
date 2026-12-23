# 六层质量流水线 · 改造最终报告

生成时间：2026-12-23 06:56（Asia/Shanghai）
仓库：`C:\Users\20484\Documents\Default Project`
HEAD：`986e6c9`

---

## 一、工具安装报告（9 项）

| # | 工具 | 状态 | 版本 | 证据 |
|---|---|---|---|---|
| 1 | superpowers（层 0 底座） | **已装** | 1.3.0 | `~/.dsh/profiles/desktop/node_modules/dsh-skill-superpowers`；bootstrap 已注入本会话 system prompt（`using-superpowers` 全文在开头）；`superpowers.installed` / `superpowers.bootstrap` PASS |
| 2 | grill-me / code-review | **已装（摘取式）** | 上游 main | `.dsh/skills/grill-me/SKILL.md`、`.dsh/skills/code-review/SKILL.md` 均在；`dsh.skill.root` PASS（10 技能可列） |
| 3 | 100x | **已装** | 0.1.10 | `100x --version` → `0.1.10`；14 技能已链到 `~/.agents/skills`。**judge 未选型号 → UNREVIEWED** |
| 4 | 阿里 OCR | **已装，未接入模型** | v1.15.0 (b4f617a6) | `ocr --version` 有输出；`ocr review` 必 exit 1（端点三项未齐备）；`ocr scan --preview` exit=0 可用 |
| 5 | Bend 2 | **未装（按需暂缓）** | — | 安装端点 `bend-lang.com/install.sh` SSL 握手失败；本工作区无支付/权限/账务类模块 |
| 6 | mutation 三件套 | **未装** | — | `cargo-mutants` / `go-mutesting` / `stryker` / `mutmut` 全部不在 PATH。清单指定的三件套只覆盖 Rust/Go/TS，本工作区自有代码是 Python |
| 7 | pre-commit | **已装并接入** | 4.7.0 | `pre-commit --version`；`.pre-commit-config.yaml` 已声明 `pipeline-local-checks` + `pipeline-semgrep`，实测拦未格式化文件 exit=1 |
| 8 | Semgrep | **已装并接入** | 1.190.0 | `semgrep --version`；装在 Python 3.10（与 `D:/python.exe` 3.13 不相通），5 条规则 |
| 9 | hooks 机制（OMD） | **已装并生效** | 0.3.0-rc.4（hook-protocol） | `~/.dsh/hooks.json` 在；`hook_post_edit.py` 三态出口实测；`hook_pre_shell.py` 39/39 |

### 未生效项与原因（不假装就绪）

- **Bend（层 4）**：装不上 + 无需装。
- **mutation（层 5 的一部分）**：清单给的三个工具与本工作区语言不匹配；Python 等价物 `mutmut` 在允许清单内但需用户确认后才能装。
- **OCR 审查（层 3 Standards 轴）**：CLI 在，无模型端点。`ocr scan` 可用但 `ocr review` 不可用。
- **100x judge（层 3 行为轴）**：技能在，判官模型未选 → UNREVIEWED。
- **CI（层 3 PR）**：无 remote、无 `.github/`、无 `tests/`。

---

## 二、DSH 环境记录

| 项 | 值 |
|---|---|
| 安装方式 | 桌面安装包（Electron），`C:\Users\20484\AppData\Local\Programs\DeepSeek Harness` |
| 内核版本 | `@deepseek-ai/dsh-desktop-runtime@0.3.0-rc.4`（从 `app.asar` 头部按 ASAR 偏移取出；Electron 44.11.5） |
| `dsh` CLI 在 PATH | **否**。`npx @deepseek-ai/dsh` 也失败（`ETARGET No matching version found`）——该包未发布到公共 npm |
| **活跃 profile** | **`desktop`**（`$env:DSH_PROFILE`，由 harness 进程注入；注册表 User/Machine 均无此变量） |
| 任务书要求 profile | `web` —— **与实际不符，见 §六** |
| `DSH_HOME` | `C:\Users\20484\.dsh` |
| 操作系统 | Windows（PowerShell 7；hook 需 PowerShell 版） |
| Node | v24.18.0（≥ 24.9.0 要求满足） |
| Python | `D:/python.exe` 3.13（semgrep 另在 3.10） |
| OS 分支说明 | Windows 下 hook 走 PowerShell，无 WSL 依赖 |

### 各插件版本（desktop profile，节选与本流水线相关的）

| 插件 | 版本 |
|---|---|
| `dsh-skill-superpowers` | ^1.3.0 |
| `oh-my-dsh` | file: `Temp/omd.tgz` |
| `@deepseek-ai/dsh-hook-protocol` | 0.3.0-rc.4 |
| `@deepseek-ai/dsh-hooks-claude-code` | 0.3.0-rc.4 |
| `billion-context` | 0.1.219 |
| `dsh-mnemon` | 0.5.72 |

---

## 三、改动文件清单（路径 + 用途 + 回滚）

| 路径 | 用途 | 回滚 |
|---|---|---|
| [AGENTS.md](C:/Users/20484/Documents/Default%20Project/AGENTS.md) | 项目宪法 §6：六层硬闸、生效台账、13 个实测坑 | `git revert 7c160c4`（§6.2.1.13）或 `git checkout e5d88b6 -- AGENTS.md` |
| [scripts/pipeline_contract_test.py](C:/Users/20484/Documents/Default%20Project/scripts/pipeline_contract_test.py) | 契约测试，20 组 143 项 | `git checkout a66fc1f^ -- scripts/pipeline_contract_test.py` |
| [scripts/hook_post_edit.py](C:/Users/20484/Documents/Default%20Project/scripts/hook_post_edit.py) | 层 1 编辑时闸门（PostToolUse） | `git checkout e5d88b6 -- scripts/hook_post_edit.py` |
| [scripts/hook_pre_shell.py](C:/Users/20484/Documents/Default%20Project/scripts/hook_pre_shell.py) | 层 1 写入口闸门（PreToolUse，禁 Bash 重定向写代码 + 禁跳闸门开关） | 同上 |
| [scripts/lang_check.py](C:/Users/20484/Documents/Default%20Project/scripts/lang_check.py) | 按后缀分发只读语法检查，三态优先级 失败>未验证>通过 | 同上 |
| [scripts/precommit_checks.py](C:/Users/20484/Documents/Default%20Project/scripts/precommit_checks.py) | 层 2 本地检查本体 | 同上 |
| [scripts/gate_semgrep.py](C:/Users/20484/Documents/Default%20Project/scripts/gate_semgrep.py) | 层 2 规则轴 wrapper（只依赖退出码） | 同上 |
| [scripts/ledger.py](C:/Users/20484/Documents/Default%20Project/scripts/ledger.py) | 规则台账（code_hash 驱动 stale） | 同上 |
| [scripts/pipeline_snapshot.py](C:/Users/20484/Documents/Default%20Project/scripts/pipeline_snapshot.py) | 快照 save/verify/restore | 同上 |
| [.pre-commit-config.yaml](C:/Users/20484/Documents/Default%20Project/.pre-commit-config.yaml) | 层 2 两个 hook | `git checkout e5d88b6 -- .pre-commit-config.yaml` |
| [.semgrep.yml](C:/Users/20484/Documents/Default%20Project/.semgrep.yml) | 5 条规则（AST 模式，非正则） | 同上 |
| [verify/ledger.tsv](C:/Users/20484/Documents/Default%20Project/verify/ledger.tsv) | 7 条规则台账 | 同上 |
| [.dsh/pipeline-inventory.tsv](C:/Users/20484/Documents/Default%20Project/.dsh/pipeline-inventory.tsv) | 版本台账 42 行 × 9 列 | 同上 |
| `.dsh/skills/`（10 个） | pipeline-verify / triage-review / rules-ledger / bend-laws / audit / upgrade-check / pipeline-test / verify / grill-me / code-review | `rm -r .dsh/skills/<name>` |
| `.dsh/commands/`（6 个） | /verify /review /audit /laws /upgrade-check /pipeline-test | `rm .dsh/commands/<name>.md` |
| `~/.dsh/hooks.json` | hook 注册（在 DSH_HOME，不在仓库） | 从 `.dsh/pipeline-snapshots/<date>/dsh-home/hooks.json` 恢复 |
| `~/.dsh/profiles/desktop/cordis.patch.yml` | 插件与 MCP insert 块 | 同上 `dsh-home/cordis.patch.yml` |
| [tmp/stage11_verify.py](C:/Users/20484/Documents/Default%20Project/tmp/stage11_verify.py) | 阶段 11 验收脚本 17 项 | `git checkout e5d88b6 -- tmp/stage11_verify.py` |
| [reports/pipeline-final-report.md](C:/Users/20484/Documents/Default%20Project/reports/pipeline-final-report.md) | 本报告 | 删除即可 |

### 本轮新增的两次提交

| commit | 内容 | 回滚 |
|---|---|---|
| `a66fc1f` | R-005 机器化：AST 数据流判据 6 项 + 台账反方向 `groups_registered` | `git revert a66fc1f` |
| `7c160c4` | `dsh.active_profile` 判据 + AGENTS.md §6.2.1.13 | `git revert 7c160c4` |
| `fc07297` / `986e6c9` | 两次 changelog 记录 | `git revert` |

---

## 四、版本台账与契约测试脚本

- **版本台账**：[.dsh/pipeline-inventory.tsv](C:/Users/20484/Documents/Default%20Project/.dsh/pipeline-inventory.tsv) — 42 行 × 9 列（组件 / 类别 / 当前版本 / 来源地址 / 安装命令 / 升级命令 / 回滚命令 / 契约测试命令 / 上次验证日期）
- **契约测试**：[scripts/pipeline_contract_test.py](C:/Users/20484/Documents/Default%20Project/scripts/pipeline_contract_test.py) — 20 组 143 项，`--only <组>` / `--full`
  - 组名：`dsh` `superpowers` `hooks` `preshell` `lang_check` `precommit` `ocr` `ledger` `snapshot` `mcp` `toolchain` `plugins` `skills` `commands` `inventory` `bend` `mutation` `semgrep` `100x` `rule_discipline` `doc_counts`
- **快照**：`python scripts/pipeline_snapshot.py save | verify --from <dir> | restore --from <dir>`（目录 `.dsh/pipeline-snapshots/<ISO时间>/`，被 `.gitignore:224` 忽略 = 本地回滚点，设计如此）
- **升级日志**：[.dsh/pipeline-snapshots/changelog.md](C:/Users/20484/Documents/Default%20Project/.dsh/pipeline-snapshots/changelog.md)

---

## 五、十一阶段验收结果

| 阶段 | 结果 | 证据 / 残留 |
|---|---|---|
| 1 盘点现状 | **通过** | DSH 0.3.0-rc.4 桌面版、profile=desktop、DSH_HOME 已设、node v24.18.0；`.claude/` 不存在（无需走迁移方案）；无技能重名 |
| 2 安装 | **部分通过** | 6 装 3 不装（bend 按需暂缓、mutation 语言不匹配、OCR 已装缺端点）。详见 §一 |
| 3 写宪法 | **自验通过，待你确认** | §6 已写入 46804 B；**「新会话抽问硬闸」需你操作**（SKIP） |
| 4 四个流水线技能 | **通过** | 10 技能可列；`/pipeline-verify`、`/triage-review` 实跑过；`/code-review` 由 `triage-review` 承担双轴（DSH 无 Claude Code sub-agent 语法） |
| 5 层 1 hooks | **通过** | 坏 `.ts` 触发 hook 回喂；`Set-Content` 写代码被拒并回喂中文理由；三态出口实测 |
| 6 层 2 配置 | **通过** | 未格式化文件 exit=1；`precommit.*` 10/10；semgrep 11/11 |
| 7 CI 集成 | **跳过（前置不具备）** | 无 remote / 无 `.github/` / 无 `tests/` —— **需你提供仓库与远端** |
| 8 slash 命令 | **通过** | 6 个命令在 `.dsh/commands/` |
| 9 规则闭环 + 审计 | **部分通过** | ledger 生命周期走通（R-005 三轮 stale→重验→seal 实测）；`/audit` 的 mutation 分支缺工具 |
| 10 升级治理 | **通过** | 台账 42 行双向判据；契约测试 143 项；快照 save/verify/restore 三臂实测（含漂移检出）；全部配置进 git |
| 11 端到端自验 | **12 PASS / 0 FAIL / 5 SKIP** | 5 条 SKIP：新会话抽问（需你）、ocr 出行级评论（无端点）、CI（无 remote）、bend（未装）、mutation（未装） |

### 阶段 11 逐项

| # | 项 | 结果 | 证据 |
|---|---|---|---|
| 1 | 硬闸清单可复述 | **待你确认** | — |
| 2 | /grill-me 可用；/code-review 按实测处理 | **通过** | 两技能均在 `.dsh/skills/`；`code-review` 的双轴能力由 `triage-review` 承担并如实记录 |
| 3 | 坏代码被层 1 拦截 | **通过** | 植入 `SyntaxError` → `decision:deny` 且回喂报错 |
| 4 | Bash 写文件被拒 | **通过** | `Set-Content tmp/live_block_test.py` 被拒 + 中文理由 |
| 5 | 未格式化提交被拦 | **通过** | `pipeline-local-checks` exit=1（脏）/ exit=0（净，阴性对照） |
| 6 | ocr review 出行级评论 | **SKIP** | 无端点 |
| 7 | CI 在 PR 上通过 | **SKIP** | 无 remote |
| 8 | bend PROOF.bend 拒绝违规 | **SKIP** | bend 未装 |
| 9 | ledger stale 生效 | **通过** | R-005 三次实测 stale：改 `pipeline_contract_test.py` → `6 current / 1 stale` → 重验 → `7 current` |
| 10 | mutation 出存活突变 | **SKIP** | 工具未装 |
| 11 | 契约测试全绿 | **通过** | 143 项 PASS 137 / FAIL 0 / SKIP 6 |

---

## 六、遗留项与下一步建议

### 必须由你决定或操作的（4 项）

1. **profile 与任务书不符（最重要的发现）**
   任务书要求 `web`，实际跑 `desktop`。`profiles/web/package.json` 的 `dependencies` 是**空的**；`superpowers`（1.3.0）与 `oh-my-dsh` 都装在 `desktop`。
   - 若你要的是「流水线在 web profile 生效」→ 需要在 web profile 重装这两个插件，然后用 web profile 重启 harness。**我没有动**，因为那会改变你当前会话的运行环境。
   - 若 desktop 就是主力 → 任务书那句话应改为 desktop。

2. **阶段 3 硬闸抽问**：请开新会话问「这个项目的硬闸有哪些」，我答对才算通过。

3. **阶段 7 CI**：需要 remote（GitHub/GitLab）与 `.github/workflows/`。当前 `git remote -v` 为空。

4. **mutation 工具**：清单三件套只覆盖 Rust/Go/TS，本工作区自有代码是 Python。建议装 `mutmut`（在允许清单内，`pip install mutmut`），改挂 `/audit`。**需你确认命令**。

### 建议但不擅自执行的

- **OCR 模型端点**：配 `OCR_LLM_URL` / `OCR_LLM_TOKEN` / `OCR_LLM_MODEL`（可指向 DeepSeek 兼容地址复用现有 key），层 3 Standards 轴即生效。契约测试 `ocr.*` 会自动从 SKIP 转 PASS。
- **100x judge 型号**：跑 `/100x-setup` 选判官模型，层 3 行为轴从 UNREVIEWED 转可用。
- **`.git/hooks/pre-commit` 层面禁 `--no-verify`**：当前强制点只在会话内 shell 工具上。补这一点要改 `.git/hooks`，需你同意。
- **`reports/` 下 `ops/`、`tmp/` 共 425 行 / 262 文件的存量化 semgrep 命中**：走 `/audit` 而非提交闸门（在存量上误报一次，人就学会忽略闸门）。

### 未覆盖能力的扩展位（不强行塞入）

- 性能优化、代码瘦身、harness 进化：留给 `100x` 与 `brainstorming`。
- 层 4 Bend：一旦引入支付/权限/账务模块，`/laws` + `bend-laws` 已就位。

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

1. **升级前**：读 changelog；跑 `/upgrade-check`（`--only upgrade-check`）生成可升级清单；**先快照** `python scripts/pipeline_snapshot.py save`。
2. **分批顺序（外围→核心）**：CLI 工具 → 技能 → 插件 → DSH 内核。每升一个跑该组契约测试，通过才升下一个；失败立即用台账里的回滚命令恢复。
3. **DSH 内核升级（最高风险）**：测试 profile 装新版 → 全量 `pipeline_contract_test.py` → 阶段 11 清单回归 → 才动主力 profile。
   **必查五个脆点**（按脆弱度）：① superpowers 的 bundle patch bootstrap → ② OMD 的 `hooks.json` → ③ MCP 配置格式 → ④ 技能目录扫描与 SKILL.md frontmatter → ⑤ 插件 API。
4. **升级后**：全量契约测试 + 更新台账版本号 + 追加 `.dsh/pipeline-snapshots/changelog.md`。
5. **节奏**：每月查上游；新版发布后观察 3–7 天再升；不追最新。
6. **不用 `npx @deepseek-ai/dsh`**（会拉最新版造成版本漂移，且该包实测未发布到公共 npm）。日常用桌面安装包固定版本。
7. **流水线配置的任何修改走 git 提交**，commit message 注明动机。

### 三条最容易踩的

- **hook 写不出 `exit 2`**：DSH 把非零退出压成 1，而 `exit 1` 在 hook 协议里是「非阻塞」。必须 `exit 0` + stdout 上的 `permissionDecision: deny`。
- **协议通道必须纯 ASCII**（`ensure_ascii=True`），否则中文理由是乱码。
- **判据会在「一个属性坏了、另一个属性还绿」时静默失效**。新增判据必须配变异体，且 `SKIP` 不等于通过。
