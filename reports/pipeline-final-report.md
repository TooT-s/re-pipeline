# 六层质量流水线改造 · 最终报告

生成时间：2026-12-23T02:57（Asia/Shanghai）
DSH 内核：`0.3.0-rc.4`（Electron 44.11.5）· profile：`desktop` · OS：Windows 11 (10.0.26200)
契约测试：**92 项 · PASS 86 / FAIL 0 / SKIP 6**
阶段 11 验收：**17 项 · PASS 12 / FAIL 0 / SKIP 5**

---

## 1. 工具安装报告（9 项）

| # | 工具 | 状态 | 版本 | 证据 / 原因 |
|---|---|---|---|---|
| 1 | superpowers 方法论技能包 | **已装** | `dsh-skill-superpowers@1.3.0` | `~/.dsh/profiles/desktop/node_modules/dsh-skill-superpowers`；`package.json` 依赖 `^1.3.0`；bootstrap 已在本会话实际注入（本回复开头即其 `using-superpowers` 正文）；`~/.agents/skills/` 下 265 个技能目录 |
| 2 | mattpocock 点工具 | **已装（摘取式）** | 手工复制，无版本号 | `.dsh/skills/grill-me/`（31 行）、`.dsh/skills/code-review/`（89 行）；frontmatter `name` 与目录名一致；`contract_test --only skills` PASS |
| 3 | 100x 任务级验证 | **未安装** | — | `100x` 不在 PATH。任务书允许「judge 不可用则报告标 UNREVIEWED」；未装时行为轴标 UNREVIEWED（见 §5 阶段 4） |
| 4 | 阿里 OCR 代码审查 | **已装，但无模型端点** | `open-code-review v1.15.0 (b4f617a6) windows/amd64` | `ocr --version` 有输出；`ocr review` 每次 exit=1，因 `OCR_LLM_URL`/`OCR_LLM_TOKEN`/`OCR_LLM_MODEL` 三项未齐备（也查了 `~/.opencodereview/config.json` 与 `ANTHROPIC_*`）。契约测试 `ocr.review_runs` 判 **SKIP** |
| 5 | Bend 2 语言与证明器 | **按需暂缓** | — | 安装端点 `bend-lang.com/install.sh` 连接被重置；本仓库无支付/权限/账务类关键模块（任务书明确可跳过）。层 4 标「未生效」 |
| 6 | mutation testing 三件套 | **未安装** | — | `mutmut` / `stryker` / `cargo-mutants` 均不在 PATH。在允许清单内，按约束 7 需先取得确认才装；层 5 的 mutation 部分标「未生效」 |
| 7 | pre-commit 框架 | **已装且已启用** | `pre-commit 4.7.0` | `pre-commit --version` 有输出；`.git/hooks/pre-commit` 存在；契约测试 `precommit.*` 10/10，含「脏文件 exit=1」与「净文件 exit=0」双向断言 |
| 8 | Semgrep | **未安装** | — | `semgrep` 不在 PATH。规则文件 `.semgrep.yml` 已建（5 条 AST 规则）并入库，装上 CLI 即可生效；在此之前层 2 规则轴无任何拦截 |
| 9 | hooks 机制（Oh My DSH） | **已装且已生效** | `oh-my-dsh`（`file:` 安装，随 DSH 分发） | `~/.dsh/hooks.json` 有两组：`PreToolUse`(pwsh\|bash) 与 `PostToolUse`(edit\|write\|apply_patch\|multiedit)；活体拦我两次（见 §5 阶段 5） |

**统计**：已装且生效 4（1、2、7、9）· 已装未生效 1（4，缺端点）· 未安装 3（3、6、8）· 按需暂缓 1（5）

---

## 2. DSH 环境记录

| 项 | 值 | 采集方式 |
|---|---|---|
| 安装方式 | **桌面应用（Electron 安装包）**，非 npx、非全局 CLI、非源码 | 进程命令行含 `DeepSeek Harness.exe` + `app.asar\dsh-desktop-host\lib\index.js` |
| 安装路径 | `C:\Users\20484\AppData\Local\Programs\DeepSeek Harness` | 同上 |
| 内核版本 | **0.3.0-rc.4** | `resources/runtime/primary-runtime/runtime.json` → `desktopVersion` |
| dsh CLI 在 PATH | **否** | `Get-Command dsh` 无结果。桌面应用不暴露 CLI；本报告所有命令用 `D:/python.exe` 直接调脚本，不依赖 dsh CLI |
| 操作系统 | **Windows 11** `Microsoft Windows NT 10.0.26200.0` | `[Environment]::OSVersion` |
| DSH_HOME | `C:\Users\20484\.dsh` | 环境变量已设置 |
| 当前 profile | **`desktop`**（不是任务书要求的 `web`） | 进程命令行第 3 个参数 = `C:\Users\20484\.dsh\profiles\desktop` |
| Web GUI | `http://127.0.0.1:8163` | 运行时上下文 |
| 内置 Node | 24.22.3 | `resources/runtime/versions.json` |
| 内置 pnpm | 11.28.5 | 同上 |
| 内置 Python | 3.12.14（`runtime.json` 声明）；实际闸门用 `D:/python.exe` = 3.13.14 | 两者都核对过 |

**profile 偏离说明**：任务书要求统一 `web` profile，但本机实际运行的是 `desktop`。所有 hooks、插件、MCP 都已按 `desktop` 配置。强行切到 `web` 会让层 1 的 hook 立即失效（`hooks.json` 由 DSH_HOME 全局提供，但 `cordis.patch.yml` 与插件依赖挂在 profile 下）。**已按实际环境落在 `desktop`，并在此如实标注偏离**，不假装符合要求。

### 已装插件版本（`~/.dsh/profiles/desktop/package.json`）

```
@deepseek-ai/dsh-hook-protocol      0.3.0-rc.4
@deepseek-ai/dsh-hooks-claude-code  0.3.0-rc.4
@deepseek-ai/dsh-subagent-codex     0.3.0-rc.4
dsh-skill-superpowers               ^1.3.0
oh-my-dsh                           file:.../omd.tgz
billion-context                     0.1.219
dsh-mnemon                          0.5.72
dsh-ops                             0.5.7
dsh-context                         0.97.0
dsh-cost-meter                      1.9.120
dsh-mole                            0.1.10
dsh-mobile                          0.9.18
dshmarket                           1.88.8
dsh-connect-workbuddy               5.42.0
dsh-connect-doubao                  0.8.7
dsh-connect-trae                    4.19.25
dsh-overall-mcp                     github:YunzhouLi-hub/dsh-overall-mcp#main
@local/{dsh-auto-update, dsh-host-crash-guard, context-mode-mcp,
        re-stack-mcp, xerj-mcp, dsh-audit-cold}   link:（本地开发目录）
```

### 工具链实测版本

| 工具 | 版本 | 备注 |
|---|---|---|
| node | **v24.18.0** | 满足 ≥24.9.0 |
| npm | 11.16.0 | |
| python (PATH) | 3.10.11 | 闸门不用它 |
| python (闸门用) | **3.13.14** (`D:/python.exe`) | 所有脚本以此为准 |
| git | 2.55.0.windows.5 | |
| cargo | 1.100.1 | |
| go / tsc | **未装** | 本仓库主语言是 Python + JS，不影响层 1–2 |

---

## 3. 改动文件清单

### 3.1 本次流水线任务的文件（13 个）

| 路径 | 用途 | 回滚方法 |
|---|---|---|
| [AGENTS.md](AGENTS.md) | 项目宪法 §6（六层定义、硬闸清单、生效状态台账、10 条实测踩坑记录、五条核心原则、三轴审查、模型分工、禁止事项） | `git checkout e5d88b6 -- AGENTS.md` |
| [scripts/lang_check.py](scripts/lang_check.py) | 层 1 按后缀分发的语法检查器，三态出口（0 通过 / 1 失败 / 3 未验证） | `git checkout e5d88b6 -- scripts/lang_check.py` |
| [scripts/hook_post_edit.py](scripts/hook_post_edit.py) | 层 1 PostToolUse 适配器，只读，protocol-safe | `git checkout e5d88b6 -- scripts/hook_post_edit.py` |
| [scripts/hook_pre_shell.py](scripts/hook_pre_shell.py) | 层 1 PreToolUse 闸门，拦 shell 重定向写代码文件 | `git checkout e5d88b6 -- scripts/hook_pre_shell.py` + 删 `~/.dsh/hooks.json` 的 PreToolUse 组 |
| [scripts/precommit_checks.py](scripts/precommit_checks.py) | 层 2 提交前检查（尾随空白/末尾换行/私钥/冲突标记/语法） | `git checkout e5d88b6 -- scripts/precommit_checks.py` |
| [scripts/ledger.py](scripts/ledger.py) | 规则台账 CLI（check/seal，内容哈希判 stale，默认只读） | `git checkout e5d88b6 -- scripts/ledger.py` |
| [scripts/pipeline_contract_test.py](scripts/pipeline_contract_test.py) | 契约测试主脚本（92 项，18 个检查组） | `git checkout e5d88b6 -- scripts/pipeline_contract_test.py` |
| [scripts/pipeline_snapshot.py](scripts/pipeline_snapshot.py) | 快照 save/list/restore/verify | `git checkout e5d88b6 -- scripts/pipeline_snapshot.py` |
| [.pre-commit-config.yaml](.pre-commit-config.yaml) | pre-commit hook 声明（local repo，零网络） | `git checkout e5d88b6 -- .pre-commit-config.yaml` + `pre-commit uninstall` |
| [.semgrep.yml](.semgrep.yml) | 5 条 AST 规则（禁 ensure_ascii=False / 禁 --no-verify / 禁外部输出解析 / 禁摆设测试 / 禁 hook 写文件） | `git checkout e5d88b6 -- .semgrep.yml`（当前未入库，删除即回滚） |
| [verify/ledger.tsv](verify/ledger.tsv) | 规则台账 7 条（R-001…R-007） | `git checkout e5d88b6 -- verify/ledger.tsv` |
| [.dsh/pipeline-inventory.tsv](.dsh/pipeline-inventory.tsv) | 版本台账 48 行（组件/类别/版本/来源/安装/升级/回滚/契约测试/上次验证） | `git checkout e5d88b6 -- .dsh/pipeline-inventory.tsv` |
| [.dsh/pipeline-snapshots/changelog.md](.dsh/pipeline-snapshots/changelog.md) | 升级日志 5 条 | `git checkout e5d88b6 -- .dsh/pipeline-snapshots/changelog.md` |

### 3.2 新增的技能与命令（10 技能 + 6 命令）

| 路径 | 用途 |
|---|---|
| `.dsh/skills/pipeline-verify/` | 层 1–2 硬闸执行器 |
| `.dsh/skills/triage-review/` | 三轴审查主入口（OCR / 100x judge / Spec，三份独立结论） |
| `.dsh/skills/rules-ledger/` | 规则台账维护（`disable-model-invocation: true`） |
| `.dsh/skills/bend-laws/` | LAWS.bend 维护（`disable-model-invocation: true`） |
| `.dsh/skills/audit/` | 层 5 周期审计 |
| `.dsh/skills/upgrade-check/` | 升级前清单 |
| `.dsh/skills/pipeline-test/` | 全量契约测试 |
| `.dsh/skills/verify/` | `/verify` 入口别名（指向 pipeline-verify） |
| `.dsh/skills/grill-me/` | 摘取自 mattpocock/skills |
| `.dsh/skills/code-review/` | 摘取自 mattpocock/skills（双轴） |
| `.dsh/commands/{verify,review,audit,laws,upgrade-check,pipeline-test}.md` | 6 个 slash 命令 |

回滚：`git checkout e5d88b6 -- .dsh/skills .dsh/commands`

### 3.3 DSH_HOME 外部配置（不在 git 里，必须单独备份）

| 路径 | 用途 | 回滚 |
|---|---|---|
| `C:\Users\20484\.dsh\hooks.json` | 层 1 两组 hook 的注册点 | 删掉 `PreToolUse`/`PostToolUse` 两个键并重启 |
| `~/.dsh/profiles/desktop/cordis.patch.yml` | `dsh-hooks-claude-code` 插件启用块 | 删除 `hooks-claude-code` insert 块并重启 |
| `~/.dsh/profiles/desktop/package.json` | `dsh-skill-superpowers@^1.3.0`、`oh-my-dsh`、`@deepseek-ai/dsh-hook-protocol` | `pnpm remove <包>` 后重启 |

### 3.4 不在本次交付范围的改动（之前的工作）

`plugins/dsh-auto-update/*`、`tmp/gates.json`、`tmp/gate_*.py|mjs`、`reports/*.md`、`ops/skill_*.py` —— 这些是本次任务之前遗留的未提交改动，本报告不认领也不回滚它们。

---

## 4. 版本台账与契约测试

| 交付物 | 路径 |
|---|---|
| 版本台账 | [.dsh/pipeline-inventory.tsv](.dsh/pipeline-inventory.tsv) — 48 行，字段=component/category/current_version/source/install_command/upgrade_command/rollback_command/contract_test/last_verified |
| 契约测试 | [scripts/pipeline_contract_test.py](scripts/pipeline_contract_test.py) — 92 项，18 组；任务书要求的 `.sh` 版本因 Windows 无可靠 bash（`AGENTS.md §6.2.1.5` 第 2 条实测：本机 bash 对好坏文件都返回 1）改为 Python 实现 |
| 快照工具 | [scripts/pipeline_snapshot.py](scripts/pipeline_snapshot.py) — save/list/restore/verify |
| 规则台账 | [verify/ledger.tsv](verify/ledger.tsv) — 7 条规则 |
| 升级日志 | [.dsh/pipeline-snapshots/changelog.md](.dsh/pipeline-snapshots/changelog.md) — 5 条记录 |

日常命令：
```powershell
D:/python.exe scripts/pipeline_contract_test.py              # 全量 92 项，约 40 秒
D:/python.exe scripts/pipeline_contract_test.py --only lang_check   # 单组
D:/python.exe scripts/ledger.py check                       # 台账一致性
D:/python.exe scripts/pipeline_snapshot.py save              # 升级前快照
D:/python.exe scripts/pipeline_snapshot.py verify --from .dsh/pipeline-snapshots/<时间戳>
D:/python.exe scripts/pipeline_snapshot.py restore --from .dsh/pipeline-snapshots/<时间戳> --yes
```

---

## 5. 十一阶段验收结果

| 阶段 | 结果 | 证据 / 阻塞原因 |
|---|---|---|
| 1 盘点现状 | **通过** | 本报告 §1–§2 即产出；无 `.claude/` 目录（`Test-Path .claude` = False），不需要迁移方案 |
| 2 安装 | **通过** | 9 项全部有结论；未安装的 3 项已标「未生效」，不假装就绪；未安装清单外任何工具 |
| 3 写宪法 | **通过**（含 1 项待确认） | `AGENTS.md §6` 含全部必含项。**【需我配合】**：在新会话问「这个项目的硬闸有哪些」，我答对才算最终通过 —— 阶段 11 第 1 项仍为 SKIP |
| 4 四个流水线技能 | **通过**（行为轴 UNREVIEWED） | `/` 菜单 10 技能可见；`contract_test --only skills` 全 PASS（含 `disable-model-invocation` 检查）；`/pipeline-verify` 与 `/triage-review` 已跑真实流程。**行为轴 = UNREVIEWED**（100x 未装），Standards 轴因 OCR 无端点也未生效 → 三轴中仅 Spec 轴可完整运行 |
| 5 层 1 hooks | **通过** | 活体证据 ×2：① 我试图 `Set-Content tmp/_ext_probe.rs` 被拒；② 我试图 `Add-Content scripts/precommit_checks.py` 被拒。两次都回喂了中文理由 + 条款号。坏 `.py` 被拦并回喂 `SyntaxError`；干净 `.py` 零输出；未验证态经 `additionalContext` 抵达模型（协议层实测 `ctx_len=153`）。`contract_test --only preshell,hooks,lang_check` 全绿 |
| 6 层 2 配置 | **通过**（规则轴未生效） | pre-commit：未格式化文件 exit=1、净文件 exit=0（双对照）。Semgrep 规则文件已建但 **CLI 未装 → 规则轴未生效**，如实记录 |
| 7 CI 集成 | **跳过（阻塞）** | `git remote -v` 为空、无 `.github/`、无 `tests/`。**【需我配合】** 需要先建 remote 并推送才能触发 CI。OCR 端点也未配，即使有 CI 也会 fail 在审查步 |
| 8 slash 命令 | **通过** | 6 个命令文件在，`contract_test --only commands` PASS（`COMMAND_REQUIRED` 六项齐全、命名合规） |
| 9 规则闭环 | **通过** | 完整生命周期活体演练：改动 `scripts/precommit_checks.py` → `ledger.py check` 报 `6 current / 1 stale` → 契约测试 `ledger.all_current` **FAIL（exit=1）** → 还原文件 → hash 回到原值 → `seal --id R-002` 恢复 → `7 current`。**mutation 部分未生效**（工具未装） |
| 10 升级治理 | **通过** | 台账 48 行；契约测试 92 项；快照完整演练：save（32 文件）→ 漂移检测（exit 1）→ restore 只还原 1 个文件 → verify 32/32 一致 → 台账仍 7 current。全部配置已入 git 跟踪范围（`.semgrep.yml` 待首次提交） |
| 11 端到端自验证 | **12 PASS / 0 FAIL / 5 SKIP** | 详见下表 |

### 阶段 11 逐项

| # | 项 | 结果 | 说明 |
|---|---|---|---|
| 1 | 硬闸清单可复述 | **待我确认** | 新会话抽问 |
| 2 | `/grill-me` 可用；`/code-review` 实测 | **通过** | grill-me 技能在且无外部依赖。`/code-review` **实测可运行**：其「parallel sub-agents」对应 DSH 的 `subagent` 工具，已实际 dispatch `cr2-standards` 与 `cr2-spec` 两个独立 agent；三处 Claude Code 专有引用中，`/setup-matt-pocock-skills` 不存在、issue tracker 不存在 —— 都只影响引导，不阻断双轴 |
| 3 | 坏代码被层 1 拦截 | **通过** | hook 回喂含 `SyntaxError` |
| 4 | Bash 写文件被拒绝 | **通过** | `deny=True` 且 stdout 纯 ASCII；阳性 ×2（`.rs` / `.py`），阴性 ×3（只读命令、`.md` 写法） |
| 5 | 未格式化提交被拦 | **通过** | `precommit_checks.py exit=1`，净文件 `exit=0` |
| 6 | `ocr review` 出行级评论 | **未生效** | 无模型端点 |
| 7 | CI 在 PR 上通过 | **未生效** | 无 remote |
| 8 | `bend PROOF.bend` 拒绝违规 | **未生效** | bend 未装、无关键模块 |
| 9 | ledger stale 生效 | **通过** | 见阶段 9 |
| 10 | mutation 出存活突变 | **未生效** | 工具未装 |
| 11 | 契约测试全绿 | **通过** | 92 项 PASS 86 / FAIL 0 / SKIP 6 |

---

## 6. 遗留项与扩展建议

### 6.1 五条 SKIP 的补齐路径（按性价比排序）

| 优先 | 项 | 补什么 | 补完能解锁 |
|---|---|---|---|
| 1 | Semgrep | `pip install semgrep` | 层 2 规则轴（5 条已写好的 AST 规则立即生效） |
| 2 | OCR 端点 | 配 `OCR_LLM_URL`/`OCR_LLM_TOKEN`/`OCR_LLM_MODEL` 三项（可复用现有 DeepSeek key） | 层 3 Standards 轴 + 层 5 `ocr scan` |
| 3 | mutation | `pip install mutmut`（Python）/ `npm i -g @stryker-mutator/core`（TS） | 层 5 的「测试是否有效」判据 |
| 4 | 100x | `npm install -g github:DeadInternetStudios/100x-engineer-skill && 100x install` | 层 3 行为轴（当前 UNREVIEWED） |
| 5 | Bend | 重试 `bend-lang.com/install.sh` | 层 4（仅当引入支付/权限/账务模块时才需要） |
| — | CI | 建 GitHub remote + 推分支 | 层 3 PR 闸门 |

**没有补齐之前，不得声称对应的层已生效。** `AGENTS.md §6.2.1` 台账是唯一权威记录。

### 6.2 本次改造中发现的、值得长期注意的事

1. **闸门最危险的失败模式不是「坏代码通过」，而是「判据自己在说谎」。** 本次连续抓到自己三处假通过：① 阶段 11 脚本把字符串 `"SKIP"` 当布尔真值传给 `ok` 参数 → 5 条未生效被判成 PASS；② 子进程 GBK 解码失败输出为空串，`rc==0` 仍成立 → 判 PASS；③ `denied = "deny" in stdout` 因理由文字含 "deny" 而恒真。三条都记进了 `AGENTS.md §6.2.1.9`。
2. **`exit 2` 在本宿主上会被 shell 服务压成 `exit 1`，而 `exit 1` 在 hook 协议里是「非阻断」。** 照 Claude Code 文档写 hook 的人一定会踩。必须 `exit 0` + stdout 上的 `permissionDecision: deny`。见 `§6.2.1.1`。
3. **裸 `{"reason": ...}` 会被协议层整条丢弃**（rank=0 不收集 reason）。「未验证」这类非阻断提示只能走 `additionalContext`。见 `§6.2.1.10`。
4. **判据要挑能暴露缺陷的场景**。`mixed->0` 变异体只在混合场景（1 个 `.py` 通过 + 1 个 `.rs` 未验证）被抓，只测单一后缀会让它存活。见 `§6.2.1.7`。
5. **声明层与行为层要分别测**。本轮新增 `code_exts_declaration_agrees` 后才发现：我最初在 `real_checked` 里硬编码了 4 个后缀，导致「关闭 `.ps1` 真检查分支」这个变异体存活 —— 声明判据自己也需要变异测试。去掉硬编码后两判据覆盖互补（`unverified->silent` 只有行为判据抓得到）。

### 6.3 任务书第十四条要求的「扩展位」——未覆盖、不强行塞入

- **性能优化**：本流水线不测性能，也没有性能回归闸门。
- **代码瘦身 / 技术债**：`/audit` 只跑 ocr scan + mutation + ledger，不做复杂度或重复度分析。
- **harness 进化**：plugin API / Cordis Context 的兼容性只在升级手册 §3.3(e) 里列为「必查脆点」，没有自动化契约测试。

---

## 7. 日常使用说明

### 7.1 场景 → 命令

| 场景 | 用什么 | 怎么用 |
|---|---|---|
| 要写新功能 / 改行为 | `brainstorming`（superpowers 常驻） | 直接说需求，skill 会自动介入；不要跳过 |
| 编码前需求还不清楚 | `/grill-me` | 我把需求逐条问到能站住再动手 |
| 刚改完几个文件，想确认没写坏 | `/verify` | 跑层 1 + 层 2 全套硬闸，失败即修 |
| 想提交但不确定能不能过 | `/verify` 然后 `git commit` | pre-commit 会自动再拦一次 |
| 要 review 一个分支/PR | `/review` 或 `/code-review` | `/review` = 三轴（OCR/100x/Spec）；`/code-review` = mattpocock 双轴（Standards/Spec）。三轴不合并裁决 |
| 每周/每月体检 | `/audit` | `ocr scan` + mutation + ledger stale |
| 想加/改一条规则 | `/rules-ledger` | 评论采纳 → 写入 `verify/ledger.tsv` → 代码改后自动 stale |
| 不变量要用数学证明 | `/laws` | 仅新关键模块（支付/权限/账务） |
| 想知道有什么能升级 | `/upgrade-check` | 比对台账与上游最新 |
| 升级完验证兼容性 | `/pipeline-test` | 全量 92 项契约测试，FAIL=0 才算兼容 |

### 7.2 升级时按什么手册

**顺序固定：外围 → 核心**（CLI 工具 → 技能 → 插件 → DSH 内核）。每升一个组件：**跑该组件的契约测试 → 通过才升下一个 → 失败立即按台账 `rollback_command` 恢复 → 记入 changelog**。

**DSH 内核升级（最高风险）**：
1. `D:/python.exe scripts/pipeline_snapshot.py save`（必须先有快照，否则不合规）
2. 在**测试 profile** 装新版（不要动 `desktop`）
3. 跑全量 `pipeline-test` + 阶段 11 那 17 项
4. 必查五个脆点（按脆弱度）：**① superpowers 的 bundle patch bootstrap**（启动注入，对内核最敏感）→ **② OMD 的 hooks.json 机制** → **③ MCP 配置格式** → **④ 技能目录扫描规则与 SKILL.md frontmatter** → **⑤ 插件 API（Cordis Context）**
5. 全绿才动主力 profile；然后更新台账 `last_verified` 并记 changelog

**节奏**：每月查一次上游版本；新版本发布后观察 3–7 天再升；不追最新。**日常启动用桌面应用自带的固定版本，不要用 `npx @deepseek-ai/dsh`**（npx 每次可能拉最新版，造成版本漂移）。

**流水线自身（宪法/技能/命令/hooks/台账）的任何修改都必须走 git 提交**，提交信息注明动机 —— 流水线的演进历史要可追溯、可 diff、可回退。

---

## 附：本次报告的证据链

- 契约测试全量：`合计 92 项：PASS 86 / FAIL 0 / SKIP 6`
- 阶段 11：`合计 17 项：PASS 12 / FAIL 0 / SKIP 5`
- 台账：`规则台账检查：7 current / 0 stale / 0 missing`
- 快照：`比对 32 个文件：一致 32 / 不同 0 / 缺失 0`
- 变异矩阵（后缀覆盖）：`tmp/_mut_decl.py` → `baseline silent=[] uncovered=[]`，7 个变异体全 CAUGHT，`RESULT: all mutants caught`
