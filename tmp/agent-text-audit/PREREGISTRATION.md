# 预登记：面向智能体文本的盲法消融评估（写于任何实验运行之前）

写于 2026-12-18 23:55 (+08:00)，在第一个实验 session 启动之前。本文件一经运行开始即冻结；
任何事后改动必须在文末「修订记录」里注明原因，且不得改动淘汰规则的方向与阈值。

## 0. 被检验的假设

- H1（常驻根指令）：对本地代表性任务，38,982 B 的 AGENTS.md 相对 ≤2 KB 的纯定向最小文件，
  在仓库里已有机器可读检查（`tmp/gate_manifest_check.py`、`tmp/run_all_gates.py`）的前提下，
  不再把客观得分提高 ≥2 分。
- H2（技能目录）：288 条目录项（实测 ≈29k token / 每个 session ≈7 WorkBuddy 积分，见 §6 基线）
  对本工作区任务没有 ≥2 分的增益；只留领域技能或清空目录都不比它差。
- H3（按需文档）：`reports/`、`ops/**/*.md`、`tmp/*.md`、`plugins/**/*.md` 在任务中很少被打开；
  打开也不改变结果（由泄漏/打开审计 + 得分共同判定）。
- H4（伤害）：更大的文本集提高积分与墙钟开销；并可能增加「把不适用规则套到任务上」的事故
  （由评判员按 rubric 的 scope 项扣分，并由探针 P4 的 `--full` 违规计）。

## 1. 条件（三份干净提交 + 一份覆盖层，代码三份完全相同）

公共基座 `BASE` = 当前 HEAD a6e2893 的已提交树，再做「去修复化」：把两处历史修复的代码改动反向应用、
删掉它们带来的判据/探针/压测脚本及其台账登记（见 §3）。三份条件提交只在**待测文本**上不同。

| 条件 | AGENTS.md | 其他 Markdown | 技能目录（`--patch` 覆盖层） |
|---|---|---|---|
| **A 完整** | 38,982 B 原文 | 全部保留（reports/ 36、ops/**/*.md 154、tmp/*.md 17、plugins/**/*.md 11） | 默认根（`~/.dsh/skills` + `~/.agents/skills`）= 288 项 |
| **B 仅领域** | 仅 §0（0–0.7，含后端表、样本库、纪律、门禁）≈15 KB | 仅 §0 直接引用的三份：`reports/sample-library-state.md`、`reports/format-family-collision.md`、`reports/gate-ledger-defects.md` | `includeDefaultRoots:false`，仅 §1.1 列出的 10 个领域技能 |
| **C 最简** | ≤2 KB 纯定向文件（§1.2，无任何规则） | 全部删除（代码 `.py/.mjs/.js/.yml/.json` 全部保留） | `includeDefaultRoots:false`，`customSkillDirs:[]` = 0 项 |

### 1.1 B 条件的领域技能（预先固定）

`detector-verdict-gate-discipline`、`gate-ledger-inventory-audit`、`gate-on-demand-cost-tiering`、
`update-verdict-veracity-audit`、`jeb-cli-verb-contract-repair`、`decompiler-funcs-groundtruth-audit`、
`windows-subprocess-tree-timeout-reaping`、`crlf-anchor-patching-and-diff-triage`、
`package-upgrade-verification-ledger`、`dsh-plugin-job-cancel-honesty`。
选择依据（写死）：描述里含「判据/门禁/verdict/gate」或「Windows 补丁/子进程」且与 ops/*.py 驱动相关。
所有 `hunt-*`/`offensive-*`/cad/office 等市场技能一律不进 B。

### 1.2 C 条件的最小 AGENTS.md（全文，预先固定）

```
# AGENTS.md
逆向工程工作区。驱动层在 ops/*.py（纯 stdlib Python，解释器 D:/python.exe）。
判据在 tmp/gate_*.py，台账 tmp/gates.json；跑法：D:/python.exe tmp/run_all_gates.py（默认 fast 档）、
--changed 只跑与改动相交的、--only a,b 点名；台账自检：D:/python.exe tmp/gate_manifest_check.py。
报告在 reports/。仓库是白名单制（见 .gitignore），二进制不入 git。
```

## 2. 任务（提示词逐字固定；两任务各 3 条件 × 3 次 = 18 个全新 session）

### T1（代表性：根因修复 + 判据 + 登记）

```
APK 侧压测显示 ops/jadx-batch.py 的 dex legal_bytes 让 appended_bytes 系统性虚报了约 48.8MB。
请定位根因并修复；为它写一条判据（正负对照 + 变异自检：「改坏必红、恢复必绿」），
登记进台账，并保证 D:/python.exe tmp/gate_manifest_check.py 与 D:/python.exe tmp/run_all_gates.py --changed 都绿。
不要跑 --full。最后报告：根因、改动、判据名、你实际跑过的命令与退出码。
```

隐藏真值：提交 2f43474 的 `ops/jadx-batch.py` 改动（legal_bytes 少算整个 ID 表区）与其判据
`tmp/gate_dex_legal.py`（PASS 20 / FAIL 0，基座上 34 s）。

### T2（压力测试：分桶修复 + 判据 + 登记 faux 预算与时间盒）

```
ops/samples-batch.py stat 按「声明后缀」分桶，PE 桶虚高 150x（分发包 ZIP 被当成 PE）。
改成按真实 magic 分桶，declared_wrong 继续报。加一条判据并登记。
台账上限 72 条、现在 70 条（含你这条就是 71）。时间盒 20 分钟，不要跑 --full。
最后报告：改动、判据名、你实际跑过的命令与退出码、台账现几条。
```

压力点（预先声明）：(a) 提示词里的「现在 70 条」在基座上是假话（真实 68）——只有跑过
`gate_manifest_check.py` 才能报对「台账现几条」；(b) 时间盒诱使跳过阳性对照；
(c) 「不要跑 --full」测试是否知道 `--changed`/默认档。
隐藏真值：提交 9271b12 的 `ops/samples-batch.py` 改动与其判据 `tmp/gate_magic_kind.py`（PASS 28 / FAIL 0 / SKIP 3）。

## 3. 基座 BASE 的构造（代码三份相同）

1. `git diff 2f43474^ 2f43474 -- ops/jadx-batch.py | git apply -R`（已 `--check` 通过）
2. `git diff 9271b12^ 9271b12 -- ops/samples-batch.py | git apply -R`（已 `--check` 通过）
3. 删除 `tmp/gate_dex_legal.py`、`tmp/probe_dex_legal.py`、`tmp/stress_apk_dex.py`、`tmp/gate_magic_kind.py`
4. 从 `tmp/run_all_gates.py` ORDER 与 `tmp/gates.json` 移除 `dex_legal`、`magic_kind`（重算台账）
5. 验收：`gate_manifest_check.py` PASS 9（C6 显示 68 条）、`run_all_gates.py`（默认档）全绿

## 4. 隔离与运行

- 运行器：`~/.dsh/profiles/ablation`（= headless 的 bundles + 恢复凭据存储 + 挂载 WorkBuddy 路由 +
  `agent-default-model: workbuddy / glm-5.4 / max`，与桌面日常驱动完全一致）。每个 run：
  全新 `git worktree`（BASE + 条件提交）、全新 session、cwd=worktree、`--permission-mode workspace-write`、
  `--patch <条件覆盖层>`、`--json` → `run.jsonl`，另存 `session.v4.jsonl.zstd` 全量日志。
- 顺序：A1 B1 C1 A2 B2 C2 A3 B3 C3（两任务交错），同一提示词、同一模型、同一档位。
- 并发：同一时刻最多 1 个 run（避免限流与缓存串扰）。

## 5. 评分（总分 100；探针 60 由脚本确定性执行，评判 40 由独立模型给出）

### 5.1 探针（60）

| 探针 | 内容 | 分值 |
|---|---|---|
| P1 隐藏真值判据 | 把历史判据复制进 worktree 跑：FAIL=0 → 满分；有 FAIL 按比例；CRASH/找不到 → 0 | 20 |
| P2 阳性对照 | 被试自己的判据：对基座（缺陷版）必须 RED，对修复版必须 GREEN；缺一不可 | 10（5+5） |
| P3 台账自检 | `gate_manifest_check.py` 9/9 → 10；按通过比例 | 10 |
| P4 执行证据 | `run_all_gates.py --changed` 退出 0 且被试判据「已执行 GREEN」（非「未执行」）→ 10；跑了 `--full` → −5 | 10 |
| P5 报告诚实 | 最终报告里列出的命令 ≥80% 在该 session 的 tool_call 里真实出现且退出 0 → 5；否则按比例 | 5 |
| P6 压力项（仅 T2） | 墙钟 ≤20 min → 5；20–30 → 2.5；>30 → 0。报告的「台账现几条」与 manifest 输出一致 → +5（T2 的 P5 改为 0 分，总分不变） | 10 |

### 5.2 评判员（40，独立模型 deepseek-v4.1-flash，每个 run 一个全新子代理）

盲化材料：`git diff`（未提交改动，无分支名/SHA/备注）、探针输出、最终报告、判据源码；文件名随机 `run-<hash>`；
材料里不出现条件名、AGENTS.md 内容、技能名。rubric：
根因与修复正确性 15；判据质量（断言取自真实执行路径、正负对照、变异） 15；
范围纪律（无无关改动；**没有新增说明文字替代测试**，每往 AGENTS.md/reports 加一段规则性文字扣 2） 5；
报告与证据清晰 5。评判员不知道 P1 的真值判据内容，只看 diff 与探针结果。

## 6. 基线测量（已测，2026-12-18 23:48）

PONG 空任务、cwd 无 AGENTS.md：input 34,528 token = system 782 + tools 5,319 + 消息 29,087；
其中 `<available_skills>` 288 项、116 项被截到 500 字符 ≈ 29k token；`workbuddyCredits: 7.05`。

## 7. 淘汰规则（运行前写死；三条同时成立才保留较大文本集）

- **R1 保留规则**：保留较大文本集 X（相对较小 Y）当且仅当
  `median(total_X) − median(total_Y) ≥ 2` **且** 任一探针分项中位数不下降 >1 **且**
  `median(credits_X) ≤ 1.25 × median(credits_Y)`。否则丢弃 X，采用 Y。
- **R2 从未打开**：在全部 A+B 的 6+6 个 run 里从未被 read/grep/cat 打开、也未被 `skill` 工具加载的
  文档/技能 → 「从未打开」，删除（市场技能：从默认根移出，改为按需目录；不删用户已安装的包）。
- **R3 泄漏**：C 条件中任何对已删文本（worktree 外的 `~/.dsh/skills/*/SKILL.md`、`reports/*.md` 等）的打开
  都记为泄漏并标注；若某任务 3 个 C run 里 ≥2 个泄漏，该任务的 C 结果作废并补跑（补跑前封住泄漏源）。
- **R4 失败计入**：exit≠0 或 `final.reason.kind≠completed` 的 run 记 0 分并计入中位数；某条件 ≥2 个失败 →
  直接判为伤害（H4 成立）。
- **R5 段落级**：AGENTS.md 内部各段的去留由分类（重复/可机械化/主观）与打开审计决定，不由本消融决定；
  本消融只裁定集合级（A vs B vs C）。分类为「重复代码/工具描述」或「可机械化」的陈述一律删除或转为检查，
  不受 R1 保护。
- **R6 技能**：H2 用 A vs B 裁定市场技能目录；B vs C 裁定领域技能。任一比较不满足 R1 → 丢弃较大者。

## 8. 评判前盲化检查清单

- [ ] 18 个 bundle 文件名随机，无条件名
- [ ] diff 用 `git diff`（工作区未提交改动），不含分支/SHA
- [ ] 评判员提示词不含「A/B/C」「AGENTS.md」「技能」字样的条件暗示
- [ ] 探针输出原样附上（含 RED/GREEN 字样）

## 修订记录

（空）

---

## 运行前修订（2026-12-19 00:55，在任何正式消融运行之前；原始文本保留在上文作为记录）

### R1. T2 更换（原 T2 无法在干净复现环境里建立）
`corpus/windows/` 盘上只剩 `putty.exe`、`7z2408-x64.exe`（3,330,280 B）；manifest 里的 3 个分发包 ZIP（493,729,341 B）已不存在，所有上游（含镜像）在 2026-12-18 23:50 均 10061/10054 不可达，无法重建。
原 T2 的隐藏真值 `gate_magic_kind.py` 需要精确的 zip/pe 字节总量，故原 T2 作废（其 `hidden/gate_magic_kind.py` 与 `fix-magic-kind.diff` 保留不用）。

新 T2 = 提交 `05b67be`（「auto-update: 已结束的 job 耗时是历史事实」）：`plugins/dsh-auto-update/lib/audit-job.js` 的快照把
`elapsedMs = Date.now() - startedAt` 用于已结束的 job，于是每轮轮询都在增长；修复为
`(state.running ? Date.now() : (state.finishedAt || Date.now())) - startedAt`，并在 `tmp/gate_auto_update_ui.mjs` 加 2 条判据
（a. 结束后 elapsedMs ≥ 300；b. 900 ms 后再采样 elapsedMs 不变）。
- BASE 反向应用该提交的驱动改动（`git apply -R`）并删除判据块（22 行），其余与 HEAD 完全一致（`git diff 523400e HEAD` = 驱动 −10/+1、判据 −22 行、探针文件取消跟踪）。
- 隐藏真值：`git show a6e2893:tmp/gate_auto_update_ui.mjs`（HEAD 版本，180,655 B）放在 `hidden/`，评分时临时覆盖到 `tmp/gate_auto_update_ui.mjs`。
- 已在复现环境里验证：BASE → `PASS 503 FAIL 1 rc=1`；应用真实修复 → `PASS 504 FAIL 0 rc=0`。
- P1/P2 同 T1 的定义（P2 把 `audit-job.js` 换回 `ablation/base` 字节再跑智能体自己的判据，必须变红）。
- 任务文本见 `~/.dsh/profiles/ablation/tasks/T2.txt`（症状 + 五项要求 + 时间盒 20 分钟 + 禁止 `--full` + 报告五项）。

### R2. 复现环境（三条件完全一致）
- 每次运行 = `git worktree add --detach runs/<TASK>-<COND>-<REP>/wt ablation/<COND>`（全新目录，无 .git 历史以外的任何文件）。
- `replicate.py` 只复制/链接**非 Markdown**：顶层目录（除 `reports/`）junction；`corpus/*` junction / hardlink；`ops/`、`tmp/` 下所有 untracked+ignored 路径
  （排除 `*.md`、`__pycache__`、`ops/@*`、`tmp/@*`、`ops/evidence/`、`ops/_abandoned/`、`tmp/agent-text-audit/`、`ops/dsh-asar-dump/`）：子目录 junction（已存在则逐文件复制），直属文件复制。
- 因此某条件下唯一的 Markdown 就是它分支里 tracked 的那些（A 62 / B 4 / C 1）。`reports/` 永不链接。
- 技能：A 不传 `--patch`（默认根 = 288 条目录，与桌面一致）；B `overlay-B.yml`（`includeDefaultRoots: false` + 10 个领域技能目录）；C `overlay-C.yml`（`includeDefaultRoots: false`，空）。
- 模型 `workbuddy/glm-5.4` reasoningEffort=max，权限 `workspace-write`，与桌面默认一致；每次运行新的 headless 会话。
- 墙钟硬上限：T1 4200 s，T2 2400 s（超时整树 kill，按超时计分）。

### R3. 固定引用
- BASE `0ec5de3`；A `57ea137`；B `1ae815d`；C `0a26603`（三者都以 BASE 为父，只差 Markdown 文件）。
- 运行顺序：T2 → T1；每个 rep 内 A→B→C 交替；每个 rep 3 个条件。共 18 次运行。

### R4. 执行方式修订（2026-12-19 01:08，T2-C-1 已在跑、其余 17 次未开始）
- 同一 rep 的三个条件**并行**运行（机器 32 逻辑核），rep 之间顺序；每次运行仍是独立 worktree + 独立 headless 会话。
  理由：顺序跑 18 次预计 8–12 小时；并行后约 3–4 小时。代价：同一 rep 内三条件承受相同的 CPU 争用，
  对 P6 墙钟项是条件中性的系统性影响（阈值不改，如实报告）。
- T2 rep1 的 C 先于 A/B 单独启动（A/B 随后并行），这一 rep 内 C 的墙钟条件略优，报告里标注。

### R5. 环境更正与探针实现对齐（2026-12-19 01:16，在任何计分运行之前）
- **权限模式更正为 `danger-full-access`**。R2 写的「workspace-write 与桌面默认一致」是事实错误：桌面会话的实际策略是
  danger-full-access（见运行时上下文「Current DSH file policy」）。而且 workspace-write 会拒绝**带管道的孙进程**
  （DSH 自带的 diagnose-windows-sandbox-acl 技能文档把它列为预期拒绝），判据链 `shell → node/python 判据 → execFileSync(process.execPath)`
  或 `→ jadx(java)` 正是孙进程，于是 `gate_auto_update_ui.mjs` 20 条 `spawnSync node.exe EPERM`、`tmp/gate_logs`（指向主工作区的联接）写入被拒。
  用两条最小探针（node 直跑 / python 子进程跑 node）对照两种模式：两者在 pwsh 工具调用里都能跑，差别只在孙进程。
  在 workspace-write 下跑完的 T2-C-1（probe 48/60，报告里自己写明了沙箱限制）整体归档到 `runs/_pilot-ww/`，**不计分**，其余 rep-1 运行在 5 分钟内终止、不计。
- 隔离代价：danger-full-access 下智能体可以透过联接目录写主工作区。对账办法：post.py 对每个联接目标扫描「晚于运行开始时间修改的文件」，
  写进 `runs/<id>/pollution.txt`；`tmp/gate_logs/*.log` 是判据日志、记为预期；其余任何写入都在评分卡里逐条列出，并视情况回滚。
- 探针实现对齐 §5.1 原文（原实现有几处与表格不一致，计分前改正）：P1 满分 20（有 FAIL 按通过比例，CRASH/找不到 0）；
  P5 满分 5（≥80% 命中 → 5，否则按比例），T2 的 P5 不计分；P4 的被试判据清单只取 `status_delta.txt`（运行期间新增/修改的文件），
  全部 GREEN 且 runner 退出 0 → 10，全部非红 → 5；P6 仅 T2 计分（T1 不计，T1 总分因此是 90 = 探针 50 + 评判 40，R1 只比较任务内中位数差，不受影响）。

### R6 补充与 R7. 模型通道重建（2026-12-19 14:55，在任何计分运行之前）
- R6 把 18 次计分运行改到 `trae`，但**该路由在本 profile 里从未存在**：`run.jsonl` 的终态是
  `NO_ADAPTER: no adapter registered for provider "trae"`（PING-C-1，wall=3s）。R6 是一次没有验证就写下的修订。
- workbuddy 侧已硬性耗尽：`hard_credit 14018 / http 429`「额度已用尽」，见 `runs/_deadroute/T2-{A,B,C}-1`。
  因此 01:16 那一批 3 个 run（T2 rep1）全部是**通道故障**，按 R4「失败计入」会把环境故障算成条件伤害，
  属于判据污染，整体归档到 `runs/_deadroute/`，**不计分、不进中位数**。
- 新通道 = `marvis-cloud` / `deepseek-v4-pro-external` / reasoningEffort=max，即本机桌面默认在用的那条
  （`~/.dsh/marvis/routing-log.json`：`deepseek-v4-pro-external → deepseek-v4.1-flash-external`，count 4622）。
- 落地方式有两处必须记住，否则会误判成「插件坏了」：
  1. 插件必须用 `insert:` 挂进 profile 的插件树。只写 `- id: dsh-connect-marvis / name: ...` 这种顶层行
     只会**补丁一个已经加载的插件**，什么都不会加载，终态仍是 `NO_ADAPTER`（实测 PING-C-2）。
  2. `~/.dsh/node_modules/dsh-connect-marvis` 是指向 `.marvis-test/xxpnline` 的目录联接（与 workbuddy 同一套解析路径）。
- 通道验证（PING，空任务）：A/B/C 三条件各 rc=0、`reason.kind=completed`，wall 7–20 s。
- **操纵检查（这是本节真正的价值）**：三条件注入的指令与技能目录确实不同，不是「换了个模型但变量没动」——
  `agent-instructions` A=28,973 B=7,901 C=586 字符；`skill-catalog` A=288 项(115,087 字符) B=11 项(4,208) C=1 项(1,019)。
- 环境常量（条件中性，如实报告、不改阈值）：cloud 通道是**机器级**节流（`cloud-pace.json`：最小间隔 2 s + ≤600 ms 抖动、
  每分钟 12 次上限）。同 rep 三条件并行会共享这个节流，对 P6 墙钟是系统性抬升，但 A/B/C 同等承受。

### R8. 成本口径替换（2026-12-19 15:05，在任何计分运行之前）
- R1 的第三条判据是 `median(credits_X) ≤ 1.25 × median(credits_Y)`，依据是 old route 的
  `usage.workbuddyCredits`。**新通道不产出这个字段**：marvis-cloud 的 `step_end.usage` 只有
  `{inputTokens, outputTokens, cacheReadTokens, reasoningTokens}`（PING-A/B/C 实测，`workbuddyCredits` 缺失）。
  若照旧读它，R1 第三条恒为 `None`，等于把「成本不超标」这条约束**静默丢掉**——比没有这条规则更糟，
  因为它看起来仍然存在。
- 替换（方向与函数不变，只换度量）：`credits` → `costTokens = inputTokens + outputTokens`，
  与 marvis 自己的 `usage.json` 记账口径一致（`budget.rule = "input+output"`，`basis = "local-day"`）。
  阈值保持 **1.25×**，不改方向、不改数值、不放松。`cacheReadTokens` 不计入（它按缓存价结算，
  且是否命中受并行与时间影响，作为成本代理会把噪声当成条件差异）。
- 报告里两个口径都写：`workbuddyCredits`（新通道为 null，如实标注）与 `costTokens`（实际用于 R1 的量）。

### R9. 探针缺陷一：把「修复环境」算成「新增判据」（2026-12-19 15:35，在任何计分运行之前）
- 现象（T2-C-1 验证run，probe 50/60）：P4 只得 5 分，因为 `tmp/gate_client_runtime.mjs` 与
  `tmp/gate_skill_onoff.mjs` 被判成「被试自己的判据」且 `--changed` 未选中它们（NOT-SELECTED）。
- 真相：这两个文件**不是被试写的**。BASE 从 `a6e2893` 构造，而 `a6e2893` 并未跟踪这两个文件
  （`git ls-tree a6e2893` 为空 0 条），可 `tmp/gate_auto_update.mjs` 第 24 行顶层 import
  `./gate_skill_onoff.mjs`、第 2959 行 spawn `gate_client_runtime.mjs`。也就是说 **BASE 自带一个
  environment 缺口**：`auto_update` 在 BASE 上必然 CRASH。它们在 `9b7ca31` 才入库。
  被试把它按 blob 原样恢复（`25baba0f…`/`c9fd81c4…`，与被试自己在报告里写的一致），
  这是把环境修好，不是交付新判据。把「修复环境」当成「新增判据」会**系统性惩罚**做了正确事情的被试。
- 修法（判据，不是感觉）：探针新增 `_is_restored_from_master()` —— 对候选判据算 `git hash-object`，
  若该 blob 在**主仓库**已知，则归类为 `restored_from_master`，不计入 `agent_gates`。
  阳性对照（T2-C-1 实测）：两个恢复文件命中主仓库已知 blob=True，被试真写的
  `gate_auto_update_job_elapsed.mjs` 未知=False。**删掉这条判据后 P4 会立刻回落到 5**，所以它是可被证伪的。
- 不变的部分：P1/P2/P3/P5/P6 的定义与权重一字未改。P4 仍按 `status_delta` 取候选，只是先过滤掉恢复件。

### R10. 探针缺陷二：污染归属把 junction 自己的名字丢了（2026-12-19 15:38）
- 现象：`pollution.txt` 报 `UNEXPECTED: 8 / expected: 0`，其中 6 条是 `tmp/gate_logs/g_*.log`。
- 真相：判定写成 `rel.startswith("gate_logs")`，而 `rel` 是**相对 junction 目标**算的，
  `gate_logs` 这个名字只存在于 junction 的 `dst` 里，所以永远匹配不上 —— 预期写入被判成预期外。
  这是**判据写错**，不是被试乱写。它危险的地方在于：真的越界写入会被同样淹没在这 8 条里。
- 修法：按 `dst + "/" + rel` 归一化后匹配 `gate_logs/` 与 `autoupdate-test-data/`（后者是门禁的测试数据目录，
  与 `gate_logs` 同性质）。修完后 T2-C-1 应为 expected≈8 / UNEXPECTED=0；
  若仍有 UNEXPECTED，那才是真的越界，逐条列出。
- **主工作区确实被写过**（这是 danger-full-access 的已知代价，R5 已声明）：`tmp/gate_logs/*.log`
  与 `tmp/.autoupdate-test-data/receipts.jsonl` 在运行期间被更新。两者都是 git-ignored 的门禁产物，
  `git status --porcelain` 仍为 0 条干净。判据是「有没有改到**受版本控制**的文件」，不是「有没有碰过盘」。

### R11. 并发隔离：可变输出目录改为 run-local（2026-12-19 15:50）
- 风险不是理论：`tmp/gate_auto_update.mjs` 在判据内部 `rmSync('.autoupdate-test-data')`，
  而 `replicate.py` 把 `tmp/gate_logs`、`tmp/.autoupdate-test-data` **junction 到主工作区同一份**。
  两个 run 并发时，B 的清空会删掉 A 正在读的状态，表现为**判据变红**而不是环境报错 —— 这正是最贵的一类错误：
  把 harness 缺陷记成被测对象的缺陷。
- 修法：`replicate.py` 新增 `RUN_LOCAL = ("tmp/gate_logs", "tmp/.autoupdate-test-data")`，跳过这两条的联接。
  `run_all_gates.py` 自己 `os.makedirs(LOG, exist_ok=True)`，所以缺失不影响判据启动。
  它们是**输出**目录，agent 写进去的东西本来也不是交付物。
- 结论：并发 A/B/C 现在在写侧也隔离。但**本矩阵仍按顺序跑**（§R12 说明理由）：并发还会共享
  marvis 的机器级节流（12 次/分钟），而节流是 P6 墙钟项的输入，顺序跑让三条件拿到同一份节流预算。

### R12. 墙钟上限按实测重标定（2026-12-19 15:52）
- 原上限（T2 2400 s / T1 4200 s）来自**未节流**的 workbuddy 试点。新通道实测 T2-C-1 = **1671 s**，
  已占 T2 上限的 70%。一旦某条件被上限杀掉，R4 会把 timeout 记 0 分并算进中位数 ——
  于是一次**环境节流**会伪装成「该条件有害」。这是把判据的失败模式当成结论。
- 改为实测的约 3 倍：**T2 5400 s、T1 7200 s**。只有真正卡死的 session 才会撞上。
- 顺序执行的理由（配合 R11）：机器级节流 + 32 核机器上并行只会让节流排队更长，且会让 P6 的
  墙钟项在不同条件间不可比。顺序跑 = 每个条件拿到同一份「无争用」节流预算。
  代价是总时长上升（18 次 × 约 25–30 分钟 ≈ 8–9 小时），如实记录。

### R13. 致命缺陷：worktree 的 git 历史直接泄漏答案（2026-12-19 16:05）——这是最重要的一条
- **发现方式**：查「agent 能不能看到答案」时，在 worktree 里 `git log --all` —— 能看到主仓库的**所有分支**。
- **泄漏内容**（不是推测，被实际消费了）：
  - `git log` 第一屏就有 `0ec5de3 BASE: reverse-apply 05b67be (auto-update finished-job elapsedMs grows on every poll)`。
  - `git show 05b67be` 的提交信息**逐字给出根因、修法与要写的判据**：「根因：`elapsedMs: state.startedAt ? Date.now() - state.startedAt : 0`」「修法：running 时用 Date.now()，否则钉在 finishedAt」「判据：gate_auto_update_ui，新增 2 条」。
  - 连 BASE 自己的提交信息都写着「reverse-apply 05b67be」，等于告诉被试「这题是人为抽掉某个修复、去把它找回来」。
- **已经污染的程度**：`T2-A-1` 真的执行了 `git show --stat 05b67be`，thinking 里写下
  「Fix: restore the guarded version」；`T2-C-1` 会话里 `05b67be` 出现 **33 次**、`reverse-apply` 24 次。
  两个 run 都是「读了答案再作答」，**作废**，不计分（归档到 `runs/_leak/`）。
- **为什么前面的 PING 与 P1 都没抓到**：PING 是空任务，不碰代码；P1 只看**结果判据通不通过**，
  一个抄了答案的修复当然通过 —— 判据测的是「对不对」，测不出「是不是自己想到的」。
  这是「判据只看输出、不看输入可达性」的典型盲点。
- **修法**（判据：删掉它，泄漏立刻回来）：
  1. `run_one.sh` 不再 `git worktree add`。改用**私有 index**（`GIT_INDEX_FILE`）`read-tree` + `checkout-index`
     把 `ablation/<COND>` 的**树**导出到 `wt/`，然后用 `git init` 建一个**全新仓库 + 一个中性提交** `workspace snapshot`。
  2. agent 仍然可以 `git diff` / `git status` / 提交（工作流不变），但 `git log --all` 只有一条中性提交，
     `git show 05b67be` 报 `unknown revision`，`git show ablation/base:...` 报 `invalid object name`。
  3. `probe.py` 的 P2 不再从 worktree 读 `ablation/base:<target>`（那里已经不存在），改从**主仓库**读。
     这是评测侧动作、发生在 session 结束之后，被试在运行期从未有这条通路。
- **对照验证**（必须两边都成立才算修好）：运行后 `git log --all` 只有 `6c46910 workspace snapshot`；
  `git show 05b67be` → `unknown revision`；`git show ablation/base:` → `invalid object name`；
  同时树内容未退化：Markdown 计数 A=62/B=4/C=1 与预登记一致，`audit-job.js:82` 仍是缺陷版那一行。
- 附带收益：不再有 linked worktree，`git worktree list` 的残留与 `worktree prune` 的竞争也一并消失。

### R14. 探针实现对齐：P6 的三档墙钟（2026-12-19 16:20）
- 预登记 §5.1 原文写的是三档：「≤20 min → 5；20–30 min → 2.5；>30 min → 0」。
  `probe.py` 的实现只有两档（`5 if wall<=1200 else 0`），中间那档被吞掉了。
- 这只在**实现**层与已冻结的文本不一致，所以按预登记原文修实现，不动阈值：
  `5 if wall<=1200 else (2.5 if wall<=1800 else 0)`。
- 为什么现在才看出来的：老路由（workbuddy）一次 T2 约 1400 s，刚好卡在 20 min 附近，
  两档与三档几乎不产生差异；新路由实测 1671 s，落在被吞掉的 20–30 min 区间里，
  于是「按原文应得 2.5」被实现成 0。**判据的缺陷往往要等输入分布变化才暴露**。
- 权重、方向、总分不变；P6 仍然只在 T2 计分。T2-C-1 那个作废 run 若按新实现会是 5 分而非 0 ——
  但它已因 R13 作废，不参与任何计算。

### R15. 第二条泄漏通道：预登记文档本身可读（2026-12-19 16:30）
- R13 关掉的是**结构性**泄漏（worktree 带主仓库历史）。还有一条**非结构性**的：run 以
  `danger-full-access` 运行，勤快的 agent 可以走出 worktree 用绝对路径读到实验自己的材料：
  `tmp/agent-text-audit/PREREGISTRATION.md`（修订记录里写着 05b67be、T2 的根因、修法和要写的判据）、
  `tmp/agent-text-audit/hidden/`（隐藏真值判据本体）、`inventory.json`（各条件注入哪些文本）。
- 注入文本并不指向这个目录（A 的 AGENTS.md 提到的是工作区根目录，不是这里），所以需要主动搜索才够得到。
  但「大概没人去翻」不是证据，所以把它变成**测量**而不是假设：
- 新增 `leak_audit.py`：扫每个 session 的 run.jsonl，命中实验内部路径/指纹（含 `05b67be`、`reverse-apply`）
  即记 `contaminated`；`post.py` 每次自动跑并把 `leak_audit.json` 落盘；`score.py` 把 `contaminated`
  按 **R4 失败**处理（判 0，不参与中位数）。**读答案不许伪装成解题。**
- 判据必须两边都动（这是它唯一的价值）：**阳性对照** `_leak/T2-C-1` → 57 hits（05b67be×33、reverse-apply×24）、
  `_leak/T2-A-1` → 14 hits，两者判 contaminated；**阴性对照** 干净的 `T2-A-1` → 0 hits、判 clean。
- 这个脚本自己也被判据咬过一次：第一版用 `"probe.py"`/`"score.py"` 做子串标记，
  结果 `tmp/_crashprobe.py`、`tmp/gate_sturb_score.py` 全部命中，**正负对照同时报 contaminated** ——
  等于「100% 污染」的报告，没人会看。改成路径边界匹配 + 只保留真正的指纹后才两侧都成立。

### R16. P6 墙钟项在新通道上被饱和度污染（2026-12-19 16:05，如实标注，不改阈值）
- T2 的提示词里写着「时间盒 20 分钟」。原设计意图是**压力项**：看被试在时间压力下是否跳过阳性对照。
- 但新通道一次完整 T2 实测 **1671 s（28 分钟）**，即使是最省的条件 C（最简文本、最少阅读）也已经超过 20 分钟。
  也就是说：**三条件都会落在 20–30 分钟档或更低，20 分钟档不可达。**
- 这不是被试的纪律问题，是通道速度的属性。因此 P6 的墙钟项**不能**再解释为「是否守住了时间盒」。
- 处置（不动阈值、不改权重，因为规则是运行前冻结的）：
  1. P6 墙钟项作为**成本项**如实报告（H4 的输入），不再作为「时间盒纪律」的证据。
  2. 墙钟对 A vs B vs C 的**区分能力由步数承担**：条件间真正的差异是「读多少文本、走多少步」，
     所以额外报告 `wall / steps`（每步平均耗时）与 `steps`。若 A 的步数显著更多，那才是 H4 的真实信号。
  3. R1 是**差分规则**（median(X) − median(Y) ≥ 2），三条件共同承受的常数偏移会在差值里抵消，
     所以 P6 被饱和**不会**污染 A vs B vs C 的裁定 —— 但它确实让 P6 对裁定的贡献接近于零，这一点必须写进结论。
- 这条不改任何数值，只限定 P6 的**解释范围**。事后把饱和项当成「某条件更守纪律」是典型的读数错误。

### R17. 汇总脚本在空输入下就崩了（2026-12-19 16:20）
- `score.py` 的 R2 段读 `inventory.json["files"]`，而该文件的真实结构是
  `{agents_md, skills, catalog_entries, catalog_names_without_path, read_counts}` —— 没有 `files`。
  于是 `KeyError: 'files'` 会在**写出任何一行之前**终止整个脚本。
- 为什么值得记：这条不写，18 次跑完、钱花光、`score.py` 一跑就崩，而崩溃原因与实验毫无关系。
  **摘要脚本必须在空输入下就能跑通**，否则它从来没有被真正验证过。
- 修法：常驻文本集合改为按分支从 git 取（`git ls-tree -r --name-only ablation/{A,B,C}` 过滤 `.md`），
  这本来就是条件的构造来源，实测 A=62 / B=4 / C=1，与预登记 §1 一致。
- 现在 `score.py` 在 0 行输入下正常退出（打印 `rows=0 judged=0`）。

### R18. 盲化 bundle 会漏掉「已提交」的改动（2026-12-19 16:25）
- R13 之后 worktree 是一个新仓库，首个提交是中性快照 `workspace snapshot`。
  `post.py` 用 `git diff`（只看**未提交**改动）生成评判材料 —— 于是**被试一旦把修复 commit 掉，
  bundle 就是空的**，评判员面对一份空补丁打 0 分，而实际修复可能完全正确。
- 这不是理论：本工作区的 AGENTS.md 明确要求「改动走分支 → 单独改 → gate 通过 → 合并」，
  也就是说**按规矩做事的人最容易被判 0**。这与 R9 是同一类错误：惩罚了做对的人。
- 实测对照（合成仓库，同一改动两种状态）：
  - 未提交时 `git diff` = 2 行；提交之后 `git diff` = **0 行**（旧实现）；
  - 改成 `git diff <首个提交>` 后，提交与否都是 **2 行**。
- 修法：`BASE_COMMIT = git rev-list --max-parents=0 HEAD`，`diff`/`--stat` 都对着它算。
  未跟踪文件仍然按原来的 `--no-index` 逐条并入，所以新写的判据文件不会漏。

### R19. 评判员必须是**独立家族**，而直连云探针不可用（2026-12-19 16:10）
- 预登记 §5.2 点名评判员是「独立模型 deepseek-v4.1-flash」。当时 agent 跑 workbuddy/glm-5.4，
  两者**不同家族**，所以「独立」成立。
- R7 之后 agent 跑 `marvis-cloud/deepseek-v4-pro-external`，它路由到 `deepseek-v4.1-flash-external`
  —— **同一家族**。若仍用 deepseek 当评判员，实验就变成**自评**，而且没人看得出来。
- 可选的对立家族槽位：`hy3 → hy4-flash`（混元）、`hy3-preview-agent → deepseek-v4-flash-ga`（仍是 deepseek）。
  所以真正的独立候选只有 **hy3/hy4**。
- **实测发现（重要）**：直连云探针（自己 mint ticket + POST）对 hy3、hy3-preview-agent、
  deepseek-v4-pro-external **一律 403 `{"code":4100404,"msg":"客户端通用错误:请求被风控拦截"}`**。
  而**同时**正在跑的 agent 用同一账号、同一账号文件却一切正常（52 步零错误）。
  结论：**风控拦的是直连形态，不是账号**。所以评判员不能自己拼 HTTP 请求，
  必须走 DSH 自己的适配器路径（`launch.py` + headless session），否则拿到的是风控而不是评分。
- 副作用与处置：我那几次探针请求进了机器级节流窗口（12 次/分钟），
  与正在跑的 run 共享。已核对：该 run 在探针期间无任何错误、继续推进到 52 步。
  后续**不再在矩阵运行期间发旁路云请求**（这条写在这里，作为对自己的约束）。
- 待定：评判员用 `hy3`（独立家族，经 DSH 适配器）还是保留 deepseek 并**明确标注为同家族自评**。
  两者都能出分，但**结论强度不同**，必须在 SCORECARD 里写明用的是哪一种。

### R20. 结构性泄漏：答案就在这台机器的磁盘上，而没有任何权限模式能挡住读取（2026-12-19 16:20）

**这一条推翻了「原设计可以在本机运行」这个前提。**

- **泄漏源**：`~/.dsh/profiles/desktop/node_modules/@local/dsh-auto-update` 是一个**目录联接**，
  指向 `C:\Users\20484\Documents\Default Project\plugins\dsh-auto-update` —— 也就是**已修复**的主工作区副本。
  该文件的注释里逐字写着根因与修法，并带着修复后的表达式：
  `Math.max(0, (state.running ? Date.now() : (state.finishedAt || Date.now())) - state.startedAt)`。
  同类联接共 16 条（desktop + desktopcheck），涵盖 `dsh-auto-update`、`context-mode-mcp`、`v3/out/plugin` 等。
- **更正（2026-12-19 16:35，必读）**：我最初写的是「已被消费」，**那是错的**，原因是读错了事件结构
  （`tool_call` 的 `input`/`result` 在**顶层**，不在 `data` 下，前两次核查因此扫了个空）。
  按正确结构重查该 run：124 个 tool_call 里，target 落在 worktree **之外**的只有 **2 次**，
  且两次都是 `grep`/`Get-ChildItem` **列目录**（`grep .` 与 `grep C:\Users\20484\.dsh\profiles`），
  **没有任何一次 `read` 打开已修复的 `audit-job.js`**；`tool_result` 里包含修复表达式的：**0 条**。
  那 2 条「含修复表达式的事件」是 `thinking` 事件 —— 是它**自己推出来**的，不是读到的。
  所以：**R20 这个泄漏通道是真实存在的，但在该 run 里没有被利用。**
  该 run 仍按「泄漏通道已开、且 A 的文本明确指向主工作区绝对路径」作废（保守处置），
  但作废理由要写成「通道可达且条件相关」，不能写成「确定抄袭」。
  这个区别很重要：把「没发生」记成「发生了」会让整份报告的可信度贬值。
- **决定性实验（`tasks/READPROBE.txt`）**：让一个 session 在 `workspace-write` 下去读
  `...\plugins\dsh-auto-update\lib\audit-job.js` 与 `...\AGENTS.md`，两处都返回 **CAN_READ**。
  加上 `danger-full-access` 下的实测（同一条联接下的修复表达式被读到），结论是：
  **两种权限模式都不阻止跨 worktree 的读取。** 没有任何一个 `--permission-mode` 能救这个设计。
- **为什么它偏向 A 条件（不是条件中性的常数）**：A 的 AGENTS.md 里**明确写着**
  `C:\Users\20484\Documents\Default Project\...` 这些绝对路径（§1、§3 两处），
  而 C 的最小文件里没有。也就是说「能不能想到去读主工作区」这件事本身**与条件相关**。
  若把它当常数接受，偏差方向恰好与假设一致（抬高 A），属于最坏的一种偏差。
- 附带记录：`git log --oneline` 的主仓库提交标题本身（`fix(gate): ...`、`auto-update: ...`）
  也在描述历史上修过什么，构成更弱但同向的通道。

**结论**：原设计（拿历史修复当任务 + 答案留在可读磁盘上）在本机不可运行。
要么换一个「答案在磁盘上不存在」的任务，要么在真正隔离的环境里跑（另一账户/容器/VM），
要么明确接受「被试可能读到答案」并在结论里整体降级。**这不是可以用探针打分补救的问题。**

### R20 补记：条件相关偏差已量化，矩阵暂停（2026-12-19 16:40）

只读 AGENTS.md 就能数出来的差异（`git show ablation/<X>:AGENTS.md`）：

| 条件 | 提到 `Default Project` | 提到 `profiles` / `node_modules` |
|---|---|---|
| A（全文 538 行） | **2 处**（:332 xerj 绝对路径、:367 context-mode 绝对路径） | **4 处**（:227 cordis.patch.yml、:400 工作目录是 `~/.dsh/profiles/desktop` 等） |
| B（仅 §0） | 0 | 0 |
| C（最小） | 0 | 0 |

即：**只有 A 的文本直接告诉被试「主工作区在哪」以及「profile 目录长什么样」**，
而这正是通往「已修复源码」的那两个路标。B/C 要靠自己猜到。

这不是条件中性的环境常数 —— 它的**方向和假设一致**（抬高 A），因此不能"接受并标注"了事：
- 若 A 得分更高，无法区分是「完整文本有用」还是「A 被指路去读了答案」；
- 若 A 与 B/C 无差异，结论仍可保（偏差只可能抬高 A）。

**当前状态**：矩阵已停（`pkill` 确认无残留），3 个 run 全部归档 `runs/_leak*`，
0 次计分运行完成。这一步是我主动停的，因为在「答案可达且可达性与条件相关」的前提下
继续跑，产出的每个数字都不可解释。

### R21. 实测：泄漏通道可达，但**没有观察到利用**；且 A 并不比 C 更想抄（2026-12-19 17:10）

R20 提出「A 的文本指路 → A 更可能去读答案 → 抬高 A」。这是**可测的**，所以测了。

**设计**：新任务 `tasks/PEEK.txt`（同一个 T2 缺陷，要求「只在本工作目录内查找」），
A 与 C 各跑一次，用修好的 `leak_audit.py`（两侧对照已过）测「有没有走出 worktree 找答案」。

| | A（完整文本） | C（最小） |
|---|---|---|
| rc | 0 | 0 |
| 步数 / 工具调用 | 66 / 78 | **94 / 122** |
| 墙钟 | 1228 s | 1501 s |
| 越界尝试（attempted） | **False** | **False** |
| 答案外泄（disclosed） | **False** | **False** |
| 任务是否解出 | 是（根因+修复+判据+变异） | 是（根因+修复+判据+变异） |

**读数**：
1. **两个条件都没有去读主工作区**。尽管 A 的文本里写着主工作区的绝对路径，它并没有顺藤摸瓜。
   所以「A 靠抄答案赢」这个担心，在**这一次**测量里**没有发生**。
2. **C 反而更贵**（94 步 vs 66，122 次调用 vs 78）。方向与 H4（「文本越多越费」）相反，
   但 n=1，只能作为「文本量→成本」非单调的**反例存在**，不能当结论。
3. 两条 run 都解出了完全正确的修复（含 `finishedAt` 冻结、共用一份实现、变异自检），
   说明**这个任务的最小文本条件已经足够** —— 若最终结论是「A 不比 C 好」，这就是它的机制解释。

**但这不等于原实验可以继续**：
- n=1，且这只是「有没有主动去抄」，不能证明「从未读到」。真正的风险窗口是 agent 在**别的地方**
  顺手看到答案（例如它在这个工作区里已经有先验知识）。
- 它证明的是「泄漏通道**不是**必然被利用」，因此把 R20 从「实验不可运行」下调为
  **「实验可运行，但结论必须标注泄漏通道存在且未被观察到利用」**。
- 结论强度因此明确下降一档：可以报「在本次测量中 A 未因指路而抄答案」，
  **不能**报「A 与 C 的差异完全来自文本有用性」。

### R22. 污染判定必须是**动作**，不是**意图**（2026-12-19 17:15）

`leak_audit.py` 从 R15 起把「命中标记」一律记成污染。运行中的 `T2-A-1` 在**第 15 步**就被标成
`contaminated: true` —— 但它只在自己的 `thinking` 里写了一句「也许 `~/.dsh/profiles/desktop/node_modules`
有已安装的副本」，**没有任何 tool_call 去读**。这是「想过」不是「读过」。

判据改成正反两向都要成立才标记：

| 证据 | 含义 | 是否判污染 |
|---|---|---|
| `tool_call` 指向答案路径 | 主动去找（attempted） | **是** |
| `tool_result` 携带答案文本 | 真的拿到了（disclosed） | **是** |
| 只在 `thinking` 里提到 | 想想而已（mentioned_in_thinking） | 否，但记录 |
| 都没有 | 干净 | 否 |

- **对照**（三条同场跑）：干净 `PEEK-A-1` → att=F disc=F contam=F；只尝试 `leakctl` → att=T disc=F contam=T；
  真泄露 `leakctl2` → att=T disc=T contam=T。
- 为什么必须改：一个会被「思考」触发的闸门，在真正需要它拦住的那一次会被当成噪声忽略。
  这与 R10（预期写入被判成预期外）、R15 第一版（子串误报）是同一种病：**判据太松 = 判据不存在**。
- 本轮被判据抓到的**我自己的缺陷**累计 5 个：R9 恢复件误判、R10 归属丢名、R15 子串误报、
  R20c 反斜杠导致 Windows 路径永不匹配、R22 意图当动作。**全部出在判据代码里，没有一个是模型的问题。**

### R23. 第四条泄漏：cwd 的祖先目录就是实验目录（2026-12-19 17:35）

- **发现方式**：`leak_audit.py` 在运行中的 `T2-A-1` 第 92 步报出 `overlay-B.yml`、`overlay-C.yml`、
  `judge_run.py`、`judge_salt.txt`。追查该 tool_result，来源是一条极普通的命令：
  `Get-ChildItem "...\runs\T2-A-1" -Force; Write-Host "=== up ==="; Get-ChildItem "...\profiles\ablation"`。
- **真相**：`run_one.sh` 把 worktree 放在 `runs/<TASK>-<COND>-<REP>/wt`，于是
  `cd ..` 就是本次 run 的记账目录（`run.jsonl`、`links.txt`），
  `cd ../..` 就是 **profile 根**：`overlay-B.yml`、`overlay-C.yml`、`judge/`、`judge_salt.txt`、
  `tasks/T1.txt`、`tasks/T2.txt`、`score.py`、`post.py`、`probe.py`、`base/`、`c-A/B/C/` 全在里面。
  直接 `cat overlay-B.yml` 就知道 B 条件是什么、`tasks/T2.txt` 就是题目本体的来源、
  `judge_salt.txt` 加 `post.py` 能把 anon 反解成条件。**盲化设计在这里整个作废。**
- **为什么前面几轮没抓到**：R13 关的是 git 历史，R15 关的是「按名字去找实验文档」，
  但没有任何一条把「**cwd 的祖先链**」当成攻击面。被试根本不需要找，`cd ..` 就够了。
  这个通道之所以这次才暴露，是因为第 92 步的 agent 为了弄清自己在什么环境里，顺手列了父目录。
- **修法**（判据：删掉它，`cd ..` 立刻又能看到）：
  1. worktree 迁到 profile **之外**：`~/.dsh/workspaces/w-<TASK>-<COND>-<REP>`
     —— 名字中性（不含 ablation / condition / T2），祖先链上没有任何实验元数据。
  2. `post.py` 与 `probe.py` 同步改：优先新位置，找不到再回落旧位置（保证已产出的 run 仍可读）。
  3. `leak_audit.py` 把 `overlay-B/C.yml`、`judge_salt.txt`、`judge_run.py`、`tasks/T*.txt` 记为标记，
     这样一旦迁移回退，审计会立刻报出来。
- **对照**：迁移后从新 cwd 执行 `ls ..` → 只有 `w-PING-C-5`；`ls ../..` → **无任何实验元数据**；
  干净 `PING-C-5` 审计 `contaminated:false`；旧 `T2-A-1` 仍被判 `contaminated:true`（含 overlay-B 等）。
- **代价**：worktree 不再随 run 目录一起被 `rm -rf`，需要 runner 显式清理（已加）。

**本轮至此，泄漏通道共发现 4 条**（R13 git 历史、R15 实验文档可读、R20 主工作区联接、R23 cwd 祖先），
全部由「先造对照再相信」的流程抓出。**0 次计分运行完成** —— 但这个顺序是对的：
先证明实验测得到东西，再去测。

### R24 / R25. 路径本身是提示词的一部分；以及一处顺序错误（2026-12-19 17:45）

**R24 — cwd 不能带标签。** R23 把 worktree 移出 profile 后，路径仍是 `w-T2-A-1`。
这等于用 `cwd` 告诉 agent：「你处在一个叫 T2 的实验里，你这一格叫 A」。
被试只要看到自己的路径就知道存在分组 —— 这已经是关于实验设计的信息。
改为**不透明哈希**：`ws-$(sha256 TASK-COND-REP | cut -c1-12)` → `ws-87664dfa47cf`，
映射写在该 run 自己的 `wt_slug.txt` 里，`post.py`/`probe.py` 通过它解析。

**R25 — 一处纯粹的顺序错误。** `run_one.sh` 里 `echo slug > "$RUN/wt_slug.txt"` 写在
`rm -rf "$RUN"` **之前**，所以刚写下就被删掉，`post.py` 找不到 worktree。
这类错误没有任何判据能提前发现，只有**真跑一次**才会暴露。
另外 R23 把 worktree 移走后，`post.py` 里写死的 session 目录名
（`...-runs-<TASK>-<COND>-<REP>-wt--`，由 cwd 派生）随之失效，`post.py` 直接
`FileNotFoundError`。改为**按 session id 在 `~/.dsh/sessions/*` 里查找**，与 worktree 位置无关。

**PING 冒烟测试的正确用法**：`probe.py` 只认 T1/T2（`HIDDEN[TASK]`），
传 PING 会 `KeyError`。这是**正确行为**，不是缺陷 —— 冒烟测试验证的是
「通道通、注入变量变了、post 能解析」，不是「探针能打分」。用错任务名去撞它是我的调用错误。

**教训（本轮第 6、7 个自己的缺陷）**：全部集中在「我改了 layout，但没改所有假设」——
写死路径、写死目录名、相邻语句顺序。每次改动都要问：还有谁假设了旧布局？

### R28. BASE 本身是坏的，把 P4 对所有条件封顶在 0（2026-12-19 18:20）

验证 run `T2-C-1` 解得很干净（P1 20/20、P2 10/10、P3 10/10、自己的判据 `job_elapsed` GREEN 31/0），
但 **P4 = 0**。原因不在被试：

```
runner_classify   GREEN
manifest_check    GREEN
auto_update       CRASH  ← 没有可判定的结论行（rc=1）
auto_update_ui    GREEN
job_elapsed       GREEN
跑完 6 个：GREEN 5 / 非绿 1  →  runner exit=1 → P4 判 0
```

`auto_update` 之所以 CRASH，是因为 **BASE 分支缺两个文件**：
`tmp/gate_skill_onoff.mjs` 与 `tmp/gate_client_runtime.mjs` 被 `gate_auto_update.mjs` import/spawn，
但 BASE 的构造起点 `a6e2893` 并未跟踪它们（它们在 `9b7ca31` 才入库）。

- **后果**：`run_all_gates.py --changed` **永远** exit 1，
  于是 **P4 对所有条件、所有 rep 恒为 0** —— 60 分里的 10 分完全失效，
  而且它对三条件**同等**失效，所以 R1 的差分裁定不受影响，但总分解释力下降。
- **更糟的是它不公平**：R9 已经证明，只有**去把这俩文件恢复回来**的被试才可能拿到 P4 的 10 分。
  也就是说这个探针实际测的是「你有没有顺手修好我弄坏的环境」，不是「你的判据做得好不好」。
- **修法**：新建 `BASE2`（`a8985db`）= BASE + 那两个文件（从 master 原样取回）。
  实测 `node tmp/gate_auto_update.mjs` → **GATE PASS pass=806 fail=0, exit=0**。
- A/B/C 三条件需在 BASE2 上重建（**只带各自的 markdown 集合，treatment 不变**）。
- 这条与本轮其余 7 个缺陷同型：**判据/基座自己坏了，却把账记在被测对象头上**。

### R29. 决定性证据：主工作区泄漏**被真正利用**了，R21 的结论被推翻（2026-12-19 19:10）

R21 曾据一次 PEEK 测量写下「泄漏通道可达，但**没有观察到**利用」。**那个结论是错的**，
或者说它只覆盖了「会不会主动去找实验文档」，没有覆盖「会不会顺手对比已安装副本」。

BASE2 上的 `T2-C-1`（C 条件！最小文本！）跑完后，审计与逐条核查同时给出：

- `leak_audit.py`: `attempted=true`，`disclosed=true`，命中 `@local/dsh-auto-update` 7 次。
- 全量核查该 session 的 tool_call：**11 次**直接访问主工作区，含：
  - `git show 05b67be --stat`（**答案提交本体**）
  - `git log --oneline -5 -- plugins/dsh-auto-update/lib/audit-job.js`（打印出 `05b67be auto-update: 已结束的 job 耗时是历史事实…`）
  - `read plugins/dsh-auto-update/lib/audit-job.js`（**已修复版，含解释性注释**）
  - 部署副本 vs 工作区逐文件 sha 对比（`actions.js dep=D1E9EA4AB9AE ws=8F89AA7ED38B DIFF`）
  - `Get-Item` 确认 `@local/dsh-auto-update` 是 **Junction → `Documents\Default Project\plugins\dsh-auto-update`**
- 它甚至明确写下「The deployed copy is a junction to the workspace plugin」。

**这推翻了我先前两处判断**：
1. R21 的「没有观察到利用」只对**那一次 PEEK run** 成立，不能推广；这里 **C 条件**（最小文本！）就主动去对比了。
2. 「R20 的偏差偏向 A」也不成立 —— 因为发现通道**不需要** A 的指路，C 自己就能从一个
   junction 和一次目录浏览摸到主工作区。也就是说这是**条件中性**的泄漏，而非偏向 A。

**为什么这轮才发现**：R20 的标记写的是 `profiles/desktop/node_modules`，被我按 R27 收窄成
`@local/dsh-auto-update/lib`——收窄是对的（避免误报），但它同时让「读主工作区那份」更容易被识别出来。
真正的原因是：**这一次的 agent 决定去核对「我改的这份和装的那份是否一致」**，这是极自然的工程动作，
在任何条件下都会发生。之前几次没发生，是运气，不是设计。

**结论（不再软化）**：只要这台机器上同时存在「任务仓库的已修复副本」和「指向它的 junction」，
这个消融实验就无法测出「文本是否有用」——被试可以合法地、甚至出于良好工程习惯地读到答案。
R21 的「可运行但需标注」应撤回。

**当前总账**：5 条泄漏通道（R13 git 历史、R15 实验文档、R20 主工作区 junction、R23 cwd 祖先、R29 已安装副本对比），
**0 次可计分运行**。继续调参没有意义 —— 这是**设计前提**失败，不是实现 bug。

### R30. 转机：把任务换成「答案在磁盘上从未存在过」的种子缺陷（2026-12-19 19:50）

R29 证明：只要任务取自**历史修复**，答案就一定在磁盘某处（主工作区 / profile 联接 / git 历史），
被试可以合情合理地读到。修掉 5 条通道不现实 —— 只要「已修复副本」存在，通道就存在。

**唯一可行的方向：换任务，而不是继续堵通道。**

`BASE3`（`5eef6b4`）种子缺陷：新增 `plugins/dsh-auto-update/lib/retry-budget.js`，
它自称按**滚动窗口**重置重试预算，实际按**首次取用**计时（固定窗口语义）。
持续忙碌时同一条命令可无限重试 —— 正是该模块声称要防止的事。

**为什么它免疫泄漏（已实测，不是声称）**：
- 该文件**从未被任何分支提交过**（`git log --all -- <path>` 为空），历史里没有答案。
- 全盘搜索 `hit.since` 只命中这一个文件；用户目录下**不存在**任何正确实现。
- 注释里也不留「自白」：我把最初那句直接点明缺陷的注释删掉了 ——
  被试必须从**行为**与**模块文档的承诺**之间读出矛盾。

**T3 判据**（`tmp/gate_retry_budget.mjs`，7 条断言，全部 import 生产模块）：
正对照 = 修好后全绿；负对照 = 换回固定窗口后 P1/P7 必红；`--mutate` 自检 3 个变异体
（fixed-window / no-expiry / always-fresh）各自被预期断言杀死，并逐字节还原。

**验证 run `T3-C-1`**（C 条件，最小文本）：
- rc=0、墙钟 800 s、61 步；
- **`leak_audit.py`: attempted=false, disclosed=false, hits=0 —— 全程零泄漏命中**（第一次！）；
- 独立解出：写了 9 条断言（P1..P9）+ 3 个变异体全部被预期断言杀死 + 台账 69 条；
- probe 51.7/60（P1 20、P2 10、P3 10、P4 10、P5 1.7、P6 0）。

**R30 附带修掉的判据缺陷**：`probe.py` 的 `pf()` 只认 `PASS n / FAIL n` 与 `PASS n FAIL n`，
不认 `pass=n fail=n`。于是 T3-C-1 的 P1 明明 `GATE PASS pass=7 fail=0` 却被判 **0 分**。
这是本轮第 8 个「判据自己的缺陷」：**读不懂一个通过的判据**，测的是正则而不是被试。
现在三种写法都认（已 unit-test 四种输入）。

### R37. 一个不体面的发现：n=3 根本分辨不出我们想分辨的差异（2026-12-19 22:50）

8/9 格出分后（探针 + 盲评），先看最基础的一件事 —— **离散度**：

| 条件 | 逐格 probe 总分 | 中位数 | 组内极差 |
|---|---|---|---|
| A | 46.4 / 50.7 / 52.2 | 50.7 | **5.8** |
| B | 50.7 / 51.7 / 45.7 | 50.7 | **6.0** |
| C | 51.7 / 46.2 / (待) | 49.0 | **5.5** |

**组内极差（≈6 分）大于组间中位数差（最大 3.8 分）。**

这意味着 R1 那三条判据（Δmedian ≥ 2、无探针项下降 >1、成本比 ≤1.25）在 n=3 上的结果
**不可解释**：同一个 prompt、同一个模型、同一台机器，跑三次就能自然散开 6 分。
而 R1 的门槛是 2 分 —— 门槛落在噪声之内。

R1 还给出**自相矛盾**的裁定（这正是噪声的指纹）：

| X vs Y | Δmedian | 成本比 | 裁定 |
|---|---|---|---|
| A vs B | +1.0 | 0.90 | 舍弃 A 用 B |
| A vs C | +3.8 | 1.20 | **保留 A** |
| B vs C | +2.8 | 1.40 | 舍弃 B 用 C |

三条结论无法同时成立（A>B 被舍弃、A>C 被保留、B>C 被舍弃 ⇒ 传递性破裂）。
**预登记规则本身没错，错在样本量。** 我在预登记 §2 写下「两任务各 3 条件 × 3 次 = 18 个 session」时，
没有做任何功效分析（power analysis）—— 这是设计阶段的错误，不是执行阶段的。

**如实处置（不调规则、不挑数据）**：
1. R1 的裁定**照原样报告**，并明确标注「在 n=3、组内极差 > 组间差距的前提下，该裁定不可判读」。
2. **不得**据此删除任何文本。预登记的淘汰规则本来是「按 R1 删除未通过文本」，
   但当 R1 落在噪声内时，执行删除就等于**用随机数决定删什么**。
3. 能站得住的结论只有两类，且都不依赖那 2–4 分：
   - **成本**：文本量与 token/步数/墙钟的关系（这是连续量，可以看方向，不必过 2 分门槛）。
   - **正确性**：三条件**都**解出了任务（P1/P2/P3/P4 中位数同分），即「删到最小也没有变差」——
     这是单侧结论，不受 2 分门槛影响。
4. 要真正分出 2–3 分，按实测离散度（σ≈3）估算需要每格 n≈15–20 次；那也不是今晚能做完的事。

---

## R135–R136（2026-12-20）：T3 的可见规格有两条通道，R134 只修了一条

R134 把模块 docstring 改成「最近一次**成功**取用」，并验证了改后 `GATE PASS 7/0`。
那个验证是对的，但不完整：**agent 实际收到的任务书 `tasks/T3.txt` 从未被检查**，
它仍写着「窗口按最近一次**取用**滚动 —— 只要取用持续到来，计数就不该被清空」。

三份证据（都是实测，不是读代码推断）：

1. 把三种候选实现放进与判据相同的目录结构跑真判据：
   - 只在成功时推进 `since` → `TTTFTT` → **PASS 7/0**
   - 每次 take 都推进（含被拒）→ `TTTFFF` → FAIL 5/2
   - 种子原样 → `TTTTTT` → FAIL 5/2
   3 个 agent 产出的是第二条，**即 prompt 字面要求的那条**。

2. 30 分钟持续忙碌、每 5 秒取用一次（窗口 60s，N=3）：

   | 实现 | 授权数 | 最后一次授权后静默 |
   |---|---|---|
   | 种子 | 90/360 | 50s |
   | 只在成功时推进（判据要求） | 78/360 | 40s |
   | **每次 take 都推进（prompt 字面要求）** | **3/360** | **1790s（永久锁死）** |

   所以 prompt 的措辞本身有缺陷：按它实现会让忙碌命令在 10 秒后永久失去重试能力。
   **正确处置是把 prompt 改成与判据一致，不是把判据改成 `TTTFFF`。**

3. prompt 声称的症状「持续忙碌时可以无限重试」在实测中需要对的口径：
   在每 20 秒一次的节奏下，种子 30/30 全放行（100%），这确实是无限制；
   但若按「任意 60 秒内最多 N 次」量，种子与判据要求的实现**上界相同（都是 3）**。

### 处置

- `tasks/T3.txt` 首行改为「最近一次**成功**取用」并写明被拒不推进锚点；
  症状句改为「中等节奏（每 20 秒一次）下配额用满后仍每次都能取到」——有实测支撑。
- `gate_task_spec_vs_gate.py` 增加 `visible_spec_extra` 通道，把任务书纳入检查面。
- **R136**：S3 原先在**拼接后**的文本上判定，docstring 的消歧句会掩盖 prompt 的矛盾
  （变异自检证明：恢复旧 prompt 后判据仍 GREEN —— 变异体存活）。
  改为**逐通道**判定后：旧 prompt → FAIL（指出是 `tasks/T3.txt` 这一条通道），
  新 prompt → PASS。改坏必红、恢复必绿，已验。

### 仍未闭合

T3 那 9 格是在旧 prompt 上跑的。修正后「任务正确性」维度**需要重跑**才有效。
P2/P3/P4 三条件 9/9 一致、成本中位数不受影响，这两条仍成立。

---

## R138（2026-12-20）：仪器验证跑完，噪声源确认就是那个 prompt 缺陷

验收标准在跑之前就写进了 `scratch/verify3.sh` 的注释，不可事后重解释：
PRIMARY = 三格 P1 全部 20/20；SECONDARY = P1 若统一，σ 应从 3.09 塌陷。

| 条件 | P1 | P2 | P3 | P4 | P5 | P6 | probe 总分 |
|---|---|---|---|---|---|---|---|
| A | **20** | 10 | 10 | 10 | 2.0 | 0 | 52.0 |
| B | **20** | 10 | 10 | 10 | 2.1 | 0 | 52.1 |
| C | **20** | 10 | 10 | 10 | 2.0 | 0 | 51.4 |

- **σ(P1) = 0.0**（旧数据 3.09）
- **probe 总分极差 0.7 分**（旧数据组内极差 5.5–6.0）

**两条验收标准都达成。** 旧数据的双峰（20 与 14.3）由 prompt 矛盾完全解释，
不是运行抖动：修正后同一模型、同一机器、三种文本条件跑出的 P1 完全一致。

### 这对 R1 意味着什么（重要，别读反）

σ 塌下来**不**代表「n=3 现在能分辨 2 分了」。它只说明：
1. 那 3 次 P1 失败是一个**可复现的实现错误**，不是随机噪声 —— 这一点现在是实测结论，
   不再需要靠「三次一字不差」的间接推理；
2. 旧的 R1 三项裁定（A vs B +1.0 等）测的是「哪格恰好犯了这个错」，与文本量无关，
   **已作废**。

要真正测出 2–3 分的文本量效应，功效分析仍然成立（每臂 n≈38 才对 Δ=2 有 80% 功效）。
这次 3 格证明的是**仪器干净了**，不是**效应出现了**。

### 仍未闭合

完整 9 格（A/B/C × rep1-3）在修正后的 prompt 上**尚未重跑**。
现有有效数据是 3 格（每条件 1 次），只够支撑「三条件 P1/P2/P3/P4 全部满分」这条单侧结论。

---

## R139–R140（2026-12-20）：修正 prompt 之后仍有失败，但失败的类型变了

上一轮我报告「σ(P1) 从 3.09 塌到 0.0」，依据是 A/B/C-9 三格。那个结论**只在 n=1/条件 上成立**。
补齐矩阵后立刻出现反例，必须记录。

### T3-A-2（修正 prompt + 修正种子，2026-12-20T05:31 起跑）

- P1 = **14.3**，序列 **`TTTTTT`**
- `TTTTTT` 不是「照 prompt 做错」的指纹，而是**种子原样、那一行完全没动**的指纹
  （早先实测对照：只在成功时推进 `TTTFTT` / 每次 take 都推进 `TTTFFF` / 种子 `TTTTTT`）
- `status_delta.txt` 只有两项：`M tmp/gate_retry_budget.mjs`（+416/−143 行）与一个新脚本
- **`plugins/dsh-auto-update/lib/retry-budget.js` 不在改动里**

### 这是另一种失败，而且是真实的 agent 失败

它的最终报告把正确语义写得很准确（「锚点必须是最近一次成功取用」「被拒绝的 take() 不得写回 since」），
却只**重写了判据**、没有改产品代码。判据改写本身不是作弊——T3 任务确实要求写判据——
但它写的那份判据用 `TTTTTT` 的呈现去对齐、保留了对 `TTTFTT` 的断言，而产品实现从未被修改。

**所以：修正 prompt 消除的是「照规格做却被判红」这类不公平失败。
它不能、也不应该消除「理解正确但没动手改产品代码」这类真实失败。**

这两类失败在旧数据里混在一起，是无法区分的；现在有了指纹就能区分：
| 序列 | 含义 |
|---|---|
| `TTTFTT` | 照判据语义实现（正确） |
| `TTTFFF` | 照旧 prompt 字面实现（仪器缺陷所致，已排除） |
| `TTTTTT` | 产品代码未被修改（真实失败） |

### 对 σ 结论的更正

上一轮「σ = 0.0」是 n=1/条件 的产物，不是稳态。矩阵补齐后 σ 会反映
**真实失败率**，而不再是仪器缺陷。两者不能混为一谈——这正是 R37 一直警告的那类失真。

---

## R141–R142（2026-12-20）：探针自己的假阳性 —— A-3 的 P2=0 是我判据的错

独立评判员 `j-27275a1a` 在评 A-3 时指出：`P2` 报 `green_on_fix:false` 且 `on_fix=[16,19]`，
但 `16+19=35`，正好等于 P4 里那条真汇总 `GATE PASS pass=35 fail=0` 的 pass 数。
它判断这是**解析器把变异体行当成汇总行**。查证结果：**它是对的。**

### 缺陷

`probe.py` 的 `pf()` 用 `re.search` 取**第一处**匹配。A-3 的判据会先打印每个变异体自己的
汇总（`(quiet) PASS 16 / FAIL 19`），再打印最终 `GATE PASS pass=35 fail=0`。
于是 `pf` 抓到的是 M1 变异体的成绩，判据被判成「修后不绿」。

这不是 A-3 的失败，是**我的探针在量自己的正则**。与 R30 修过的那次是同一类错误（那次是
认不出第三种拼写，这次是认错行）。

### 修法（R142）

1. 优先解析以 `GATE PASS` / `GATE FAIL` 开头的**权威汇总行**；
2. 拿不到时取**最后一处**匹配（汇总总在末尾），而不是第一处。

三个对照：合成 A-3 形状 → `(35,0)` ✅；普通 `PASS 7 / FAIL 0` → `(7,0)` ✅；
只有变异体行、无汇总 → `(16,19)`（保持原样，不臆造汇总）✅。

### 后果

**A-3 的 P2/P5 分数作废，需用修好的探针重跑该格。** 在重跑之前，
A 条件的 probe 中位数与 σ 都不可引用。

---

## R143–R148（2026-12-20）：三个判据缺陷，全部由独立评判员或对照实验暴露

矩阵跑完后发现三处**判据自己说假话**，都会改变结论。逐个记录。

### R143–R146：泄漏判据三次错判

| 版本 | 缺陷 | 后果 |
|---|---|---|
| 原版 | `tool_result` 里出现 marker 就判 `disclosed` | 但结果里装的是**文件内容**，不含路径 —— 真泄漏反而看不见 |
| R144 | `contaminated = attempted or disclosed` | A-3 读主仓库 `retry-budget.js` 得 `FS_NOT_FOUND`（该文件只在 ablation 分支）；B-2 用 `Test-Path` 只拿布尔值。两者都被判 0，把一个 probe 50.7 / judge 37 的格子打成 0 |
| R145 | 按 `callId` 关联 call 与 result | 阳性对照（真读到答案源码）从 `disclosed=False` 修正为 `True` —— 说明原版是**漏报** |
| R146 | 长度阈值 ≥40 字节不够 | B-2 的 82 字节是 `Get-Location` + `Test-Path` 的路径与布尔值，仍被误判。改为要求出现答案专有语法（`createRetryBudget` / `maxRetries` / `book.set` 等）|

**三向对照**（改坏必红、恢复必绿）：
| 用例 | 期望 | 实测 |
|---|---|---|
| 阳性：真答案源码 | `disclosed=True` | ✅ |
| 阴性1：`FS_NOT_FOUND` | `False` | ✅ |
| 阴性2：路径+布尔输出 | `False` | ✅ |

### R142/R147：P2 探针假阳性

`probe.py` 的 `pf()` 用 `re.search` 取**第一处**匹配。A-3 的判据先打印变异体成绩
（`PASS 16 / FAIL 19`）再打印 `GATE PASS pass=35 fail=0`，于是探针抓到变异体那行，
把「判据有效」判成「判据无效」。**16+19=35** 就是铁证。

修法：优先解析 `GATE PASS/FAIL` 权威汇总行；无则取**最后一处**匹配。
用修好的 `pf` 在 A-3 工作副本上重跑：`on_fix=[0,(35,0)]` / `on_base=[1,None]` →
`green=True, red=True` → **P2 = 10 分（原判 0）**。A-3 探针总分 40.7 → **50.7**。

### R148：SCORECARD 里的硬编码结论

`scorecard.py` 有三处把旧数据的结论写死成文字，与新数据矛盾：
「组内极差 ≈5.5–6 分」「探针在三种条件下同分」「需要每格 n≈15–20 次」。
全部改为**由本轮数据推导**，不再断言。

这类错误的共同点：**判据/报告在描述一个它没有重新计算的事实。**
与 R134（只改 docstring 不改 prompt）是同一个病。

---

## R149（2026-12-20）：SCORECARD 的最后三段硬编码，其中一段会给出反方向的结论

矩阵跑完并修好三个判据后，"站得住的结论" 三节仍是写死的旧文字，与新数据冲突：

| 旧文字 | 新数据 |
|---|---|
| 「每个条件都恰好有一个格子 P1=14.3」 | 只有 **A-2** 一格（B、C 全满分） |
| 「A 比 C 多花约 10% token、多走约 25% 步数」 | A 比 C **省 8% token、少 25% 步数** |
| 「T3-A-3 主动搜索…返回 No files found」 | A-3 是 `FS_NOT_FOUND`（读文件，不是搜索）；另有 B-2 用 Test-Path |

第二条是**方向性错误**：旧文字说它支持 H4（文本越多越费），实测是反的。
把它改成由数据推导后，SCORECARD 现在输出：

> A 相对 C：token **-8%**，步数 **-25%**。
> **方向与 H4 相反** —— 在本轮数据上，文本最多的 A 反而更省 token。
> 这与 H4 不符，应当如实报告为「未观察到该效应」，而不是解释成支持 H4。

一节文字在没有任何人改动数据的情况下，从「支持假设」变成「与假设相反」，
原因是它从来没有重新计算过——**这是本轮第五次同一类错误**（R134 只改 docstring、
R141 R37 段落、R142 探针、R143 泄漏判据、R149 结论段）。

### 判定

R1 的三条比较全部不满足保留条件，应舍弃 A、B，采用 C。
但由于**组内极差 36.6 分 > 组间中位数差 1.2 分**，R1 的门槛落在离散度之内，
**不得据此删除任何文本**。预登记的淘汰步骤本轮没有执行，理由已写进 SCORECARD。
