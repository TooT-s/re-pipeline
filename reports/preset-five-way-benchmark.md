# 五种模式实测：standard / ptc / minimal / ops-ptc / unified

日期：2026-11-20 · 环境：DSH 0.2.2-rc.5，克隆 profile `desktopcheck`（= `desktop` 的副本），
模型 `workbuddy / deepseek-v4.1-flash`，同一工作区、同一提示、每个任务由
`session/create` 显式指定 `agentPreset` + `session/prompt` 真实下发。

- 任务 A（n=3）：`reports/` 下 .md 文件数 + 总行数，末行输出 `{"files":N,"lines":M}`
- 任务 B（n=2）：同上 + 最大 .md 的文件名与字节，末行输出 `{"files":N,"lines":M,"largest":"…","bytes":n}`
- 真值（独立用 Python 复核）：`files=10`、`lines=1667`、`largest=dsh-connection-hang-rca.md`、`bytes=19787`

## 1. 总表（中位数）

| preset | header 工具数 | 冷启动未命中 inT | 稳态未命中 inT | A 墙钟 ms | B 墙钟 ms | 输出 token | 正确率 |
|---|---|---|---|---|---|---|---|
| standard | 1203 | 625 463 | 31 720 | **12 510** | 18 505 | 1 284 | **5/5** |
| ptc | 1（`run_code`） | 241 888 | 31 978 | 17 256 | **12 986** | 1 391 | 4/5 |
| minimal | 1176 | 318 718 | **808** | 13 078 | 14 149 | **469** | **5/5** |
| ops-ptc | 1（`run_code`） | 236 157 | 34 467 | 37 454 | 18 392 | 2 373 | **5/5** |
| unified | 1（`run_code`） | 31 832 | 31 897 | 20 516 | 17 574 | 1 511 | **5/5** |

口径：「未命中 inT」= `assistant/message.data.usage.inputTokens` 之和（按全价计费的部分），
「缓存命中」= `cacheReadTokens`。逐次原始数据见 `ab5.jsonl`。

## 2. 性能（墙钟）

| preset | A 各次 | A 中位 | B 各次 | B 中位 | 两任务均值 |
|---|---|---|---|---|---|
| standard | 32 021 / 7 306 / 12 510 | **12 510** | 19 235 / 17 775 | 18 505 | 15 507 |
| ptc | 21 719 / 11 840 / 17 256 | 17 256 | 16 839 / 9 133 | **12 986** | 15 121 |
| minimal | 14 479 / 10 774 / 13 078 | 13 078 | 17 722 / 10 575 | 14 149 | **13 613** |
| ops-ptc | 62 410 / 37 454 / 18 991 | 37 454 | 20 908 / 15 876 | 18 392 | 27 923 |
| unified | 23 991 / 18 341 / 20 516 | 20 516 | 18 724 / 16 423 | 17 574 | 19 045 |

- **minimal 最快**（均值 13.6 s），standard 紧随（15.5 s），ptc 15.1 s。
- **ops-ptc 最慢**（27.9 s）：A 首次 62.4 s / 10 步，因为它要走 `ops_*` 的完整工具链
  （native 呈现 + run_code 代理），每步多一次往返。
- unified 稳定在 ~19 s：步数少（A 中位 3 步），但每步上下文更大。

## 3. 节约（token）

**稳态未命中输入**是差距最大的一栏：minimal 808 vs 其余 ~32 000，**相差 40 倍**。

| preset | A 未命中 / 缓存 / 命中率 | B 未命中 / 缓存 / 命中率 |
|---|---|---|
| standard | 31 723 / 699 008 / 95.7% | 16 399 / 1 081 856 / 98.5% |
| ptc | 32 367 / 699 392 / 95.6% | 31 950 / 697 344 / 95.6% |
| minimal | **917 / 954 368 / 99.9%** | **1 010 / 1 272 064 / 99.9%** |
| ops-ptc | 35 426 / 1 939 200 / 98.2% | 34 467 / 702 848 / 95.3% |
| unified | 31 832 / 700 416 / 95.7% | 31 819 / 576 256 / 94.8% |

原因在系统提示的**形状与稳定性**：

| preset | system/message 条数与字符数 | header 体积 | 说明 |
|---|---|---|---|
| standard | **4 条 / 147 244 字符** | 493 156 B | 工作区指令 + 动态 system-reminder，每条会话内容略有差异 → 前缀被切断 |
| minimal | **1 条 / 46 字符** | 1 078 518 B | 几乎无系统提示；整个工具表在 header 里，跨会话完整复用 |
| ptc / unified / ops-ptc | 1 条 / 782 539–783 036 字符 | 2 653 B | 工具目录被当**文本**塞进系统提示 |

→ minimal 的高缓存率不是"更聪明"，而是**它没有会变动的系统提示**，前缀能整段命中。
ptc/unified/ops-ptc 三者系统提示字符数只差 ~500，所以它们之间也共享缓存（这就是
unified 的"冷启动"只有 31 832 的原因：它复用了 ptc/ops-ptc 已经烘热的前缀）。

## 4. 成绩（正确性）

**唯一一次错误**：`ptc` 任务 B 第 2 次 → `{"files":10,"lines":1303,…}`（行数错，文件数与
字节数对）。2 步、9.1 s —— 少跑了一步校验就直接报数。

其余 24 次全对。值得注意的是 `minimal` 在**缺少 `read`/`write`/`edit`/`glob`/`grep`** 五个
原生文件工具的情况下（只有 `ops_bash`/`ops_grep` 等 ops 面）依然 5/5 全对——这个任务只
需要 shell 就够。

## 5. 工具面差异（实测 header 集合）

| preset | 工具数 | 与 standard 的差异 |
|---|---|---|
| standard | 1203 | 基准：1203 个，含 `read`/`write`/`edit`/`grep`/`glob` + `ops_*` |
| minimal | 1176 | **少 27 个**：`read`、`write`、`edit`、`glob`、`grep`、`present`、`skill`、`todo_write`、`ask_user_question`、`create_goal`/`get_goal`/`update_goal`、`job_*`、`schedule_*`、`send_message`、`list_agents`、`web_fetch`/`web_search`、`workflow`、`plugin_manager`、`list_subagent_models`、`wait_agent` |
| ptc / ops-ptc / unified | 1 | 只有 `run_code`；其余全部经 `tools.*` 代理 |

→ **minimal 不是"轻量版 standard"，它是"无原生文件工具版"**：拿走了写文件、读文件、
正则搜索的全部原生入口。对纯 shell 任务够用，对需要读写文件的日常任务会明显受限。

## 6. 排名

| 维度 | 第一 | 第二 | 第三 | 第四 | 第五 |
|---|---|---|---|---|---|
| 速度 | **minimal** 13.6 s | ptc 15.1 s | standard 15.5 s | unified 19.0 s | ops-ptc 27.9 s |
| 节约（稳态 inT） | **minimal** 808 | standard 31 720 | unified 31 897 | ptc 31 978 | ops-ptc 34 467 |
| 成绩 | minimal / standard / ops-ptc / unified 并列 5/5 | — | — | ptc 4/5 | — |
| 能力完整度 | **standard**（1203 工具，原生文件面齐全） | minimal 1176（缺 27） | ops-ptc / unified / ptc（仅 run_code 呈现） | — | — |

## 7. 结论

- **如果只按"这次任务"打分，minimal 赢**：最快、最省（未命中 token 只有别人的 1/40）、全对。
- **但这个赢法不可迁移**：minimal 的成功建立在"任务只需要 shell"上，它砍掉了 `read`/`write`/
  `edit`/`grep`/`glob` 全部原生文件工具和 `todo`/`goal`/`job`/`schedule`/`agent` 面。
- **standard 是唯一"没有短板"的选项**：速度第二、正确率并列第一、工具面完整。它的代价是
  31.7 K 稳态未命中输入（因为系统提示 147 K 字符会变动，切断前缀缓存）。
- **ptc / unified 介于两者之间**：PTC 呈现把工具目录塞进系统提示（782 K 字符），单步上下文
  大、步数少；unified 与 ptc 表现接近（19.0 s vs 15.1 s，都在 4/5–5/5），差异主要是采样。
- **ops-ptc 最慢**，A 首次 62 s / 10 步。它的 `ops_*` 链在 PTC 呈现下每步多一次往返，
  只在需要 ops 专属能力（受控文件操作、表格/文档读取）时才值得。

**建议默认**：`standard`。若只做 shell 密集型批量任务，可临时切 `minimal`；`unified`/`ptc`
用于"要写程序算"的场合；`ops-ptc` 留给需要 ops 文档/表格读取器的任务。

## 8. 复现

```
node ab5.mjs          # 起 desktopcheck 实例，5 preset × (A×3 + B×2)，逐次落 ab5.jsonl
node agg2.mjs         # 单次明细 + 缓存命中率
node cold.mjs         # 冷启动 / 稳态 未命中 token
```

脚本在 `C:/Users/20484/AppData/Local/Temp/`；`session/create` 用
`args.request.agentPreset` 指定预设（放 `args` 顶层会报 `unexpected "agentPreset"`）。
