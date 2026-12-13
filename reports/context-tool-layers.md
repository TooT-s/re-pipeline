> 从 AGENTS.md 移出（2026-12-14）。原文逐字保留，未做删改。
> 移出原因：AGENTS.md 每轮都注入（上限 65244 字节），而本节是历史证据，按需读即可。

## 3B. 两层上下文工具：billion-context 管历史，context-mode 管输出

两者看起来都能「处理大输出」，所以模型很容易把 `ctx_execute` 当成 `ops_bash` 的替代，或对同一份
内容先压缩再折叠。它们管的是**不同层**，而且 DSH 上的实际形态与各自 README 描述并不一致。

| | **billion-context 0.1.219** | **context-mode 2.2.14** |
|---|---|---|
| 压缩对象 | **对话历史**：已进上下文的消息与工具结果 | **还没产生**的命令输出 |
| 时机/手段 | 事后折叠成摘要：`compress` / `decompress` / `search_context` / `acp_status`（分层，可逆） | 事前在子进程里算完只回一行：`ctx_execute` / `ctx_batch` / `ctx_index` / `ctx_search` / `ctx_resume` / `ctx_stats` / `ctx_doctor` / `ctx_upgrade` / `ctx_purge` |
| 恢复 | `decompress` 逐档还原原文；`search_context` 关键词定位块 | `ctx_search` 全文在本地索引；`ctx_resume` 跨轮状态 |
| 代价 | fold 让折叠点之后的前缀缓存失效：当轮**一次性重付** ΔC₁，之后每轮按缩短后的历史计费 | **原始输出**不进上下文（stdout 答案仍进）；执行路径不在 DSH 权限预设内（§4） |
| 落盘 | `~/.local/share/billion-context/sessions/index.db` —— 2026-12-12 22:23 实测 1.07 GiB / 836 sessions / 219 915 messages / 1 303 blocks（**此库随会话在线增长，几十秒就变，别当恒定值**；同目录旁 `~/.local/state/billion-context/` 只有 `bili.log`） | `~/.context-mode/projects/<id>/context.db` —— 实测 391 MB / 883 sources / 41 994 chunks |

**bili 的代价是前缀重付。** `dist/chunks/bili-GMQIBOHH.js:263`："Every compress call invalidates the
upstream prefix cache from the fold point on, so every later turn re-pays the history after that point"。
所以 fold = **一次性买断 + 之后按更短前缀计费**；判据不是「有没有重付」，而是这次重付能否在
**剩下的轮数**里摊平（`n*`）。

**DSH 上 bili 是宿主压缩器的替代品，不是补充。** patch 把 `compaction-basic` 顶层置 `auto: false`、
`command-compact` 置 `disabled: true`（`~/.dsh/profiles/desktop/node_modules/billion-context/dsh.bundle.patch.yml:26-39`，
恢复办法写在 `:29-37` 的注释里），并用 `biliBasicCompactionPolicy` 注入
`preset-standard|preset-ptc|preset-minimal|preset-cordis` **四个** preset。**本机实际跑的是
`preset-unified`**（`~/.dsh/profiles/desktop/cordis.patch.yml:603`），不在注入名单里 —— 它的嵌套
`compaction-basic` / `command-compact` / `tool-result-pruner`（同文件 `:682`、`:757`、`:758-763`）
原文都活着，靠运行期 overlay（`registerCompactionDisable`，`dist/chunks/bili-NO2DZWOB.js`）关掉。
所以「宿主自动压缩确实关着」成立，「每个 Web preset 都被注入」不成立。

**截断有两个来源，都不能当例行守卫指望。** bili 的 `guardrails.maxOutputBytes`（默认 50 000）与
`guardrails.repetition` **只管 pi/omp 插件**（`~/.dsh/profiles/desktop/node_modules/billion-context/docs/configuration.zh-CN.md:203-204`
原文带此限定），DSH 车道上没有这一层。**DSH 自带 spill 层**：`maxInlineTokens: 12500`，超限时保留头尾、
把完整结果落成 `dsh-spill-*` 文件并回一个指针（本会话见过 `(Omitted … Full result stored at: …)`）——
所以「大输出原样进上下文」是错的。bili 的 `compress.emergencyThresholdPercent`（默认 `"95%"`，必须
≥ `maxContextLimit` 75%）属**代理内核**：≥75% 每轮注入 nudge（`maxContextLimit` **不是硬上限**，
`configuration.zh-CN.md:1468`）；≥95% 强制 nudge **并对那条超大工具输出**紧急截断（`:290`），被截的
那一条不可 `decompress`，历史消息本身不由这条机制删除。

**context-mode 在 DSH 上没有 hook，自动节省接近零。** `plugins/context-mode-mcp/docs/DETAIL.md:11-16`
原文 "no hook is installed here…automatic token savings are close to zero"；`ctx_doctor` 的 D3 报的是
**codex 宿主配置**不匹配（`Fix: context-mode setup --agents codex`），不是 MCP 不通（D6 PASS），
D11 显示它跑在 Git Bash（`D:\Git\bin\bash.exe`）。`ctx_*` 的收益完全取决于模型自己伸不伸手。

**顺序规则：**

1. **先判膨胀在哪一层**：历史已堆十几万 token → bili；马上要跑一条吐 500 行的命令 → 先砍量，必要时
   `ctx_execute`。**mid-task 不要自行折叠**：当前子任务在读的段落要保持可见，折叠发生在「已被消费」
   之后；例行 nudge 只是建议，只有 95% 的紧急 nudge 才必须折。
2. **同一份内容只走一条通道。** `ctx_execute` 省「新内容」（原始输出根本不进上下文），`compress` 省
   「已进上下文的历史」——**两笔账，别混**，但不必二选一：先把输出砍小、之后再把这些轮折进摘要，不为
   同一段内容额外付费（fold 的重付是**折叠点之后剩余前缀**的一次性重写，与那条命令输出多长无关）；
   真正的浪费是同一件事重复劳动，或把原始输出整段倒进 `ops_bash` 再指望 `ctx_execute` 白捡。
3. **破坏性操作 / 要写文件 / 要审批 / workspace 之外 → `ops_bash` 或 `pwsh`**，永不 `ctx_execute`。
4. **已进上下文的内容只能交给 bili**；`ctx_*` 对历史无能为力，bili 对还没跑的命令无能为力；而
   `ctx_execute` 只受它自己的 workspace-root 检查约束，语义与 DSH 不同，不能互为替代。

**验证（习惯要可检验）：** bili 侧 `acp_status` 看块台账（est-view vs billed 的 ratio），`acp_cache`
看钱（hit rate / `compress re-pay` / 未归因 miss / 每次 fold 的 breakeven 与 `n*`）——**任何具体数字都
只是单次采样**（本会话隔十分钟两次调用就给出 62 requests/5 folds 与 18 requests/2 folds 两套数，连 gap
方向都能反过来），别抄数字、要判就现调。fold 的账是 `净 ≈ S×k − ΔC₁`（S=省下的摘要长度、k=之后还剩
几轮、ΔC₁=折叠点之后重付的整段前缀），`acp_cache` 直接给 `n*`＝回本轮数。两条推论才可复现：**攒着不折
也在花钱**（折之前每轮按全价重付，所以「已被消费」就该折，等下去只是多付 S×t 轮）；**但别折小刀口**
（S 太小时 `n*` 会超过剩余轮数，本会话见过 S=33.7K 而 `n*`>50）。判据是 `n*`，不是「折了没有」。
ctx 侧 `ctx_stats` 看省下多少字节、`ctx_doctor` 看 MCP 那一半是否真通（D3 报 hook 缺失是预期）。
两者都不产生「自动正确行为」：bili 只在 75%/95% 压力带提醒，ctx 完全靠模型自己选——本节价值全在
**选择顺序**，不在工具本身。
