# MCP 活体验证记录

契约测试的 `mcp.live` 判为 SKIP，理由如实：**活体调用必须由会话里的 agent 发起**，
脚本自己 spawn 一个 MCP 客户端来调工具，等于另造一个不受宿主权限管辖的通道，
得到的结论也不能代表「宿主里的 MCP 真的能用」。所以这条只能由人/agent 现场实测。

活体这一半的正确做法是：每次升级 DSH 内核或 MCP 插件后，由 agent 在会话里
调一个只读工具，把返回摘要记进本文件。**这是本文件存在的理由。**
以下几节按时间倒序，最新一轮在最前。

---

## 第二轮：2026-12-23 14:56（全量契约测试 PASS 163 / FAIL 0 / SKIP 4 之后）

被测对象：`restack` MCP server（`@local/re-stack-mcp`，台账 `mcp-servers` 行）

调用：

```
mcp__restack__stack_list({})
```

返回：**22 个后端**的结构化清单。本轮抽查三处真实性（不只看「有返回」）：

| 后端 | 返回声明 | 独立核对方式 | 结果 |
|---|---|---|---|
| `cli-kuna` | `tools: 18`，`names` 18 个 | 解析 `ops/cli_backends.py:416` 的 `verbs` 字典键 | **18，一致** |
| `cli-kuna` | `note` 自述「20 verbs」 | 同上 | **不一致（陈旧文案）**，见下 |
| `cli-jeb` | `tools: 32` | 与 `AGENTS.md` §0.2「32 工具」比对 | 一致 |
| `cli-bn` | `tools: 36` | 与 §0.2「36 verbs」比对 | 一致 |
| `cli-ghidra` | `tools: 32` | 与 §0.2 比对 | 一致 |
| `cli-idalib` | `tools: 28`（`note` 说 27） | `names` 数组长度 | **28，`note` 陈旧（同一缺陷形态）** |

**`cli-kuna` 的 20 vs 18 本轮再次取证，三路一致指向 18**：

| 取证方式 | 结果 |
|---|---|
| `stack_list` 返回的 `tools` | 18 |
| `stack_list` 返回的 `names` 数组长度 | 18 |
| 解析 `ops/cli_backends.py:425` 起的 `verbs` 字典（数括号配平后抓 12 空格缩进的键） | **18**：`version info functions decompile batch strings xrefs raw crypto blobs unpack decompile-all decompile-graph fid flirt disassemble read raw-pcode` |
| 该条目 `note` 字符串（`:420`） | **20**（陈旧） |

- 这条**不是**六层流水线的缺陷，是 `ops/cli_backends.py` 注册表里 note 文案陈旧
  ——正是 §6.2.1.11 说的那类「手抄的、会过期、但读起来和事实一模一样」的声明。
- 本轮**又发现第二例同形态**：`cli-idalib` 的 `note` 写「27 verbs」，`names` 与 `tools`
  都是 **28**。两条一起构成了「note 里的动词数没人背书」这个事实的**两个样本**，
  不是一次笔误。
- 按 §6.2.1.6 / §6.2.1.11，它**应该**有一条判据核对「note 里的动词数 == len(verbs)」。
  目前**没有**：`doc_counts` 只核对 `AGENTS.md` 里的 `<组>.* N/N` 形状，
  不核 `ops/` 注释里的自然语言数字（存量，按 AGENTS.md §6.2「存量走 `/audit`」）。
- 记在此处而不是顺手改掉：本次改造的允许范围是六层流水线，`ops/` 属存量。
  在存量上顺手改能修掉这两处，但会掩盖「没人为 `ops/` 的 216 个动词数背书」这个事实。
  正确做法是给 `ops/cli_backends.py` 加一条判据（该文件已有 `selfcheck` 子命令，可扩展），
  列入 `/audit` 的待办，**不**塞进本次提交闸门。

## 结论对六层流水线的意义

`mcp.live` 保持 SKIP 是**正确**的，不是逃避：

- 它测的是「宿主 → MCP server → 工具」这条链，链条两端的权限模型都在宿主里，
  子进程复刻不了；
- 能做的是把**配置侧**自动化：`mcp.config` 已改为真解析 YAML 并只认生效条目
  （`scripts/pipeline_contract_test.py` 的 `check_mcp()`），注释掉的条目不再算数。

---

## 第一轮：2026-12-23 05:11（会话内实测）

被测对象同上（`restack`）。返回 22 个后端，抽查 `cli-jeb` 32 / `cli-jadx` 30 /
`cli-kuna` 18（note 说 20）/ `cli-bn` 36 / `cli-ghidra` 32。
当时发现的 `cli-kuna` 不一致，本轮复现并找到第二例（`cli-idalib`）。

