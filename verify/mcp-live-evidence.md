# MCP 活体验证记录（2026-12-23 05:11，会话内实测）

契约测试的 `mcp.live` 判为 SKIP，理由如实：**活体调用必须由会话里的 agent 发起**，
脚本自己 spawn 一个 MCP 客户端来调工具，等于另造一个不受宿主权限管辖的通道，
得到的结论也不能代表「宿主里的 MCP 真的能用」。所以这条只能由人/agent 现场实测。

## 本次实测结果：PASS

被测对象：`restack` MCP server（`@local/re-stack-mcp`，台账 `mcp-servers` 行）

调用：

```
mcp__restack__stack_list({})
```

返回：**22 个后端**的结构化清单，含每个后端的 `kind`（http/stdio/cli）、`timeout`、
`started`、`note`、`tools` 数、`names` 数组、`probed` 标志。

抽查返回内容的真实性（不是只看「有返回」就算通过）：

| 后端 | 返回声明 | 与仓库既有记录是否一致 |
|---|---|---|
| `cli-jeb` | 32 动词 | 与 `~/.dsh/pipeline-inventory` 及 `AGENTS.md` §0.2 的「32 工具」一致 |
| `cli-jadx` | 30 动词 | 一致 |
| `cli-kuna` | 18 动词（note 写 20 verbs） | **note 与 names 长度不符**（见下） |
| `cli-bn` | 36 动词 | 与 §0.2 的「36 verbs」一致 |
| `cli-ghidra` | 32 动词 | 一致 |

## 顺带发现的一处不一致（不属本次改造范围，如实记录）

`cli-kuna` 的 `note` 写「20 verbs」，实际是 **18**。三路取证一致：

| 取证方式 | 结果 |
|---|---|
| `stack_list` 返回的 `tools` | **18** |
| `stack_list` 返回的 `names` 数组 | **18** 个 |
| 直接解析 `ops/cli_backends.py` 里 `"cli-kuna": {...}` 的 `verbs` 块（数括号配平后逐条抓键） | **18** 个：`version info functions decompile batch strings xrefs raw crypto blobs unpack decompile-all decompile-graph fid flirt disassemble read raw-pcode` |
| 该条目 `note` 字符串里的自述 | **20**（陈旧） |

- 这条**不是**六层流水线的缺陷，是 `ops/cli_backends.py` 注册表里 note 文案陈旧
  ——正是 §6.2.1.11 说的那类「手抄的、会过期、但读起来和事实一模一样」的声明。
- 按 §6.2.1.6 / §6.2.1.11，它**应该**有一条判据核对「note 里的动词数 == len(verbs)」。
  目前**没有**：`doc_counts` 只核对 `AGENTS.md` 里的 `<组>.* N/N` 形状，
  不核 `ops/` 注释里的自然语言数字（那是存量，按 AGENTS.md §6.2「存量走 /audit」）。
- 记在此处而不是顺手改掉：本次改造的允许范围是六层流水线，`ops/` 属存量。
  在存量上顺手改能修掉这一处，但会掩盖「没人为 ops 的 216 个动词数背书」这个事实。
  正确做法是给 `ops/cli_backends.py` 加一条 `selfcheck` 层判据（该文件已有 `selfcheck`
  子命令，可扩展），列入 `/audit` 的待办，不塞进本次提交闸门。

## 结论对六层流水线的意义

`mcp.live` 保持 SKIP 是**正确**的，不是逃避：
- 它测的是「宿主 → MCP server → 工具」这条链，链条两端的权限模型都在宿主里，
  子进程复刻不了；
- 能做的是把**配置侧**自动化：`mcp.config` 已改为真解析 YAML 并只认生效条目
  （`scripts/pipeline_contract_test.py:1557` 起），注释掉的条目不再算数。
- 活体这一半的正确做法是：每次升级 DSH 内核或 MCP 插件后，由 agent 在会话里
  调一个只读工具，把返回摘要记进本文件。这就是本文件存在的理由。
