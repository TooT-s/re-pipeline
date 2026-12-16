# MCP 与 Skill 更新

盘点并更新这台机器上**真正生效**的 MCP 服务、skill 与插件。

## 面板在哪

- 左侧栏「MCP 与 Skill 更新」（工作区列表上方）
- 右侧栏同名标签页（会话头部小按钮、侧栏底部也各有一个入口）

## 它怎么判断「有没有更新」

枚举顺序是「真实生效位置优先」，而不是面板登记的版本号：

1. DSH profile 的 `cordis.patch.yml` 里手写的 `mcp-client` 行——市场面板看不见这些，但它们真的在跑
2. 各 Agent 宿主的 MCP 配置（Claude Desktop/Code、Cursor、VS Code、Windsurf、Codex CLI、Gemini CLI）
3. skill 目录（`~/.dsh/skills`、workbuddy 的 skill 目录等）
4. 插件（profile 的 `node_modules` 依赖）

本地版本从**命令实际指向的实体**推出来：`package.json` 的 `version`、`dist-info` 的元数据、或 `--version` 的真实输出。上游结果缓存 6 小时；GitHub 匿名配额有限，所以审计是串行的、并且可重放。

判定四态：

| 状态 | 含义 |
|---|---|
| `current` | 本地与上游一致 |
| `outdated` | 上游有更新版本，可执行升级命令已给出 |
| `local-only` | 只在本机存在（自己写的，或市场已经下架） |
| `unknown` | 上游不可达 / 定源不确定 —— 这是**诚实的不确定**，不是失败 |

## 一键更新

只有包管理器形态能代跑：`npm-global`、`uv-tool`、`npm-plugin`、`plugin-manager`、`skillhub-zip`。
`link:` 目录、裸二进制、以及来源不明的条目一律列进 `manual`，并附上你该手敲的命令——它们不会被悄悄跳过。

默认是**试运行**：先给你看将要执行什么，确认后才真跑。每次动作都写收据。

## 停用与卸载

- **停用**：MCP 走宿主的 loader entry，skill/插件写回 `enabled`。停用后该条从「生效」列表消失，下次审计按 `local-only` 处理。
- **卸载**：skill 是**改名归档**（可恢复），插件是真卸载 bundle。这是不可逆动作，按钮是红色的。

## skill 来源反查

按顺序试五路：

1. skill 目录里的 sidecar 元数据
2. `SKILL.md` frontmatter
3. workbuddy 的 skill 市场缓存（`~/.workbuddy/.skill-list-cache.json`）——265 条 local-only 里有 215 条的唯一线索
4. skills.sh 检索候选仓库，逐个读正文比对
5. 宿主网页搜索

候选会与本地 `SKILL.md` 算内容相似度：

- **≥ 0.98** → 「同一份的正文变没变」，可以一键钉
- **0.55 ～ 0.98** → 「可能是同一个 skill，但本地是改过的版本」——按钮变黄色，点一次只展开风险说明，需要你再点「确认钉住」
- **< 0.55** → 只列候选，不给钉

钉住之后，`upstreams.json` 同时存 `_localSha` 与 `_upSha`。之后每次审计按指纹比对，不再重新猜来源；措辞会区分「与上游一致」和「上游没动、本地是自有分支」。

## 边界

- 审计是**只读**的。不联网的部分（版本、路径、指纹）不会因为你只是打开面板而跑；联网的审计是显式动作，有单例作业在跑时面板会显示进度而不是「空闲」。
- 判定建立在**被替换的二进制**上是最贵的错误，所以每条都留 `basis`：版本是从哪读的、上游是从哪个端点查的。
- 有疑问时先看 `/api/dsh-auto-update/audit` 的原始行，而不是面板的汇总。汇总会四舍五入，原始行不会。
