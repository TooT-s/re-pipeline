---
name: upgrade-check
description: "Produce an upgradeable-component list before any version bump: compare every component in .dsh/pipeline-inventory.tsv against upstream, flag which integrations are version-fragile, and state the batch order. Use before upgrading DSH, a plugin, a skill pack, a CLI tool, or when asked 升级检查 / 有什么可升级 / 能不能升 DSH."
---

# upgrade-check — 升级前置检查

对应 `AGENTS.md` §6 与第四部分升级手册。**这个技能只产出清单与风险判断，不执行升级。**

## 铁律

1. **不追最新**。新版本发布后观察 3–7 天再考虑。
2. **先读 changelog**，再看版本号。没有任何破坏性变更说明的升级，本身就是风险信号。
3. **DSH 内核最后升**。外围 → 核心：CLI 工具 → 技能 → 插件 → DSH 内核。
4. 判断「能不能升」的依据是**契约测试**，不是版本号比大小。

## 步骤

### 1. 读当前台账

```powershell
Get-Content .dsh/pipeline-inventory.tsv
```

台账里每个组件有：类别、当前版本、来源、升级命令、回滚命令、契约测试命令、上次验证日期。

### 2. 查上游最新（逐个来源，别只查 npm）

```powershell
npm outdated -g                                  # 全局 npm 包
npm view <pkg> versions --json                   # 取版本数组，别只看 version
git ls-remote --tags <repo>                      # 技能类（复制安装，无自动更新）
```

**本机实测的坑**：`npm view <pkg> version` 返回的常常是**最老**的 tag，不是最新。
`@deepseek-ai/dsh-hooks-claude-code` 的 `version` 字段是 `0.0.1-rc.5`，而实际可用的是
`versions` 数组里与运行时同 tag 的 `0.3.0-rc.4`。**按 tag 匹配运行时版本，不要按 semver 大小比。**

### 3. 标出五个必查脆点（按脆弱度）

| 脆点 | 为什么脆 | 怎么验 |
|---|---|---|
| superpowers 的 bundle patch bootstrap | 启动时注入，内核一变就可能静默失效 | 重启后 `plugin_manager list_plugins` 查 `include:superpowers` 的 `fiberPhase` 是否为 `active` |
| hooks 机制（`hooks.json` + 桥接插件） | 拦截缝隙一改就整条断 | 写一个坏文件，看是否被拦 |

> **归属更正（2026-12-23 盘上取证）**：`~/.dsh/hooks.json` 这条机制由
> **`@deepseek-ai/dsh-hooks-claude-code`（DSH 官方内置插件）** 提供，不是第三方的
> Oh My DSH。证据：`resources/app.asar` 内该包的自带文档写着
> `Bridge plugin: run a Claude Code hooks.json / settings hook config on the DeepSeek Harness interception seams`，
> 且 desktop profile 的 `cordis.patch.yml` 里启用它的是
> `id: hooks-claude-code / name: '@deepseek-ai/dsh-hooks-claude-code'` 的 insert 块；
> `oh-my-dsh` 及其 7 个 `omd-*` 子 id 全部是 `disabled: true`。
> **本条更正只改归属，不改脆点等级**：内核升级时它仍然必查。
| MCP 配置格式 | 字段改名会静默不加载 | 列出 MCP 工具是否还在 |
| 技能目录扫描与 frontmatter 字段 | 根目录 rank 或字段名变了，技能就消失 | `/` 菜单与 `skill` 工具目录 |
| 插件 API（Cordis Context） | 服务签名变更 | 插件 `fiberPhase` 是否 `active` |

### 4. 输出可升级清单

```
组件 | 当前 | 上游最新 | 类别 | 建议 | 依据
-----|------|----------|------|------|------
```

`建议` 取值：`升级` / `观察` / `不升` / `无法判断（来源不可达）`。
`依据` 必须写出来源（`npm versions` / `git ls-remote` / release 页），**不许凭印象**。

### 5. 升级顺序与回滚点

按「外围 → 核心」排出批次，每批写明：
- 升级命令（抄台账，别现编）；
- 该组件的契约测试命令；
- 回滚命令；
- 失败时的判定条件。

**DSH 内核升级前**：先在测试 profile 装新版 → 跑全量契约测试 → 跑阶段 11 清单回归 → 全过才动主力 profile。

## 不做的事

- 不执行安装/升级（那是用户确认后的动作）。
- 不因为「有新版本」就建议升级。
- 不把「查不到上游」写成「已是最新」——写 `无法判断（来源不可达）`。
