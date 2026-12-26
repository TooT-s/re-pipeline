---
description: 升级前生成可升级清单——比对台账版本与上游最新，标出脆弱集成点与升级批次
---

# /upgrade-check — 升级前清单

调用 `upgrade-check` 技能。范围：`$ARGUMENTS`（缺省 = 台账全部组件）。

读 `.dsh/pipeline-inventory.tsv`，逐行比对上游最新版本：

| 类别 | 查上游方式 |
|---|---|
| npm 全局包 | `npm outdated -g --json` / `npm view <pkg> version` |
| npm 插件 | `npm view <pkg> version` |
| 技能（复制安装） | clone 上游 → diff 技能目录（**禁止整包覆盖**） |
| DSH 内核 | 官方站点 release 页 |
| 工具链 | `node --version` 对照官方 LTS 表 |

输出：

```
组件 | 当前 | 上游最新 | 是否可升 | 脆弱点 | 该组件的契约测试命令
```

## 升级批次（外围 → 核心，不可乱序）

1. CLI 工具
2. 技能
3. 插件
4. **DSH 内核（最后，最高风险）**

## DSH 内核升级额外前置

必查五个脆点（按脆弱度排序）：
a) superpowers 的 bundle patch bootstrap（最脆）
b) hooks.json 桥接（`@deepseek-ai/dsh-hooks-claude-code`，**DSH 官方插件，不是 OMD**；
   OMD=`oh-my-dsh` 在本 profile 是 `disabled: true`，与 hooks 无关）
c) MCP 配置格式
d) 技能目录扫描规则与 SKILL.md frontmatter 字段
e) 插件 API（Cordis Context）

**升级前先跑 `python scripts/pipeline_snapshot.py save` 建快照。**
