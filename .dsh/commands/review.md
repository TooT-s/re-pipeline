---
description: 三轴代码审查（Standards / 行为 / Spec），三份结论独立输出，禁止合并裁决
---

# /review — 三轴审查

调用 `triage-review` 技能。审查目标：`$ARGUMENTS`（缺省 = 当前分支 vs 主干的工作区 diff）。

三轴**各自独立**输出结论，任一轴失败即整次失败：

| 轴 | 命令/人 | 判什么 | 模型 |
|---|---|---|---|
| Standards | `ocr review --background "<业务上下文>"` | 是否遵守本仓库编码规范 | 强模型 |
| 行为 | 100x judge（未装则写 UNREVIEWED） | 行为是否真的对 | 强模型 |
| Spec | 逐条核对需求 → 输出覆盖矩阵 | diff 是否覆盖需求每一条 | 强模型 |

输出格式（三份分开，不许写成一个总分）：

```
## Standards 轴 — PASS / FAIL / UNREVIEWED
证据：<命令 + 退出码 + 行级评论摘要>

## 行为 轴 — PASS / FAIL / UNREVIEWED
证据：...

## Spec 轴 — PASS / FAIL / UNREVIEWED
覆盖矩阵：
| 需求条目 | 是否有改动 | 证据(file:line) |
```

**禁止**：用两轴通过掩盖一轴失败；把三轴揉成一个分数；「整体看还行」这类合并裁决。

审查评论若被采纳为规则，交给 `rules-ledger` 固化成 `verify/ledger.tsv` 一行。
