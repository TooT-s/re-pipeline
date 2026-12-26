---
description: 三轴代码审查（Standards / 行为 / Spec），三份结论独立输出，禁止合并裁决
---

# /review — 三轴审查

调用 `triage-review` 技能。审查目标：`$ARGUMENTS`（缺省 = 当前分支 vs 主干的工作区 diff）。

三轴**各自独立**输出结论，任一轴失败即整次失败：

| 轴 | 命令/人 | 判什么 | 模型 |
|---|---|---|
| Standards | `python scripts/gate_ocr.py --background "<业务上下文>"` | 是否遵守本仓库编码规范 | 强模型 |
| 行为 | 100x judge（未装则写 UNREVIEWED） | 行为是否真的对 | 强模型 |
| Spec | 逐条核对需求 → 输出覆盖矩阵 | diff 是否覆盖需求每一条 | 强模型 |

**Standards 轴不许直调 `ocr review` 再读它的退出码。** 上游对 critical 级发现
返回 exit 0（2026-12-23 实测：`os.system("rm -rf /")` + `eval` + `exec` 的文件，
报 5 条评论含 2 条 critical，退出码 0）。走 `gate_ocr.py`，它读 `--format json`
的结构化字段按 severity 判定，三态：`0` 通过 / `1` 拦截 / `2` 无法判定
（2 在报告里记「未生效」，整次审查不得判通过）。

输出格式（三份分开，不许写成一个总分）：

```
## Standards 轴 — PASS / FAIL / UNREVIEWED
证据：gate exit=<0|1|2>；severity 分布；terminal_state
阻塞项：<path:line [severity] category>
非阻塞项：<path:line [severity]>

## 行为 轴 — PASS / FAIL / UNREVIEWED
证据：...

## Spec 轴 — PASS / FAIL / UNREVIEWED
覆盖矩阵：
| 需求条目 | 是否有改动 | 证据(file:line) |
```

**禁止**：用两轴通过掩盖一轴失败；把三轴揉成一个分数；「整体看还行」这类合并裁决。

审查评论若被采纳为规则，交给 `rules-ledger` 固化成 `verify/ledger.tsv` 一行。
