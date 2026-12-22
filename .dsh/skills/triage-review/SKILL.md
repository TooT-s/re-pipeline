---
name: triage-review
description: "Three-axis code review: Standards (ocr review), behaviour (100x judge), and Spec (requirement-coverage matrix), reported as three independent verdicts. Use when reviewing a branch, PR, or work-in-progress diff before merge, when asked for 代码审查 / review my changes / 三轴审查, or when the Standards axis alone is not enough to justify merging."
---

# triage-review — 三轴审查主入口

对应 `AGENTS.md` §6.5。**三轴独立出结论，禁止合并裁决。**

## 为什么不能合并

三轴判的是三种不同的「对不对」：代码像不像这个仓库的代码、行为是不是真的对、需求是不是每条都做了。合并成一个分数后，两轴通过会自动稀释第三轴的失败——这正是 §6.5 禁止的事。

**任一轴失败 = 整次失败。** 不许说「Standards 和 Spec 都过了，行为轴那点问题可以先合」。

## 准备：定基线

先问清要审什么改动范围。三种基线：

```powershell
git -C "<repo>" merge-base HEAD origin/main   # 相对主干
git -C "<repo>" diff <base>...HEAD            # 提交范围
git -C "<repo>" diff                            # 工作区未提交改动
```

把 `base` 记进报告 —— 没有基线的审查不可复现。

## 轴 1：Standards（用 `ocr review`）

```powershell
ocr review --background "<一句话业务上下文>"
```

- 用 **review 模式**，不用 `delegate`（官方宿主列表不含 DSH，实测通过前不启用）。
- 端点走 OpenAI 兼容接口（可复用现有 DeepSeek key 的兼容地址）。
- 模型：**必须强模型**（§6.6）。
- 判据：**退出码**。0 = 该轴通过；非 0 = 不通过。行级评论原样贴进报告，不做二次解释。
- 不可用（未装/无 key/网络断）时：该轴记 **未生效**，整个审查**不得判为通过** —— 缺一轴就是缺一轴。

## 轴 2：行为（用 100x judge）

只对**功能级**改动启用（100x 完整跑数小时，日常小改用 lite 预设或跳过并记录）。

- 判的是「行为是否真的对」，不是「测试是否变绿」。测试通过是层 2 的事，行为对是这一轴的事。
- judge 不可用时按工具 3 的规则标 **UNREVIEWED**（可接受，但必须写在结论里）。
- 模型：**必须强模型**。

## 轴 3：Spec（逐条覆盖矩阵）

读需求（issue / 对话里确认过的验收标准 / `AGENTS.md` 相关条款），逐条核对 diff 是否覆盖：

```
| # | 需求条目（原文摘录） | 覆盖情况 | 证据（file:line） |
|---|---|---|---|
| 1 | … | 已覆盖 / 部分 / 未覆盖 / 超出范围 | path:line |
```

- **不许抽样**：需求有 N 条就核 N 条。
- 没有需求来源时，该轴记 **无基线**（不是通过）—— 先去补需求，再回来审。
- 模型：**必须强模型**。

## 输出格式（三份独立结论，不许揉）

```
基线: <base> .. <head>
轴1 Standards (ocr review):  PASS | FAIL | 未生效(<原因>)
  证据: exit=<n>；行级评论:
    - <path:line> <comment>
轴2 行为 (100x judge):       PASS | FAIL | UNREVIEWED | 跳过(非功能级任务)
  证据: <judge 结论或判据缺失原因>
轴3 Spec (覆盖矩阵):          PASS | FAIL | 无基线
  覆盖矩阵: <表格>
总判定: PASS | FAIL
  规则: 任一轴 FAIL 即 FAIL；任一轴未生效/UNREVIEWED/无基线 => 总判定只能是 FAIL 或「未完成」，
        不得写成 PASS。
```

## 反模式（见到就停下）

- 把三轴写成一个「综合评分」。
- 「行为轴 UNREVIEWED，但另外两轴都过了，所以可以合」。
- Spec 轴只抽了 3 条需求就宣布覆盖。
- 用 `ocr review` 的通过结论替代行为轴判断 —— OCR 只看代码规范，看不见行为对不对。

## 与 `code-review` 技能的关系

`.dsh/skills/code-review/`（Matt Pocock，双轴 Standards+Spec，靠 subagent 并行）是**可选的轻量替代**：没有 OCR/100x 时用它做两轴。它**没有行为轴**，所以不能代替本技能做合并裁决依据；两者结论冲突时以本技能为准（本技能是 §6.5 的落地）。
