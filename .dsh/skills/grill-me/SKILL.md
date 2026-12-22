---
name: grill-me
description: "编码前的需求拷问：在写任何代码之前，把需求/计划/设计逐条问到能站住。Use when about to start implementing something whose requirements are still vague, when the user says 拷问我 / grill me / 别急着写 / 先问清需求, or when you catch yourself filling in ambiguous requirements before a plan exists."
---

<!-- 2026-12-22 修复记录（旧正文只有一行 `Call the Skill tool with "grilling".`，而本机不存在
     名为 grilling 的技能 —— 那是个空指针，`/grill-me` 当时调用必然失败）。

     为什么不把上游的 grilling 也复制过来：任务书工具 2 明确限定「只复制 skills/grill-me 和
     skills/code-review」，整包/额外复制越界。所以改为指向本机**已经存在**的等价技能。

     这是摘取式安装的固有代价：被摘的技能如果引用了同包内的兄弟技能，那条引用会悬空。
     升级时（clone 上游 → diff）应重新确认上游 grill-me 是否仍依赖外部兄弟技能。 -->

# grill-me — 编码前拷问需求

**执行方式：调用 `skill` 工具加载 `interview-me`，然后按它的流程走。**

`interview-me` 已常驻本机（superpowers 包，`~/.agents/skills/interview-me/`），做的就是这件事：一次只问一个问题，问到约 95% 确信为止，把「用户以为自己要的」和「用户实际要的」分开。它的触发词里本来就包含 "grill me"。

## 为什么是转调而不是重写

`AGENTS.md` 约束 1：不重复 superpowers 已覆盖的方法论。拷问需求的方法论在 `interview-me` 里，这里再写一份会立刻和它漂移——两份都改不动，两份都不算数。

本技能存在的理由只有一个：**给这件事一个用户可主动触发的短名字**（`/grill-me`），并在 `AGENTS.md` §6.1 里作为「编码前」这一步被点名。

## 边界

- 只管**编码前**。已经进入实现的，用 `systematic-debugging`（出 bug）或 `test-driven-development`（写功能）。
- 需求已在对话里被拷问过的，不重复（`AGENTS.md` §6.1）。
- 拷问的**产出**是需求条目，不是代码；这些条目之后会成为 `triage-review` 的 Spec 轴输入，所以要么落到文件，要么在对话里明确列出——光在脑子里过一遍没用。
