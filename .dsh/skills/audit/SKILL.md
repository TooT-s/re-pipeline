---
name: audit
description: "Run the six-layer pipeline's layer 5 periodic audit: OCR scan over the existing codebase, mutation testing on one module, LAWS review material, and the rule-ledger stale check. Use for weekly/monthly stock audits, when asked 审计 / 定期审计 / 存量审计, or before a release when the commit gates alone are not enough evidence."
---

# audit — 层 5 存量审计

对应 `AGENTS.md` §6.2 层 5 与 §6.2.2 原则 2「证据原则」。层 1–4 只看**本次改动**；层 5 管的是**已经进来的代码**，以及**规则是否还成立**。

## 什么时候用它

- 每周或每月一次；
- 发版前，作为「闸门过 ≠ 存量干净」的补充；
- 有人问「这些测试到底有没有用」时。

## 四件事，各自独立出结论

### 1. 规则台账 stale 检查（必跑，成本秒级）

```powershell
D:/python.exe scripts/ledger.py check
```

退出码 0 = 所有规则覆盖的代码与记录时一致；非 0 = 有 stale/missing，**这些规则不算数**。

发现 stale 后不许直接 `seal` 掩盖：先重新验证该规则描述的行为，确认真成立再 seal。`seal` 的含义是「我刚验过」，不是「让它变绿」。

### 2. 存活突变（防摆设测试）

```powershell
# Python（mutmut，本机 pip 装不上时记为未生效，不许跳过不提）
mutmut run --paths-to-mutate <module>
mutmut results
```

只挑**一个**模块跑，不要全仓——成本随代码量增长，而且目的是抽查判据有没有牙，不是追求覆盖率数字。

**读法**：`SURVIVED`（存活突变）= 改了代码但没有任何测试失败 = 那块判据是摆设。
**一个存活突变都不许当成好消息**：先确认变异体真的被植入了（`SURVIVED` 才是有效读数；全绿通常是变异没生成成功或测试没跑）。

### 3. OCR 存量扫描

```powershell
ocr scan
```

`scan` 模式扫存量、`review` 模式扫 diff。两者不混用：层 3 用 review，层 5 用 scan。

### 4. LAWS 回顾材料

若工作区有 `*.bend`（当前**没有**，见 `AGENTS.md` §6.3），用手动技能 `bend-laws` 生成回顾材料交人工判断。没有 `.bend` 就在报告里写「层 4 未生效 + 原因」，不要跳过这一行。

## 输出格式（固定）

```
台账:    PASS | FAIL(<k> stale, <m> missing)
突变:    <n> killed / <m> survived / 未生效(<原因>)   —— 存活清单见下
OCR scan: PASS | FAIL(<k>) | 未生效(<原因>)
LAWS:    未生效(无关键模块) | PASS | FAIL
总判定:  PASS | FAIL
证据等级: sampled(<模块名>, <突变体数>)
```

任何一项 FAIL 即总判定 FAIL。**不许用「其他项都过了」宣布存量健康**（`AGENTS.md` §6.5 同一原则下沉到层 5）。

## 与层 1–3 的边界

- 层 1–3 是**闸门**：拦截新改动，跑在每次编辑/提交/PR。
- 层 5 是**体检**：不拦截，但产出「哪些判据是假的」这份清单。
- 把层 5 的成本压到每次提交 = 让闸门变慢到最后被绕过。这是禁止项。
