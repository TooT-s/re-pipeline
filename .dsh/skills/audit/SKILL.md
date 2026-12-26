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
# 固定入口（唯一权威，别手写 mutmut 命令 —— §6.7-6 只依赖退出码与固定入口）
D:/python.exe scripts/mutation_report.py           # 人读：击杀率 + 存活体分类
D:/python.exe scripts/mutation_report.py --check   # 基线回归：低于基线 exit 1
```

重跑变异本体（昂贵，约 7.4 分钟 / 855 变异体）才用 `mutmut run`，随后必须回到上面的报告器读结果。
当前基线 `verify/mutation-baseline.json` = **89.2%（357/400）**，只能由 `--write-baseline`
更新，且必须先说明「提升是有意为之」——否则等于偷偷降低闸门（§6.7-3）。

**读法**：`SURVIVED`（存活突变）= 改了代码但没有任何测试失败 = 那块判据是摆设。
**一个存活突变都不许当成好消息**：先确认变异体真的被植入了（`SURVIVED` 才是有效读数；全绿通常是变异没生成成功或测试没跑）。

**逐条归因，不许只报总数**。报告器给出 `STR_CASE` / `STR_WRAPPED` / `STR_LITERAL` / `CODE`
四类标签，但标签是**线索不是判决** —— 每条仍要说清为什么是等价变异（举例：改的是
诊断字符串的子串，而断言用的是退出码；或该变量有恒定的兜底路径）。说不清的那条要
当成真缺口去补测试，不许糊过去。

**退 3 = 没有变异结果**（没跑过，或 mutmut 输出格式变了）。**不得**读成「全绿」。

### 3. OCR 存量扫描

```powershell
python scripts/gate_ocr.py  # ← scan 形状：显式传 --scan
python scripts/gate_ocr.py --scan --path <目标目录或文件>
```

`scan` 模式扫存量、`review` 模式扫 diff。两者不混用：层 3 用 review，层 5 用 scan。

**不许直跑 `ocr scan` 再读退出码**：2026-12-23 实测它对 **2 critical + 3 high 返回 exit 0**
（与 `ocr review` 同一形态，见 `AGENTS.md` §6.2.1）。`scan` 的 JSON 形状**与 review 不同**
——它用 `{"status": "success", "comments": [...]}`，**没有** `manifest` / `schema_version` /
`terminal_state`。`gate_ocr.py` 的 `decide()` 按声明字段的存在性区分两种形状（有 `manifest`
走 review 路径、只有 `status` 走 scan 路径、两者都认不出 → exit 2），两条路径都按 `severity`
分级、都用同一个 `--max-allowed` 阈值。判据 `ocr.gate_decide` 的 26 个分支里 S1–S10 专测 scan
形状，变异体 M4（只认 review 形状）和 M5（scan 不检查 status）守着这两条。

同一段输出喂给闸门后的实测对照：`ocr scan` 原始 **exit=0**，`gate_ocr.decide` 判 **exit=1**，
证据行 `形状=scan status='success'` + `评论 5 条：critical=3 high=1 medium=1` + 逐条
`bad.py:6 [high] bug` / `bad.py:11,16,17 [critical] security`。

### 4. LAWS 回顾材料

若工作区有 `*.bend`（当前**没有**，见 `AGENTS.md` §6.3），用手动技能 `bend-laws` 生成回顾材料交人工判断。没有 `.bend` 就在报告里写「层 4 未生效 + 原因」，不要跳过这一行。

## 输出格式（固定）

```
台账:    PASS | FAIL(<k> stale, <m> missing)
突变:    <n> killed / <m> survived / 未生效(<原因>)   —— 存活清单见下
OCR scan: PASS | FAIL(<k>) | 未生效(<原因>)
          证据: gate exit=<0|1|2>；形状=<review|scan>；severity 分布；status/terminal_state
LAWS:    未生效(无关键模块) | PASS | FAIL
总判定:  PASS | FAIL
证据等级: sampled(<模块名>, <突变体数>)
```

任何一项 FAIL 即总判定 FAIL。**不许用「其他项都过了」宣布存量健康**（`AGENTS.md` §6.5 同一原则下沉到层 5）。

## 与层 1–3 的边界

- 层 1–3 是**闸门**：拦截新改动，跑在每次编辑/提交/PR。
- 层 5 是**体检**：不拦截，但产出「哪些判据是假的」这份清单。
- 把层 5 的成本压到每次提交 = 让闸门变慢到最后被绕过。这是禁止项。
