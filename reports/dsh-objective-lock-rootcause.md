# 根因：billion-context 的「旧目标永久 binding」

> **读前须知（2026-12-19 补）：本文含「原先判断不成立」的更正段**（正文内以「不成立」「已被推翻」标注）。结论本身（定责 billion-context 默认 pack）未变，但读正文时请留意行内的更正标记。

**症状**（用户原话，m00001）：多轮对话里目标已经转变，模型仍把最初的提示词当目标，
影响接下来该做的事。用户怀疑是上下文压缩插件或某个 MCP。

**定责结论：billion-context 0.1.219 的默认 prompt pack，与任何 MCP 无关。**

---

## 1. 两条并列的通道，任一条都足以复现

### A. 提示词语义：旧目标没有失效条件

默认包 `summariesInContext` 段原文：

> An **"Open objectives:"** line ... those objectives **remain binding until** the user
> completes, cancels, or supersedes them.

问题不是「有 open objectives」这个概念，而是**唯一的失效条件全靠用户显式说「做完了 / 不做了」**。
用户换话题是最常见的转向方式，而换话题不写任何关键字；于是旧目标在模型看来永远有效。

实测（跨会话量化，`tmp/diag/session_scan.py`）：把「用户显式转向语」
（`不用管|先别|改成|换个|算了|停止|不要再|已解决|跳过|ignore that|forget it|instead`）
与之后第一次 compress 调用里写的 `Open objectives:` 行做对照：

| 会话 | 显式转向次数 | 转向后 compress 仍列为 open |
|---|---|---|
| session-399abdc2 | 3 | 用户已说「不用管」的项目仍写进 `Open objectives:` |
| session-b1a60b88 | 33 | 旧目标（`完成全量审计…`、`探测 GUI-only 功能…`）被继续携带 |

保留量：`Open objectives:` 行在历史里被反复重抄 —— session-b1a60b88 **320 行 / 45403 字符**
（compress 调用 164 次）；session-399abdc2 **141 行 / 51329 字符**。

### B. 线格式：首条 user 消息被逐字 pin 住，永不折叠

`bili-GMQIBOHH.js` 的 `rebuildMessages(...)`：

```js
let firstUserPinEnd = firstUserIndex + 1;
if (firstUserIndex >= 0) {
  const firstWire = wireIndexOf(messages[firstUserIndex]);
  if (firstWire !== void 0) {
    while (firstUserPinEnd < messages.length &&
           messages[firstUserPinEnd].role === "user" &&
           wireIndexOf(messages[firstUserPinEnd]) === firstWire) firstUserPinEnd++;
  }
}
```

重建时 `for (let k = index; k < firstUserPinEnd; k++) result.push(messages[k])` —— 
**首条 user 消息逐字进每个请求，不参与任何折叠**。（`preserveFirstUser` / `pinFirstUser`
这类开关**不存在**，全 dist 零命中。）

线上验证（本次转储 43 个出网请求）：两个会话的 `firstUser` 长度恒为 **24728 / 24752 字符**，
从 32 条消息到 189 条消息的会话里**一字不变**。这就是「最初的提示词」为什么一直在场。

**A + B 叠加**：B 保证原话永远在 wire 上，A 保证没有任何规则让模型把它降级 —— 
两处都没有错到「会崩」，但合起来就是用户看到的现象。

---

## 2. 为什么不是 MCP

同一时间段内 11 个 MCP 后端（216 个动词）全部与压缩无关；`system[0]` 是压缩提示词，
`tools[]` 是工具表，两者互不写入。把 MCP 全关掉，A 与 B 都照旧成立。

## 3. 为什么「换个内置 pack」治不好

| pack | `remain binding until` | `SUPERSEDED BY TOPIC SHIFT` |
|---|---|---|
| `default` | 1 | 0 |
| `lean` | 2（`binding until`） | 0 |
| `objective-ttl`（本仓新增） | **0** | **1** |

`lean` 只是更短，语义同病。这是必须记的一条：**症状不是「prompt 太长」，换短包无效。**

---

## 4. 修复（落盘，非建议）

### 4.1 新增 pack `~/.config/billion-context/packs/objective-ttl.json`（v1.0.0）

- `promptSections.summariesInContext`：把永久 binding 换成

  > An "Open objectives:" line is a **LEAD, not a standing order**. ... Treat an objective
  > as current **ONLY while the user's most recent messages are still about that same
  > subject**. Once the user has moved to a different subject, the earlier objectives are
  > **SUPERSEDED BY TOPIC SHIFT**: do not resume them ...

  并补 `Where a summary's account of the current task conflicts with the current messages,
  the current messages win.`

- `promptSections.howToCompress`：默认 6210 字符规则原文 **+** 追加
  「Objectives — carry them, with an expiry rule」四条（含 `Superseded objectives:` 段、
  `Distillation does NOT resurrect objectives`）。

### 4.2 配置 `~/.config/billion-context/billion-context.json`

```json
"compress": {
  "promptPack": "objective-ttl",
  "acknowledgePromptsRisk": true,
  "prompts": { "tier2DistillRules": "...", "tier3CondenseRules": "..." }
}
```

`acknowledgePromptsRisk: true` **不是可选项** —— `resolveCompressPrompts()` 在它为假时
会 `log("warn", "prompts override IGNORED ...")` 并**静默回退默认**。缺了它，
`prompts` 补丁等于没写，而日志里只有一行 warn。

**为什么两层都要改**：pack 只能改 system prompt 的通用段；T2/T3 蒸馏拿的是
`deps.prompts.tier2DistillRules` / `tier3CondenseRules`
（`bili-74GWUQYD.js:657994`：`const rules = sourceTier===1 ? deps.prompts.tier2DistillRules
: deps.prompts.tier3CondenseRules;`），**pack 够不到**。只改 pack 的话，蒸馏层仍会把旧目标逐字重抄。

### 4.3 顺带纠正一个死配置

`pack` 里的 `prompts` 块是**死的**：`sanitizePackSurface` 收进 `surface.prompts`，
但全 dist 里 `surface.prompts` **零消费者**。只有 `promptSections` 生效
（`COMPRESS_SECTION_KEYS` 九个键）。别往 pack 里写 `prompts` 期待它生效。

---

## 5. 验证（四条独立证据）

### 5.1 生产代码 A/B（直接 import dist chunk，不重写被测逻辑）

`buildCompressSystemPrompt(resolveCompressPrompts(cfg), resolveCompressSurfaceDetailed({promptPack}).surface.promptSections)`
→ default 12934 字符 / objective-ttl 13559 字符，标记计数见 §3 表；
`KEEP VERBATIM` / `WHEN NOT TO COMPRESS` / `MEDIA REFS` / `ACP TAGS` 全部 =1
（防止「修好锁定却把压缩规则删光」）。

### 5.2 线上出网请求体（这一条才算端到端）

临时开 `diagnostics: {dumpBody: true, dumpReq: true}` 抓 43 个真实请求（全部成功解析）：

| session | 请求数 | `system[0]` 长度 | `remain binding until` | `SUPERSEDED BY TOPIC SHIFT` |
|---|---|---|---|---|
| 399abdc2 | 18 | 15415 | **0** | **1** |
| ea7923aa | 25 | 15415 | **0** | **1** |
| **合计** | **43** | 全为 15415 | **0**（43/43） | **1**（43/43） |

即：新提示词**真的随请求发出**，不是只在我拼的字符串里成立。
（证据摘录：`tmp/bili_wire_evidence.json`；明文转储含凭据，已按 §6 删除。）

### 5.3 运行时代理确实在解析这个 pack

往 pack 里临时塞 `toolPrompts.compress.description = "MARKER-7f3a ..."` →
`POST /__bili/config/reload` 后 `/__bili/plugin/manifest` 出现 marker 3 次，reload 前 0 次；
删掉 marker 再 reload → 0 次。**未重启进程。**

### 5.4 门禁与反证

`tmp/gate_bili_objective_ttl.{mjs,py}`，14 条断言（3 条阳性对照 `P1a/P1b/P2` + 11 条结论 `N1–N5`）：

- 正常：`GREEN 14 / FAIL 0`
- `--mutate`（内存删 LEAD/TOPIC SHIFT 段，不写盘）：`MUTANT KILLED`，红的正是 N2
- **端到端反证**：把 `promptPack` 切回 `default` → runner 判 `RED（GREEN 12 / FAIL 2）`；
  切回 `objective-ttl` → `GREEN`。这是最强的一条 —— 判据能抓到病灶，不是只在干净配置上绿。

阳性对照为什么必须是 `default`/`lean`：**哪天它们也变干净了，说明测的不再是那个病灶，
判据要重写而不是变绿。**

---

## 6. 遗留与坑

- **T2 蒸馏至今从未运行过**：`bili.log` 反复写
  `T2 distillation not ready: summary pool 40–46K tok < 75K threshold`
  （阈值 = `1.5 × interval`）。所以 §4.2 的 tier2/tier3 补丁**还没在生产上被执行过**，
  只有 5.1 的静态 A/B 证明它到达了 system prompt。这是诚实的缺口，不是已经验完。
- **首条 user 的 pin 无法用配置关闭**，只能靠 A 的语义修正让它不再驱动行为。
  若日后要真正消除 B，需要改 `rebuildMessages`（本仓不 patch 生产 chunk）。
- **明文转储含凭据**：`raw/` 591.5 MB + `dumps/` 61.2 MB，dump 文件自带
  `PLAINTEXT DUMP — … may contain credentials; scrub before sharing`。用完立即
  `rm -rf` 两个目录并把 `diagnostics` 从配置删掉 —— §6 的两步都做了。
- 抓 dump 前先备份配置：`tmp/bili_config_before_dump.json`（`compress` 段与还原后逐键一致）。
- `ops_write_file` 在本会话报 `CAPABILITY_NOT_SELECTED`，本轮一律用 `ops_bash` + heredoc 落盘。
- **门禁必须用 `D:/python.exe` 跑**：用系统 python 启动 runner 会让三条 gate
  （`sturb_golden` / `sturb_equiv` / `gh_mcp`）报 `CRASH`，原因是缺 `unicorn` / `mcp`，
  不是被测对象错。换 `D:/python.exe` → `GREEN 31 / 非绿 0`。
  **这是一次真实的假红，判据的失败可以来自通道错误。**

## 7. 复跑

```powershell
D:/python.exe tmp/run_all_gates.py --only bili_objective_ttl       # 正常：GREEN 14
node tmp/gate_bili_objective_ttl.mjs --mutate                      # 变异：MUTANT KILLED
D:/python.exe tmp/run_all_gates.py                                 # 默认 fast 档：GREEN 31 / 非绿 0
D:/python.exe tmp/gate_manifest_check.py                           # 台账：PASS 8 / FAIL 0
```
