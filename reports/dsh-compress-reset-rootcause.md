# DSH 会话压缩工具故障根因与修复

> **读前须知（2026-12-19 补）：本文 §9.4 一带撤回了一条早先结论** —— 「回灌 live state 就会静默丢历史」不成立；`activeBlockCoveredIds` 的陈旧是**派生列陈旧**，不是 live 行为缺陷。正文保留原文，撤回见 §9.4。

**日期**：2026-12-11
**对象**：`billion-context` 0.1.219（DSH 的压缩插件）
**结论一句话**：压缩工具不是「坏了」，它有两个独立问题——**一个观测性缺陷（ref 引用启发式被接进了不可逆清零路径）** 和 **一个入参契约缺陷（compress 只认 header 形式）**。前者在本机已经武装了 95 个会话、其中 1 个持有 7 个压缩块，跑未打补丁的代码就会全灭；后者是「compress 失败」这个用户可见症状的真正原因。

---

## 1. 用户可见的症状

`C:\Users\20484\.local\state\billion-context\bili.log`（覆盖 2026-12-11T00:07:01 起）：

| outcome | 次数 |
|---|---|
| `applied` | 21 |
| `success` | 10 |
| `refused` | **1** |

那唯一一次拒绝的完整链路（会话 `session-458f8f5d-28a3-4475-8f2e-fa49c4fbc0e9`，00:28:21）：

```
[acp-compress-input] rejected: kind=content-not-array invalidItems=1 keys=[content]
  reasons=[entry 0: line entry: no mNNNNN/bN refs in header]
[acp-proxy: rejected entry: ...]
tool compress executed via plugin (routed by native, #1685)
  (1146 chars, outcome=refused, reason=parse:content-not-array)
```

**这是入参形态问题，不是数据损坏**：`compress` 只接受「每段以 `mNNNNN–mNNNNN` 头行开头的纯文本行形式」，把内容包成 JSON 对象就会被 `kind=content-not-array` 挡掉。

第二种拒绝形态是 `no net shrink`（`bili-74GWUQYD.js`）：

```js
nextTokens >= block.compressedTokens && nextTokens >= defaultCountTokens(block.summary)
// 外层整单拒绝
r.blocksCreated > 0 && touchedBlocks > 0 && netDelta <= 0
compressResult(receipt, "refused", 0, "gate:no-net-shrink")
```

回执原文：「Nothing was folded: no block was created and the context prefix/cache were left untouched.」

**⇒ 「压缩工具坏了」的实际体验 = 这两种拒绝。它们都不损坏数据。**

---

## 2. 真正的破坏性缺陷：观测性启发式被接进了清零路径

### 2.1 触发点

`dist/chunks/bili-KKNVCWT4.js` 的 `detectGenerationBoundary`（原版 1231 字符）：

```js
function detectGenerationBoundary(session, messages, log2) {
  if (readGenerationBoundary(session)) return true;
  if ((session.stats?.requests ?? 0) > 1) return false;      // 只在会话第一轮生效
  if (messages.length === 0) return false;
  const frontier = highestMappedIndex(session.state);
  const stale = new Set(); let found = false;
  for (const m of messages) {
    if (m.role === "system") continue;
    const text = m.text; if (!text) continue;
    REF_CITATION_RE.lastIndex = 0; let match;
    while ((match = REF_CITATION_RE.exec(text)) !== null) {   // /\bm(\d{4,})\b/g
      const n = Number(match[1]);
      if (n > frontier) { stale.add(n); if (stale.size >= MIN_DISTINCT_STALE_REFS) { found = true; break } }
    }
    if (found) break;
  }
  if (!found) return false;                                   // MIN_DISTINCT_STALE_REFS = 2
  let maxStale = 0; for (const n of stale) maxStale = Math.max(maxStale, n);
  const record2 = { at: Date.now(), frontier: indexToRef2(frontier), maxStaleRef: indexToRef2(maxStale) };
  (session.metadata ?? (session.metadata = {}))[STORAGE_KEY] = record2;   // "generationBoundary"
  markDirty(session);
  markNativeCompactionBoundary(session);        // ← 这一行把「备注」接成了「不可逆清零」
  log2?.(...); return true;
}
```

该函数自己的日志文案是 **"standing generation-boundary note active"**——设计意图只是打一条 note。但它调用了 `markNativeCompactionBoundary`，而后者写：

```js
function markNativeCompactionBoundary(session) {
  session.metadata.nativeCompactionBoundary = { at: Date.now(), pendingRebase: true };
  markDirty(session);
}
```

下一轮任意车道入口的 `reconcileNativeCompactionBoundary` 就会执行 `resetSessionCompression`。

**为什么这个启发式会误命中**：只要会话里出现 ≥2 个形如 `m12345` 且数字大于当前 frontier 的文本，就被判定为「账本被重新锚定过」。而 `mNNNNN` 是**本工具自己的消息引用格式**——agent 在任何对话里写出「你在 m33955 说过」这种句子，就足以武装一次不可逆清零。

### 2.2 销毁面

`dist/chunks/bili-Z22UTLRN.js` 的 `resetSessionCompression`：

```js
session.state = createInitialState();      // blocks 清空
session.blockContents.clear();
session.contentStore = void 0;
session.contentStoreDirty = true;
session.pendingRetrievals.length = 0;
// ...删除大量 stats/metadata 字段
session.metadata.nativeCompactionAt = Date.now();
```

**不写任何 archive。** 块号、覆盖的 id 集合、ref 映射全部瞬间消失。

### 2.3 上游同样确认了这条路径

- [Issue #8362](https://github.com/ranxianglei/billion-context/issues/8362)（open，12 评论）报告旧会话升级后 44 个压缩块清零、历史原文回灌约 922 万 token。
- 维护者确认 0.1.219 的 #8098（commit `e4b056023aa`）把 `src/agent/pi-msgids.ts` 的 ID 解析从**内容指纹比对**改成**纯位置对齐**，旧会话因此开始接收 DSH 原生 UUID，而 blocks 仍锚在 `h_…`，覆盖 ID 全量失配。
- 但维护者另一次核对（commit `3722037d1` vs v0.1.218 tag）明确：**破坏性循环早于 0.1.219 就存在**，该 warn 自 v0.1.189 的 `f48424c41`/#2432 引入。**降级到 0.1.218 不能修好。**
- [PR #6362](https://github.com/ranxianglei/billion-context/pull/6362)（已关闭、未合并）正是把 `markNativeCompactionBoundary(session)` 加进 `detectGenerationBoundary` 的那次改动，代价一项写着「pre-reset archive blocks are dropped」。**这段逻辑已经在本机安装的 0.1.219 里。**
- 版本核对：`npm view billion-context version` = **0.1.219**，与本机安装一致 ⇒ 不是「升级到更新版」引入。

---

## 3. 本机实测：破坏面没有想象中大，但有一个实打实的待爆点

对 `C:\Users\20484\.local\share\billion-context\sessions\index.db`（667 会话）逐条读 `metadata_json`：

| 指标 | 数值 |
|---|---|
| 总会话 | 667 |
| 被武装（有 `nativeCompactionBoundary`） | **95** |
| 其中 `pendingRebase: true` | 95 |
| `rebasedAt` 存在 | **0** |
| `nativeCompactionAt` 存在 | **0** |
| 武装且有 active 块（危险） | **1** |

- **本机从未真正执行过一次 reset**（`rebasedAt` / `nativeCompactionAt` 均为 0）。
- 95 个武装会话中 **94 个是 Mnemon 子代理**（`mnemon-review-v1-*` / `mnemon-run-v1-*`），仅 11 条左右消息、0 个块、`compressionCount` 键根本不存在 ⇒ 零可丢失内容。
- **唯一风险点**：`session-bb22e1d6-1b7d-4857-b958-7ff2031b79d5`——武装 + 7 个 active 块 + 911 个 id 覆盖 + 30067 条 refs。一旦 resume 且跑未打补丁的代码就全灭。
- 当前活跃的三个会话（`session-458f8f5d` / `session-2ee3d412` / `session-399abdc2`）均未武装、健康。

### 3.1 追加核查：块号连续性只有 1 例异常，且不可归因 reset

`session-6405bf6e-d0d0-4566-ad23-4ecc73e96750` 缺 `b1..b23`（`next_block_id=59`、现存 35 行、3208 条消息、`biliVersion 0.1.218`、**无 `nativeCompactionAt`**）⇒ 另有成因（`DELETE FROM blocks WHERE session_id=?` 存在于 `deleteSession` 与 envelope 导入清理），不是本缺陷。

**⇒ 「95 个会话被毁」的直觉是错的。真实损失：0 次已发生的 reset，1 个待爆点。**

---

## 4. 修复

补丁脚本 [tmp/bili-fix/patch-bili.mjs](tmp/bili-fix/patch-bili.mjs) 已应用于：

- `C:\Users\20484\.dsh\profiles\desktop\node_modules\billion-context\dist\chunks\bili-Z22UTLRN.js`
  （733093 → **736473** B，`bili-patch` 命中 5 处，sha256 `e1edf54382d89c91…`）
- `C:\Users\20484\.dsh\profiles\desktop\node_modules\billion-context\dist\chunks\bili-KKNVCWT4.js`
  （2054448 → **2054879** B，`bili-patch` 命中 2 处，sha256 `f8c7bf55d5a7b40c…`）

两者 `node --check` 均通过。备份：`tmp/bili-patch-backup/20261210-235735__bili-Z22UTLRN.js`（`d2727721…c125`）、`20261211-004041__bili-KKNVCWT4.js`（`dc185ae0…2740`）；原始 dist 另存 `tmp/bili-fix/orig-dist/chunks/`。

### P1 — `detectGenerationBoundary` 不再顺手武装

```js
markDirty(session);
/*bili-patch:v1*/if((Array.isArray(session.state&&session.state.blocks)?session.state.blocks.filter(b=>b&&b.active).length:0)>0){
  console.error("[bili-patch] generation-boundary note recorded but NOT armed: session still holds active compression blocks. ...")
}else{ markNativeCompactionBoundary(session) }
```

**只去掉「顺手武装」，保留「打备注」这个原设计意图**（`generationBoundary` 仍被写入，`markDirty` 仍被调用）。

### P2 — `foldCoverage` 增加 id 方案迁移判别

```js
/*bili-patch:v1*/function biliIdScheme(id){ /* "h_…" → "h_", uuid → "uuid", … */ }
// matched === 0 且 incoming 与 covered 的方案完全不重叠 → 判为迁移，返回 null（不再报 drift / 不再 rebase）
```

**只有「整方案彻底消失且零匹配」才判迁移**，部分匹配完全走原算术。

### P3 — `reconcileNativeCompactionBoundary` 拒绝归因于备注的武装

```js
const activeCount = biliActiveBlockCount(session);
if (activeCount > 0 && biliArmedByGenerationNote(session, boundary)) {   // |boundary.at - generationBoundary.at| <= 2
  session.metadata.nativeCompactionBoundary = { ...boundary, pendingRebase: false, disarmedAt: Date.now(), disarmedReason: "..." };
  markDirty(session);
  console.error("[bili-patch] refused native-compaction rebase: ... Disarmed; compression state kept.");
  return false;
}
```

### P4 — 真 rebase 前留可复原墓碑

```js
biliArchiveNativeRebase(session);   // 写 session.metadata.preCompactionArchive + compactionBoundary.archivedBlocks
resetSessionCompression(session);
```

存档条目形态：`{ at, reason: "compression state reset by a native-compaction boundary; …", block: { blockId, startRef, endRef, startSeq, endSeq, tier, effectiveMessageIds, directMessageIds, summary } }`。

---

## 5. 验证（全部用真实库数据，A/B 对照）

隔离方式：`BILI_SESSIONS_DIR` / `XDG_DATA_HOME` / `XDG_STATE_HOME` 指向 `tmp/bili-fix/ab/scratch-*`，`BILI_STORAGE_UNIFIED=legacy` ⇒ **生产库只被只读打开**。产物在 `tmp/bili-fix/ab/`。

| 对照 | 原版 | 补丁后 | 结论 |
|---|---|---|---|
| **真实会话 reconcile**（7 块 / 30067 refs） | `activeBlocks 7→0`、`refs 30067→1`、`archive: null` | `activeBlocks 7→7`、`refs 30067→30067`、打 refuse 日志 | **完全保住** |
| c1 无备注、真 native 压缩 | reset | reset | 语义不变 |
| c2 有备注但 0 块 | reset | reset | 语义不变 |
| c3 `boundary.at` 偏差 5000 ms | reset | reset | 语义不变 |
| f2 同方案只留 40% | `{expected:911, matched:365}` | 同 | 算术不变 |
| **迁移正对照**（covered 全 `h_`、live 全 uuid） | `{expected:300, matched:0}` ← #8362 的 0/N 形态 | **`null`** | 误判消除 |
| 边界：留 1 个 `h_` | `{expected:300, matched:1}` | 同 | 不吞真改写 |
| 边界：同方案缺 3 个 | `{expected:300, matched:297}` | 同 | 不吞真改写 |
| **detect d1**（2 条陈旧引用 + 7 块） | `armsRebase: true` | **`armsRebase: false`**，备注仍写入 | 武装被阻断 |
| detect d2（0 块） | `armsRebase: true` | 同 | 无块可保护时不变 |
| detect d3/d4（requests>1 / 只有 1 条引用） | `false` | 同 | 早退逻辑未破 |
| **真 rebase 存档** | 7 块销毁、`archivePresent: false` | 7 块销毁、`archivePresent: true`、b1..b7 全在 | **静默丢数据已消除** |

### 5.1 曾踩过的坑（已修正）

第一次做 `detect` 的 A/B 时，切片是从**已打补丁的安装目录**取的，导致「原版」也打 `[bili-patch]` 告警、两边输出完全相同——那次对照**无效**。必须从 `tmp/bili-fix/orig-dist/chunks/` 重新切片：重切后原版 **1231 字符**、补丁版 **1712 字符**，`bili-patch` 标记分别为 False / True，对照才成立。

### 5.2 `foldCoverage` 返回 `null` 的安全性

6 个调用点逐个核对（`bili-KKNVCWT4.js` 偏移 `487345` / `483503` / `490833` / `885506` / `963846` / `990507`）：

- `@487345`、`@483503` 都**先判空再用**：`if(localGap && (codexHit || dshHit))`、`const rebase = covered.size === 0 || gap !== null`
- 其余四处都是 `if(gap) log2("warn", ...)` 纯观测

**⇒ 返回 `null` 不会引发任何 TypeError**，只是不再报 drift、不再 rebase。

---

## 6. 诚实边界

1. **存档墓碑只存块壳，不存摘要正文。** `preCompactionArchive` 每条是 `{ at, reason, block }`，`block` 内含 `compressedTokens` / `effectiveMessageIds` 等元数据，但 `archiveHasSummaryText: false`。摘要正文要靠 `content` 表（P1/P2/P3 都没改 content 的 refcount 释放逻辑）。所以准确说法是「**块壳可重建、正文需另从 content 表取**」。
2. **补丁已于 2026-12-11 09:33 重启后生效**（见 §8）。本节旧文写的是重启前状态（PID 21668，`StartTime 2026/12/10 20:42:44`），保留以记录当时结论。
3. **本机 0 次实际 reset**，所以「修复」的收益在未来（`session-bb22e1d6` resume 时），不在过去。
4. **P2 的迁移判据是保守的**：只有「整方案零重叠」才判迁移。若 DSH 将来做**渐进式** ID 迁移（部分旧 ID 保留），仍会落回原算术并可能误报——这个场景没有真实样本，未验证。
5. **PR #6362 已关闭未合并**，上游是否接受此方向的修法未知；本补丁是本地 monkey-patch，随插件升级会丢失。

---

## 7. 建议的下一步

1. **重启代理**（或重启 DSH）让补丁生效——这是唯一让 P1/P3 起作用的方式。
2. 重启后对 `session-bb22e1d6-1b7d-4857-b958-7ff2031b79d5` 做一次 resume 验证：应当看到 `[bili-patch] refused native-compaction rebase: …` 且 7 个块仍在。
3. 把本报告与补丁上游化（对照 PR #6362 的方向），争取进入正式版本，否则每次升级都要重打。
4. 若要恢复 `session-6405bf6e` 缺失的 `b1..b23`，走 content 表 + 备份块壳逐条重建，不要依赖 `preCompactionArchive`（它在 reset 之前不存在）。

---

## 8. 重启后验证（2026-12-11 09:33 重启，本节为实测）

### 8.1 运行中的进程确实加载了补丁字节

| 证据 | 值 |
|---|---|
| 代理进程 | pid **14428**，`node --import …/dsh-cost-meter/lib/billion-context-preload.js …/billion-context/dist/index.js start --host 127.0.0.1 --port 18787` |
| 新 node 启动时间 | 2026/12/11 **09:33:01–09:33:08**（晚于补丁 mtime 00:40:41） |
| instance 文件 | `~/.local/state/billion-context/instances/63e7294e-….json`，`version 0.1.219`、`pid 14428`、`port 18787` |
| **`codeFingerprint`** | `826e00febb0d6271c2ac9976f3d49d72960ef5571fc62cfdc74fa71c8fe6da52` |

该 fingerprint **恰好等于 `dist/index.js` 的 sha256**（143746 B）⇒ 运行实例指向的就是已打补丁的那棵树，不是 `desktopcheck` 下 12-07 的 pristine 副本。

### 8.2 `bili.log` 里 `bili-patch` = 0，不等于补丁没生效（重要纠正）

`bili-AHHHYHWD.js` 的 spawn 段：子进程 `stdio:["ignore", logFd, logFd]`，`logFd = path.join(os.tmpdir(), \`bili-proxy-${port}.log\`)`。补丁的告警走 `console.error` ⇒ 落到 `C:\Users\20484\AppData\Local\Temp\bili-proxy-18787.log`（89609 B，470 行），**不进 `bili.log`**。

那份 stderr 日志里 `bili-patch` 同样是 0，因为本次 run 至今没有会话走进 disarm 分支——是「守卫未被调用」，不是「补丁未加载」。§8.3 的静态断言才是判据。

### 8.3 静态断言：35 passed / 0 failed

`node tmp/bili-fix/verify-installed.mjs` 直接在**安装目录字节**上跑（不是模式匹配），覆盖 `foldCoverage` 迁移判别、`reconcileNativeCompactionBoundary` 8 项（含「note-armed boundary 被 disarm 而非执行」「resetSessionCompression 未被到达」「blocks 原封不动」）、`detectGenerationBoundary` 真执行 13 项（含「有 live block ⇒ 不调 markNativeCompactionBoundary」「0 块 ⇒ 仍武装（#6362 修复语义保留）」）。

另核：`resetSessionCompression` 在**整个 dist 里只有一个真实调用点**（`bili-Z22UTLRN.js` @469293，位于 `reconcileNativeCompactionBoundary` 内），正是被守卫覆盖的那处 ⇒ **没有第二条未守卫的清零路径**。

### 8.4 生产等价字节 A/B（不是直接比文件）

`dsh-cost-meter` 在加载时还会用 `billion-context-patch.js` 对 request/transport/summary 再做一次 AST 改写（加 `__dshCm*` metering）。所以直接比 dist 文件不足以证明线上行为。
`tmp/bili-fix/ab/build-prod-dist.mjs` 复现了这条 loader 路径（注入真实 helper URL），`ab-reconcile.mjs` 在**真实受害会话**上跑两臂：

| 臂 | 结果 |
|---|---|
| pristine | `activeBlocks 7→0`、`refs 30067→1`、`rebasedAt` 写入、**块全毁** |
| prod 等价字节（loader 改写 + patch） | `activeBlocks 7→7`、`refs 30067→30067`、`disarmedReason` 写入、`nativeCompactionAt: null`、**块全存** |

⇒ 经过 loader 二次改写后补丁仍然有效（这是重启前没验证过的一层）。

### 8.5 线上运行数据

- 重启后（`>= 2026-12-11T09:25`）`bili.log` 4806 行：**compress `outcome=applied` 7 次，`refused` 0 次**。
- 只读库：691 会话 / 1139 块 / 358 活跃块；`rebasedAt`=0、`nativeCompactionAt`=0、`disarmedAt`=0、`preCompactionArchive`=0 ⇒ **重启后 0 次清空，0 次新损害**。
- `nextBlockId <= max(blockId)` 的会话：**0**（无块号冲突风险）。
- 持久化的 `deadRefs`：**0 个会话**。

### 8.6 仍未闭合的缺口（不能算「已修」的部分）

1. **`disarmedAt` 计数为 0 ⇒ 守卫从未被真实触发过。** 它的正确性目前只有静态断言 + 真实数据 A/B 支撑，没有一次线上疲劳验证。`session-bb22e1d6` 仍是 `pendingRebase=true` + 7 活跃块（即 §5 那个待爆点），要等它真被 resume 才会走到守卫。
2. **`I2 violation: mid-history-drop` 仍在发生**：重启后 180 次（`@7` ×98、`@1098` ×66），另有 `mid-insertion @133` ×16。它们是 **observability warn，不阻断压缩**，但与「压缩后上下文变短」的观感直接相关，属**独立缺陷**，本补丁不覆盖、本轮未修。
3. **`gate:cannot-anchor`（16 次）会把 ref 永久记成 DEAD**：`bili-GMQIBOHH.js` @940046 处 `state.deadRefs=[...new Set(deadRefs)].sort(…)`，之后 `@"no range that includes them can compress now or later, whatever the neighbors"`。当前库中持久化 `deadRefs` 为 0，故未观察到棘轮式累积，但该路径本身是单向的。
4. **补丁仍未固化**：`Get-ScheduledTask` 无相关项，Startup 只有 HuyaExternal / ida-mcp-watchdog / marvis-bridge / xerj-node ⇒ **插件升级会冲掉补丁**，需重跑 `tmp/bili-fix/patch-bili.mjs`（幂等，`--dry-run` 可预检）。

## 9. I2 `mid-history-drop` 追查结论（2026-12-11 10:55，只读了 `bili.log` + `index.db`）

§8.6 第 2 条留下的「仍在发生」经这一轮查清：**它不是数据丢失，是判据的豁免表喂错了。**

### 9.1 155 条告警，致命类 0 条

按 kind 归类（重启后全量）：

| kind | 次数 | 会不会被上游 400 |
|---|---|---|
| `mid-insertion` | 116 | 否 |
| `mid-history-drop` | 39 | 否 |
| `unpaired-tool-call` / `unpaired-tool-result` | **0** | **是 —— 一条都没有** |

`judgeInboundOutbound` 里真正会触发上游 400 的是 `egressPairingViolations`（`#4862`），
它单独成函数、单独计数。I2 的 drop/insertion 只是「逐元素对账没对上」，不进配对检查。
所以「压缩后上下文变短」的观感**不是**这 155 条造成的。

### 9.2 两种形状，都不是丢数据

- **`mid-history-drop @7`（39 次，全在 `session-399abdc2`）**：被点名的是
  `overall_mcp_list#call_01_d49iLji8WUvDnSwm0aJB0228`。在 `index.db` 里按 call id
  **和**按 tool 名 `overall_mcp_list` 检索，命中数都是 **0** —— 这条消息从未进入 ledger。
  它只有 tool-call、没有 tool-result，是注入式孤儿，被 `stripOrphanedToolCalls`
  按设计丢掉（那个函数对 compress 工具才豁免）。
- **`mid-insertion @133`（116 次，全在 `session-458f8f5d`）**：被点名的是 host 自己
  塞进来的 `<system-reminder> ... describes your current session`，属 host 侧
  会话元数据重发，bili 没动它。

### 9.3 为什么判据会错：`coveredIds` 是 id 集合，prune 的判据是 seq 区间

```js
// bili-GMQIBOHH.js @759754  —— prune 的覆盖判据有两个来源
function coveredMessageIds(state){...block.effectiveMessageIds}        // id 口径
function coveredSeqIntervals(state){... block.startSeq / block.endSeq} // seq 口径
// rebuildMessages: if(isCovered(id,coveredBases)) continue;            // ← 用 id
//                  if(isCoveredBySeq(m.ledgerSeq,seqIntervals)) continue; // ← 用 seq
```

```js
// bili-74GWUQYD.js @350061  —— 判据只认 id 口径
if(folded && coveredIds?.has(e.id)){ covered++; continue }
```

`activeBlockCoveredIds()`（@351858）只从 `effectiveMessageIds` 建集合。于是
**凡是被 seq 区间覆盖、但 id 不在任何块的 `effectiveMessageIds` 里的消息，prune 会删、
判据不计入 covered** → 报成 `mid-history-drop`。

本库实测（`session-399abdc2`，30 个活跃块 / 10360 条消息）：

- 落在某个活跃 seq 区间内：**10125**
- 其中能被 id 或 base-id 解释：**6307**
- **seq-only（只靠 seq 区间被删）：3818**，其中 `b102` 独占 3686

补充一条实测：**live state 的 `payload_json` 里 30/30 个块都没有 `startSeq`/`endSeq`**
（`resolveCoverageInterval` 只在段能连续合并时才落值，否则返回 `undefined`）。
所以这些 seq-only 行**当前并没有真的被删** —— 这条路径在 live 上是死代码，
`isCoveredBySeq` 永远 false，实际只走 id 口径。判据报的是「如果按 DB 列的区间算会怎样」，
与 prune 的实际行为并不一致。**这是判据口径与执行口径不一致，不是删除行为有误。**

### 9.4 DB 那两列是「导出时算出来的派生值」，不是 live 状态

先纠正一个容易看反的地方。**live state 的 `payload_json` 里 30/30 个块都没有
`startSeq`/`endSeq`** —— `resolveCoverageInterval`（`bili-GMQIBOHH.js` @971587）
只在段能连续合并时才落值，遇到不连续就 `return void 0`。所以
`coveredSeqIntervals()` 在生产上恒为空，`isCoveredBySeq` 恒 false：
**prune 实际只走 id 口径，那条 seq 分支是死代码。**

`blocks.start_seq` / `end_seq` 两列是落库时另外算的：

```js
// bili-RHD2IKIY.js @336751 —— 导出时按 effectiveMessageIds 的 min/max 现算
let startSeq=-1, endSeq=-1;
for(const id of b2.effectiveMessageIds){const s3=seqById.get(id);if(s3===void 0)continue;
  if(startSeq===-1||s3<startSeq)startSeq=s3; if(s3>endSeq)endSeq=s3}
const proven = typeof b2.startSeq==="number"&&... ? {provenStartSeq:b2.startSeq,provenEndSeq:b2.endSeq} : {};
```

30 个活跃块里有 28 个两列 = 自身 ids 的 min..max（叶子块 ids 连续，两个口径重合）；
**2 个不重合，且都是嵌套块**：

| 块 | DB 列 | 自身生效 ids 的实际 seq 跨度 | 说明 |
|---|---|---|---|
| `b81` | 2–2653 | 2–**8602** | tier-1，`directBlockIds=b5,b17`，326 个 id、**82 处不连续** |
| `b56` | 4807–4840 | **2939**–4840 | tier-2，7 个 directBlockIds、**21 处不连续** |

差异来源是**幂等性**：父块吸收子块后 `effectiveMessageIds` 会变大，但那一行不是每次
都重写，于是列值停留在写入当时的 id 集合上。**这是派生列的陈旧，不是 live 行为缺陷** ——
我先前把它写成「回灌 live state 就会静默丢历史」，那句话在本轮证据里不成立，撤回。

对嵌套块用 min..max 当覆盖区间本身无意义（2–8602 会把中间 5949 条无关消息划进「已压缩」），
所以**这两列不该被任何消费方当作「已压缩区间」使用**；目前唯一的消费方
（`isCoveredBySeq`）是死代码，恰好掩盖了这件事。

### 9.5 待修清单（按风险排序）

1. **判据口径**：把 `activeBlockCoveredIds` 扩成 `{ids, seqIntervals}`，判据同时认 seq 口径，
   或在 prune 只走 id 口径时把 seq 分支删掉 —— 二选一，别留两套口径互相打脸。
2. **嵌套块区间**：`b81`/`b56` 的派生列值要么置 NULL，要么存真实**连续段列表**，不要 min..max。
3. **死语句 + 歧义列**：live state 30/30 没有 `startSeq`/`endSeq` ⇒ `isCoveredBySeq` /
   `blockSeqPresent` / `coveredSeqIntervals` 在生产上恒 false，是死代码；而 `blocks.start_seq/end_seq`
   是导出时的派生值，对嵌套块（`b81`/`b56`）是陈旧且有歧义的，不应被当作覆盖区间消费。
4. 补丁仍未固化（§8.6 第 4 条不变）。

> **诚实边界**：§9.3/§9.4 的证据链是「读 `index.db` 列值 + 读 dist 里的代码」，
> **没有**在运行中的代理进程里插桩验证 `prune` 的实际入参。要把它升级成「已证明」，
> 需要一次带 `--debug` 的 `processTurn: ... msgs` 与 prune 前后条数对账。
