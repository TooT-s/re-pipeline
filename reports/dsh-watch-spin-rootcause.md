# DSH 宿主空转 2.5–2.8 核：根因、复现矩阵与修复方案

测量日期 2026-12-10，宿主 `DeepSeek Harness.exe` pid 21280（启动 **2026-12-09 13:04:10** 本地，`GetProcessTimes` 实读），
Electron 0.2.0.5，Node v24.18.0，Windows x64。

> 本报告同时承载 koffi 补丁的落地状态（§6.9–6.11）：补丁已写入磁盘、**宿主尚未加载**。
> 崩溃日志本身的 RCA 在 [dsh-crash-rca.md](dsh-crash-rca.md) 与 [dsh-crash-koffi-rootcause.md](dsh-crash-koffi-rootcause.md)，本文不重复。

---

## 1. 现象（精确量化）

| 指标 | 值 | 方法 |
|---|---|---|
| 整机占用 | **2.76 core** | `GetThreadTimes` 全线程求和，5 s 窗口 |
| 单线程最高 | **tid 14996 = 0.99 core** | 同上 |
| 其余 | tid 3224 / 19560 / 16948 / 4124 各 **0.42–0.44 core** | 同上 |
| 累计 CPU | 54 889 s（≈15 小时，宿主已活 24 小时） | `GetProcessTimes` |
| 技能根目录文件变动 | **零**（观测 120 s） | `Get-ChildItem` 轮询 |

CPU 与「有没有活干」完全脱钩：文件系统没有任何变动，2.76 核照烧。

---

## 2. 根因：`ReadDirectoryChangesW` 落在**已删除但仍被持有**的目录句柄上

### 2.1 线程级定位（不是猜测，是 RIP 归一化）

用 `NtQueryInformationThread(ThreadQuerySetWin32StartAddress)` 取起始地址、`SuspendThread + GetThreadContext`
抓 RIP，再把 ntdll 里的 `Zw*` 桩地址按 PE 导出表映射回真实 syscall 名（ntdll 基址 0x7ff997480000）：

| tid | start addr | 采样到的 RIP | 语义 |
|---|---|---|---|
| 14996 | `exe+0x3128cd0`（＝主线程入口） | `ntdll+0x1631f4` | **`ZwNotifyChangeDirectoryFileEx+0x14`** |
| 3224 / 19560 / 16948 / 4124 | `exe+0x31395f0`（同一函数） | `ntdll+0x164a14` | `ZwWaitForAlertByThreadId+0x14`（syscall 0x1e3） |

ntdll 符号映射（PE 导出表，非手写偏移）：

```
ntdll+0x1631f4 = ZwNotifyChangeDirectoryFileEx+0x14
ntdll+0x160fe4 = ZwQueryInformationFile+0x14
ntdll+0x161bd4 = ZwAlertThreadByThreadId+0x14
ntdll+0x163d94 = ZwRemoveIoCompletionEx+0x14
ntdll+0x161914 = ZwWaitForMultipleObjects+0x14
ntdll+0x163814 = ZwQueryInformationByName+0x14
ntdll+0x161864 = ZwCreateFile+0x14
ntdll+0x160fa4 = ZwClose+0x14
ntdll+0x161464 = ZwQueryDirectoryFile+0x14
```

### 2.2 句柄级定位：被监视的目录**已经不存在**

`ZwNotifyChangeDirectoryFileEx` 的第一个参数（`Rcx`，KernelBase 先剥掉 `jmp` 桩）低 32 位 = 目标进程句柄值；
用 `PROCESS_DUP_HANDLE(0x40)` + `DuplicateHandle` 复制到本进程，再 `GetFinalPathNameByHandleW` 解析：

```
spinning (tid, handle) = 14996 0x13b0
path        : \\?\C:\$Extend\$Deleted\0033000000010CC032A5CA19
FileIdInfo  : volser=0xdc1476b214768f70  FRN low64=0x0033000000010cc0
FileNameInfo: \\$Extend\$Deleted\0033000000010CC032A5CA19
DeletePending: 1（GetFileInformationByHandleEx FileStandardInfo）
```

- `C:\$Extend\$Deleted` 是 NTFS 用来暂存「**已被删除、但还有打开句柄**」的目录。
- 该句柄的 granted access = `0x100081` = `FILE_LIST_DIRECTORY | SYNCHRONIZE`，正是
  `ReadDirectoryChangesW` / `fs.watch` 的打开方式。
- 全进程 1 380 个句柄里，**只有一个** DeletePending 目录句柄，就是它。
- 采样 3 647 次，**100 % 落在同一路径**；8 s 内该 syscall 被调用 30 617 次（≈3 800 次/秒）。

**机制**：anchor 目录被删除后，`ReadDirectoryChangesW` 立即以错误返回（`STATUS_DELETE_PENDING`），
libuv 的 `uv__fs_event` 把错误交给回调后**立刻重投**，没有退避、没有 sleep ⇒ 纯用户态+内核态紧循环，1 个句柄 ≈ 1 核。

### 2.3 是谁在 watch：`dsh-skill-filesystem`

- 目标进程里 **717 个** granted access = `0x100081` 的**目录**句柄，落在 **288 条**路径上，
  路径全部是 `C:\Users\20484\.agents\skills\*`（外加 `.dsh\profiles\desktop` 3 个，属另一个插件）。
  `.agents\skills` 下正好 273 个 skill 目录（chokidar `depth:1` = 根 1 个 + 每个子目录 1 个；
  `thesis-tutor` 占 17 个 = 自身 + 16 个子目录）。
- 进程内还留着 `C:\Users\20484\.agents\skills` 的 124 177 处字符串、`\.dsh\skills` 96 处
  （私有堆扫描 3 005 个区域 / 1 381 MB）。
- 代码路径 `@deepseek-ai/dsh-skill-filesystem/lib/index.js`：
  - `:383 openRootWatcher` → `chokidar.watch(mode.anchor, {persistent:true, ignoreInitial:true, depth:1,
    followSymlinks, atomic:true, awaitWriteFinish:{stabilityThreshold,pollInterval},
    usePolling: config.watchUsePolling (默认 false), interval: config.watchPollIntervalMs (默认 100)})`
  - `:446 handleWatchEvent` 只在 `event === "unlinkDir" && target === mode.anchor` 时 `scheduleRewatch`
  - `:458 handleWatcherError` 收到 chokidar `error` 才重建
- **实测这两个恢复路径都不会触发**（见 §3）：紧循环期间 chokidar 一个事件都不再发，
  也不发 `error`；事件计数冻结在 5。所以代码永远学不到「anchor 已死」，永久自旋。

---

## 3. 复现矩阵（chokidar 4.0.3，从 app.asar 原样解出，用 DSH 的同一套选项）

解包配方：asar 头 `<IIII` = `(4, headerSize=5671400, jsonLen=5671396, strLen=5671389)`，
**文件数据基址 = 8 + headerSize = 5671408**（不是 8+jsonLen；差 4 字节会让所有文件头部错位）。
chokidar 在 asar 里只有 `index.js` / `handler.js`，**没有 package.json**，且是 ESM
（`import { EventEmitter }`），还依赖 `readdirp` ⇒ 手工补三个 package.json 才能 require。

`chokidar.watch(root, {depth:1, atomic:true, awaitWriteFinish:{200,100}, usePolling:false, interval:100})`

| 场景 | 对 anchor 做了什么 | 稳态 CPU |
|---|---|---|
| A | 删掉一个**子目录** | **0.00 core** |
| B | 删掉子目录后**立即重建同名目录** | **1.44 core** |
| C | 子目录 `rename` 改名 | 0.00 core |
| D | 删掉**整个 anchor 根** | **1.20 core** |
| E | 删根后重建子目录 | **1.58 core** |
| F | 删根后 0.5 s 重建 | **1.47 core** |

结论：触发条件是「删除 + 同名重建」（或删根），不是单纯删除。
这正是 pnpm/插件/技能市场**原地替换目录**（`rm -rf` + `mv`）的典型形态。

`fs.watch` 裸测（更小的最小复现）：监视目录 → 1 s 后 `fs.rmSync(recursive)` →
5 s 内 **cpu=3.98 s = 0.80 core，事件 657 143**。

### 3.1 从进程外确认「就是这一个句柄在烧 CPU」

起一个复现进程（pid 38824，场景 B，稳态 1.42 core），用 `DuplicateHandle(..., DUPLICATE_CLOSE_SOURCE=0x1)`
**从外部关掉它的 notify 句柄**：

```
node 38824 before: 1.42 core
notify handles: ['0x2cc']  → close-source dup ok=1
after-close core: 0.13   →  2s 后 0.00
```

关掉那**一个**句柄，1.42 核立刻归零 ⇒ 单点因果，无其它解释。

---

## 4. 修复方案（按代价/收益排序，均已实测）

| # | 方案 | 稳态 CPU（`.agents\skills`，273 目录） | 备注 |
|---|---|---|---|
| 1 | `watch: false` | **0.00** | 完全关掉 skill 目录监听；技能目录只在会话/工具调用时发现 |
| 2 | `watchUsePolling: true` + `watchPollIntervalMs: 2000` | **0.015** | 场景 B/D 复测均 0.00/0.01 核；2 s 延迟对技能目录足够 |
| 3 | `watchUsePolling: true` + 默认 100 ms | 0.22 | 能治自旋，但轮询本身不便宜 |
| 4 | 现状（`usePolling:false`，100 ms） | **2.5–2.8**（命中 B/D 场景后） | 当前状态 |

⚠️ 陷阱：`usePolling:true` 若同时 `depth` 变深（`depth:undefined`），100 ms 下实测 **1.359 core**
（2 000 ms 才降到 0.219）。改轮询必须同时抬 `watchPollIntervalMs`，否则只是换一种烧法。

### 4.1 配置面（可在 `cordis.patch.yml` 里改）

`Config`（`skill-filesystem`，zod）关键字段与默认值：

```
watch                    : true      ← 总开关
watchUsePolling          : false     ← 改成 true 走轮询
watchStabilityThresholdMs: 200
watchPollIntervalMs      : 100       ← 配合轮询抬到 2000
watchMaxProjects         : 128
watchFollowSymlinks      : true
```

**但当前会话不吃这份配置**：本会话 `agentPreset = "standard"`
（`session.v4.jsonl.zstd` 头部实读：`"agentPreset":"standard"`），而 `cordis.patch.yml:640`
那条 `skill-filesystem` 在 `preset-unified` 的 `config.plugins` 里 —— 只有选中 `unified` 才生效。
`applyPatches()` 建的 `entryMap` 只遍历「顶层 + `group:true` 且 `config` 是数组」的条目，
**不会走进 preset 的 `config.plugins`**，所以顶层写一条 `- id: skill-filesystem` 也打不中它。

因此落地只有三条路：

1. **切默认 preset**：把 `agent-preset-registry.selectedDefault` 从 `standard` 改成 `unified`，
   并确认 `preset-unified` 能 compose（`cordis.patch.yml:852-860` 已写明 F-05 失败模式：
   组合失败会让 `session/create` 全部报 `agent-preset/invalid`，**一个新会话都开不出来**）。
   改前必须在克隆上跑一次 boot 测试。
2. **改上游（推荐）**：`@deepseek-ai/dsh-skill-filesystem`
   - `openRootWatcher` 做「同目录重建」检测：`stat(anchor).ino/fileIndex` 变了就重建 watcher；
   - 加**静默自旋看门狗**：每 N 秒比较 watcher 的事件计数与自身 CPU，长期无事件却高 CPU ⇒ `replaceWatcher`；
   - 或者干脆把 `usePolling` 默认改为 `true` 且默认间隔 2 s（成本 0.015 核 vs 2.8 核）。
3. **打包侧**：`standard` 的 preset 行在只读 web bundle 里（`app.asar` 内，
   `…\dsh\node_modules\@deepseek-ai\dsh-*\cordis.patch.yml`），改它需要重打 asar。

### 4.2 运维面（立即可用，无重启）

- 进程外 `DuplicateHandle(DUPLICATE_CLOSE_SOURCE)` 关掉那个 notify 句柄可**立刻回收 ~1 核**，
  但 Node 之后 close 同一个 fd 号时可能撞上被回收的句柄 ⇒ **有误关风险，不建议在活宿主上做**，
  仅在「必须先救火、且马上重启」时使用（本次没有对 pid 21280 执行）。
- 重启宿主可清除；但只要再发生一次同目录重建，又会回来（已被 B/E/F 场景证明可无限重现）。

---

## 5. 未解决 / 待办

1. ~~4 个 0.43 核线程与 notify 风暴是同一因果链还是并发共因~~ → **已于 12-10 关闭，见 §6.2：同一条链**。
2. `exe+0x3128cd0` / `+0x31395f0` / `+0x234406` 等 RVA 仍缺 PDB，无法给函数名
   （12-10 复测把优先级降低了：现在的瓶颈已不是本机符号，而是 §6.4 的 `skipSystem` 缺陷与 §6.7 的配置装载路径）。
3. 是谁在什么时候删掉了那个目录：`C:\$Extend\$Deleted` 的 FRN 需要 **提升权限** 才能用
   USN journal（`FSCTL_QUERY_USN_JOURNAL`）反查；本会话 `whoami /groups` 显示 High Mandatory 未提权，
   `\\.\C:` 打开返回 error 5。所以「删目录的那一方」身份仍未知。
4. 清理残留：`C:\Users\20484\AppData\Local\Temp\chok2\`（解包出来的 chokidar/readdirp + 复现脚本
   `probe*.mjs` / `matrix*.mjs` / `hold.mjs` / `closeB.mjs` / `poll*.mjs`）、`chok_test\`、`closeleak\`、`watchdel_test\`。

---

## 6. 2026-12-10 复测：三个待办被关掉，根因再收窄一层

### 6.1 空转仍在，且已连续 33 小时

| 时刻 | pid 21280 累计 CPU | 采样区间 | 即时速率 |
|---|---|---|---|
| 12-10 05:47 | 63 223 s | — | — |
| 12-10 10:46 | 115 164 s | 4 h 46 m | 3.03 核 |
| 12-10 11:13 | 119 801 s | 8 s（`GetProcessTimes` 差值 24.42 s） | **3.05 核** |

同机其余 DSH 进程同一窗口：`19124` 0.10、`6500` 0.01、`3232` 0.01、`19992` 0.00、`4884` 0.00、`node 6648` 0.32。
⇒ **3 核全部集中在单一 host 进程（pid 21280，18 线程，WS 1 757 MB）**，不是多进程叠加。

### 6.2 待办 #1 已关闭：4 个 0.5 核线程与 notify 风暴是**同一条因果链**

`diag_now.py 21280`（每线程独立采样 91 906 次，模块表 49 项）复现出与 12-10 凌晨完全相同的形状：

| tid | 最高频 RIP | 次高 | 第三 |
|---|---|---|---|
| 14996（主线程） | 19.2% `ntdll+0x1631f4` (ZwNotifyChangeDirectoryFileEx) | 15.0% `ntdll+0x160fe4` (ZwQueryInformationFile) | 4.2% `ntdll+0x161bd4` |
| 16948 | 62.4% `ntdll+0x164a14` (ZwWaitForAlertByThreadId) | 26.2% `ntdll+0x163814` (ZwQueryInformationByName) | 3.9% `ntdll+0x161464` |
| 19560 | 62.6% `+0x164a14` | 27.9% `+0x163814` | 2.5% `+0x161864` (ZwCreateFile) |
| 4124 | 60.4% `+0x164a14` | 28.7% `+0x163814` | 3.8% `+0x161864` |
| 3224 | 56.8% `+0x164a14` | 30.0% `+0x163814` | 4.4% `+0x161864` |

4 个非主线程是**同一个五元 syscall 环**：`ZwQueryInformationByName`（按路径查 FileId/属性）→ `ZwCreateFile`（重开句柄，FILE_LIST_DIRECTORY）→ `ZwQueryDirectoryFile`（读目录项）→ `ZwClose` → `ZwWaitForAlertByThreadId`。
这不是"并发共因"，就是主线程 `ReadDirectoryChangesW` 事件风暴下游的 **re-stat / re-open 放大器**：每个伪事件都触发一次"路径查名 + 重开句柄 + 读目录项"。

### 6.3 新增：被反复 stat 的具体路径是 `.agents\skills\.system\*`

用"寄存器指向的 UNICODE_STRING"解出 syscall 参数（6 000 次采样，9 个 distinct）：

```
28.6%  \??\c:\users\20484\.agents\skills\.system\review-agent
23.0%  \??\c:\users\20484\.agents\skills\.system\skill-installer
17.9%  \??\c:\users\20484\.agents\skills\.system\skill-creator
12.6%  \??\c:\users\20484\.agents\skills\.system\openai-docs
10.2%  \??\c:\users\20484\.agents\skills\.system\imagegen
 7.6%  \??\c:\users\20484\.agents\skills\.system\.codex-system-skills.marker
```

该目录实测存在（70 个条目，全部 mtime = `2026-12-09 22:56:49`，之后 6 s 观察窗口内 **changed=0 / added=0 / removed=0**）⇒ 磁盘上没有变化，事件风暴是伪造的，re-stat 是纯浪费。

### 6.4 代码缺陷（可上游报）：`skipSystem` 只给了两个根中的一个

`dsh-skill-filesystem` 的 `discoverRoot()`：

```js
if (root.skipSystem && entry.name === ".system") continue;
```

而 `roots()` 只给 `join(this.dshHome, "skills")`（`source: "user-dsh"`）打 `skipSystem: true`；
**`join(this.agentsHome, "skills")`（`source: "user-agents"`，本机即 `C:\Users\20484\.agents\skills`）没有这个字段** ⇒ `.system` 被当作普通子目录，5 个子目录逐个 `parseSkillFile()`。
`isRelevantWatchEvent` / `isPotentialSkillPath` 里的 `skipSystem` 过滤对它同样不生效（`true` ≠ `undefined`）。

全盘搜 `codex-system-skills.marker`：**app.asar 内 0 命中、`.dsh` 0 命中、npm 全局 0 命中**
⇒ `.agents\skills\.system` 由**外部工具（Codex 侧）**写入，DSH 只是被动扫描它。

### 6.5 待办 #2 部分关闭：句柄不是"很多条陈旧的"，是"一条被放大"

全量句柄枚举（`NtQuerySystemInformation(64)`，`HENT` 40 字节 / 数据区 +16）：

- pid 21280 共 **1 381** 句柄；granted access 含 `FILE_LIST_DIRECTORY (0x1)` 的目录句柄 **724** 个，路径全部解析成功。
- 命中 `$Extend\$Deleted` 的**仍然只有 1 个**：`handle 0x13b0, access 0x100081, \\?\C:\$Extend\$Deleted\0033000000010CC032A5CA19`。
- 陈旧度检验（句柄 `FileIdInfo` vs 同路径当前 `FileIdInfo`，`GetFileInformationByHandleEx(18)`）：**STALE = 0**（689 个 skill 目录句柄都指向仍存在的同一 inode）。

⇒ **§2 的"删除但仍被持有"解释的只是那 1 核**；剩下的 ~2 核来自"1 个别名句柄的事件风暴被 chokidar 放大成 4 个线程的 re-stat 环"。
所以修复不能只治陈旧句柄，必须治 `usePolling` / `skipSystem` / 重投退避。

### 6.6 asar 补丁状态：干净，`app.asar.new` 不是待更新的残留

```
app.asar      5e2cb21048b17ab17fc5843b4ac78095007f4f983ba64ac8e85c998ff2bf9736  209,931,914 B
app.asar.new  5e2cb21048b17ab17fc5843b4ac78095007f4f983ba64ac8e85c998ff2bf9736  209,931,914 B
identical: True      mtime: .new 2026-12-06 22:37:52 / asar 2026-12-06 22:39:05
```

两份**逐字节相同**，且 `.new` 比 `asar` 早 73 s ⇒ 12-06 的补丁流程是「写 .new → 覆盖 → 未删 .new」，**不是"更新没生效"**。
`app.asar.unpacked` 内没有任何 `dsh-skill-filesystem` 副本，改它只能走重打 asar 或改 profile patch。

### 6.7 配置面（承接 §4.1，本轮把三条路都验证过）

- `dsh-base/cordis.patch.yml` **315-316 行**有 `skill-filesystem`，但 `dsh-web-app/cordis.patch.yml` **551-552 行**把它 `disabled: true`（注释 542-549：host-plane 的 skill-filesystem 由 preset 接管）。
- `tool-skill` **554-555 行**同样 `disabled: true`。
- 真正装载它的是 `app.asar!/dsh/node_modules/@deepseek-ai/dsh-web-app/presets/standard.patch.yml`：第 4-5 行 `- insert:` / `- id: preset-standard`，第 10 行 `plugins:`，**第 40-44 行** `skill-filesystem` + `customSkillDirs: [!!js createRequire(baseUrl).resolve('@deepseek-ai/dsh-agent-preset/package.json')…, 'skills']`。bundle 顺序由 `dsh-web-app/package.json` 的 `dsh.bundle.patch` 决定。
- `applyPatches()` 的 `entryMap` 只递归 `entry.group && Array.isArray(entry.config)`；`preset-standard` 的子行在 `config.plugins`（对象 → 数组）**不满足** ⇒ 顶层写 `- id: skill-filesystem` 打不中它，覆盖又是整键替换（无深合并）。
- 本 profile 已有先例：`C:\Users\20484\.dsh\profiles\desktop\cordis.patch.yml` **598-859 行**整份重述 `preset-unified`（`- insert:` 602 / `- id: preset-unified` 603 / `config.id: unified` 606 / `order: 7` / `plugins:` 610；`skill-filesystem` 在 **640-641**）。
- `~\.dsh\storages\session_projcache\sessions\session-f926ce52-….json` 的 `/record/rows/agentPreset = {"ver":1,"seq":35003,"val":"standard"}` ⇒ **本会话跑 `standard`，改 `preset-unified` 那几行对它无效**。
- 要落地必须整份重述 `standard` 的 `config`（含 `persona` 前缀、`plan-mode` 长 section 等 30+ 行）；`agent-preset-registry` 在 profile patch **848-860 行**写死 `default: standard` + `selectedDefault: standard`，注释 852-859 记录 audit F-05：组合失败会让 `session/create` 全部报 `agent-preset/invalid`，**一个新会话都开不出来**。

⇒ **最短路径仍是改上游默认值**（`watchUsePolling: true` + `watchPollIntervalMs: 2000`，实测 0.015 核），或在 `discoverRoot` 里对 `agentsHome` 根也加 `skipSystem: true`（`.system` 根本不该被当作 skill）。

### 6.8 顺带核实：本轮无新崩溃

`C:\Users\20484\AppData\Roaming\@deepseek-ai\dsh-desktop\logs` 仍是 **10 份**，最新 `crash-2026-12-09T05-03-48-889Z-renderer.log`（mtime 12-09 13:03）。
`%TEMP%\dsh-cp\` 219 个文件全是 Electron 缓存（`chk\ud3\GPUPersistentCache\…`），**没有 .dmp**。

### 6.9 koffi：线上 `.node` 已是**本地重编的加固版**（不是 3.4.1 升级）

```
线上  …\app.asar.unpacked\dsh\node_modules\@koromix\koffi-win32-x64\win32_x64\koffi.node
      1 473 536 B  sha256 12eb2977…  字符串版本 3.1.1   mtime 2026-12-10 03:00
原版备份  tmp\kb\backup\koffi.node.orig-20261209-233743
      1 053 680 B  sha256 667813a5…  字符串版本 3.1.1
npm 包   %TEMP%\koffi_ab_nm_3_1_1\…\koffi.node    1 053 680 B  sha256 667813a5…（与备份**逐字节相同**）
npm 包   %TEMP%\koffi_ab_nm_3_4_1\…\koffi.node    1 298 944 B  sha256 02924eed…（3.4.1）
本地构建 tmp\kb\koffi\build\…\v24.18.0_native\Release\Output\koffi.node
      1 473 536 B  sha256 12eb2977…  ← **与线上完全一致**
```

**结论修正**：DSH 原装的 `.node` 与 npm `@koromix/koffi-win32-x64@3.1.1` **是同一份**（667813a5）；现在线上那份 1.47 MB 的是 `tmp\kb\koffi` 里的**本地重编产物**（12-10 03:00 落地），版本号仍写 3.1.1。

加固内容已在二进制里逐条验证（`patch_koffi.py` 五个 hunk 全部命中源码，且格式串/提示串都在 `.node` 里）：

| 源码位置 | 补丁 | 在 `.node` 中的证据 |
|---|---|---|
| `ffi.hh:40,46` | `NAPI_OK` 不再静默吞失败，改调 `ReportNapiFailure` | — |
| `util.cc:128` | 限流 200 条的失败上报 | `[koffi] Node-API call failed with status %d at %s:%d%s` |
| `type.cc:172` | `ResolveType` 的 `napi_unwrap` 空值检查（**就是 +0x14bb0 那条崩溃**） | `Stale Koffi type object (its native wrap is gone); recreate the type in this context` |
| `type.cc:699` | `GetValueType` union 分支（原来**完全没有检查**） | `return "UnionValue"` 兜底 |
| `type.cc:548` | `WrapType` 尾部的未初始化 `napi_value` | `Cannot materialize type %1` |

原版对照：`koffi.node.orig` 里 `Node-API call failed` 出现 **0 次**（只有加固版有）。

⇒ 所以「升级到 3.4.1」不必再做；缺的是**回归验证**与「宿主有没有吃上这份 .node」。
线上 `.node` mtime 03:00、宿主 pid 21280 启动于 **12-09 13:04:10**（`GetProcessTimes` 实读）⇒ 见 §6.10。

### 6.10 加固版 koffi 的 A/B 对照（阳性对照，本轮新做）

同一个脚本 `%TEMP%\kcheck2.cjs`，只换 `KOFFI_PATH`：

```
# 未加固原版（= npm @koromix/koffi-win32-x64@3.1.1，sha 667813a5）
wrapper version = 3.1.1 / SA size = 24 / roundtrip ok / pid match = true
stale guard = NO-THROW(!!)          ← reset() 后复用已释放的 type，静默通过（就是 +0x14bb0 那条路）

# 加固版（线上，sha 12eb2977）
wrapper version = 3.1.1 / SA size = 24 / roundtrip ok / pid match = true
stale guard = threw: Stale Koffi type object (its native wrap is gone); recreate the type i
```

⇒ 补丁**确实改变了那条代码路径的行为**（从"静默拿到空指针"变成"抛 JS 异常"），不是只加了字符串。
这就是报告 §1 里 `mov rax,[rax+0x28]` 崩溃的阳性对照：老二进制在这里**不抛**，新二进制在这里**抛**。

### 6.11 决定性：宿主 **仍映射着未加固的旧 `koffi.node`**（已确证，非推断）

从进程外读 PE 头做指纹（`%TEMP%\modprobe.py` 拿模块基址，`ReadProcessMemory` 读 image 头）：

```
pid 21280 内 koffi 模块：
  \\?\C:\…\app.asar.unpacked\dsh\node_modules\@koromix\koffi-win32-x64\win32_x64\koffi.node
  base = 0x7ff929160000    SizeOfImage = 0x1AC000 = 1,753,088 B    首 4 字节 = 4D 5A 78 00
```

对照磁盘上四份候选的 PE 头（`SizeOfImage` 与 DOS stub 是两份独立指纹）：

| 文件 | SizeOfImage | 首 4 字节 | 与映射中一致？ |
|---|---|---|---|
| **映射中（pid 21280）** | **0x1AC000 / 1,753,088** | **4D 5A 78 00** | — |
| 原版（npm 预编译，sha 667813a5） | 0x1AC000 / 1,753,088 | 4D 5A 78 00 | ✅ **两项全中** |
| 加固版（线上磁盘，sha 12eb2977） | 0x17E000 / 1,564,672 | 4D 5A 90 00 | ❌ |
| 3.4.1（暂存） | 0x1ED000 / 2,019,328 | 4D 5A 78 00 | ❌ |

⇒ **宿主自 12-09 13:04:10 起映射的一直是未加固的原版**；12-10 03:00 换上磁盘的加固版**尚未被任何进程加载**
（Windows 允许在映像被映射时用 rename 替换文件名，所以磁盘能换成功而进程仍指旧映像）。
`SizeOfImage` 是链接期算出的，不可能是巧合；两条独立字段同时排除了加固版与 3.4.1。

**结论**：加固补丁**有效但还没生效**。要吃上它必须重启宿主（或至少让加载 koffi 的子进程/worker 重新 `require`）。
这也解释了为什么 12-09 之后仍没有任何新的 koffi 崩溃日志 —— 因为跑的还是旧代码，不是补丁把问题掩盖了。

### 6.12 这一轮最终的可执行清单

| 优先级 | 动作 | 依据 | 风险 |
|---|---|---|---|
| 1 | 给 `skill-filesystem` 加 `watchUsePolling:true` + `watchPollIntervalMs:2000`，或 `skipSystem` 覆盖 `agentsHome` 根 | §6.2–6.4，自旋 3.05 核已持续 33 h | 需重打 asar 或整份重述 preset（§6.7） |
| 2 | **重启宿主**（一次解决两件：清掉自旋的 anchor 句柄 + 让加固版 koffi 被加载） | §6.11 映射指纹证明旧 `.node` 仍在跑；§4.2 重启清句柄 | 中断当前会话 |
| 3 | 把 `.agents\skills\.system` 从 Codex 侧迁走或加 ignore | §6.3 该目录 70 条、磁盘零变化却在被反复 stat | 需改外部工具行为 |
| 4 | ~~查是谁删了 `$Extend\$Deleted` 那个目录~~ | §6.5：STALE=0，只有 1 个 anchor，不是主因 | 已降级 |
| 5 | 清理 `%TEMP%\chok2\`（25 项）、`chok_test\`、`closeleak\`、`watchdel_test\` | 复现残留 | 无 |
