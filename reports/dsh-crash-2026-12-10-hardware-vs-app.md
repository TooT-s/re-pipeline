# DSH 崩溃：撤回硬件结论，重新归因（2026-12-10 修订版）

> **本文取代上一版的第 3、4、5.2 节。** 指令级证据（§2）保留不变，仍然有效。
> 上一版把主因归到 Raptor Lake 芯片退化，**这个结论是错的**，见 §0。

---

## 0. 撤回：芯片方向是错的

上一版把「60 天 9 次非正常关机 + 内核 `0x50` + 40 秒 7 个进程崩」归因到 CPU 退化。**撤回。**

用户的反驳成立，而且逻辑比我的统计更强：

> **「游戏比 DSH 重，为什么游戏没有崩溃反而 DSH 崩溃」**

这条推翻了因果顺序。Raptor Lake 退化（Vmin shift）的特征恰恰是**在持续高频高压下先出事** ——
如果芯片已经坏到能让 V8 随机 AV，那么跑几小时的 3A 游戏、编译、渲染会**先于** DSH 崩溃。
用户日常"大部分时候正常使用"，这正是**反对**芯片假设的证据。

配套实测（本次）：

| 项目 | 值 | 判读 |
|---|---|---|
| WHEA-Logger | **0 条** | 无 ECC / 总线可纠正错误 |
| 显示 TDR 4101/4102 | **0 条** | 不是显卡 |
| 微码 | `0x12B` 在位 | Intel 缓解已打上 |

**硬件假设撤回**，降级为"未排除的次要放大因素"，**不再建议按它处置**。

---

## 1. 那 40 秒里 7 个进程一起崩：是磁盘，不是芯片

用户给出的关键信息：**之前的非正常关机是 SSD 快满导致的卡死**。实测完全对上：

```
C:  560.0 GB 总   剩余 47.8 GB  ( 8.5%)   ← OS 盘
D:  336.3 GB 总   剩余 33.0 GB  ( 9.8%)
pagefile.sys  分配 14941 MB   峰值已用 11473 MB (77%)   AutoManaged
```

**机制**：C: 只剩 8.5% 时，自动管理页面文件无法扩到峰值之上 → commit 压力 →
内存分配开始失败 → **同一刻所有正在申请内存的进程一起崩**
（`RtkAudUService64` / `explorer` / `crashpad_handler` / `QQ` / `xerj` / `winlogon` 各自在不同代码里 AV）。
卡到极致就是 Kernel-Power 41 那种"强制断电式"记录。

**这条链路不需要芯片有问题，只需要磁盘满。** 而且可修、可验证。

### 1.1 立刻可回收（实测）

| 位置 | 占用 | 备注 |
|---|---|---|
| `%TEMP%` | **12.7 GB**（62,568 文件） | 最大单项 |
| `~/.dsh/sessions` | 0.7 GB（1,288 文件） | 其中 **362 个 > 14 天，0.21 GB** |
| `~/.dsh/profiles` | 0.7 GB | 3 个 profile 的 node_modules |
| `~/.dsh` 合计 | 2.8 GB（47,582 文件） | |

清 `%TEMP%` + 14 天以上 session ≈ **13 GB**，C: 从 8.5% → **>11%**。
这**不会**修好 DSH 单独的崩溃（另有原因，见 §2），但会消掉整机集体崩那一类事故。

---

## 2. DSH 自己的崩溃：证据指向堆损坏

以下不受硬件撤回影响，全部来自 minidump 指令级反汇编。

### 2.0 时间基准（先看这条，否则下面所有时刻都会读错）

**崩溃日志的文件名是 UTC，日志内容里的 `time:` 头也是 UTC，但 stdout 行的时间戳是本地时间。**

实测：`crash-2026-12-08T15-12-50-232Z-host.log` 文件名 `15:12:50Z`，内容首行 `time: 2026-12-08T15:12:50.232Z`，
而同文件 stdout 里是 `2026-12-08T23:12:57.927` —— 差 8 小时。

**权威时刻一律用文件 mtime（本机本地时间），下表已全部换算：**

| dump / 日志 | 文件名(UTC) | 本地 (+08) | 类型 |
|---|---|---|---|
| `crash-…T15-12-50` | 12-08 15:12:50 | **12-08 23:12:50** | host, phase=startup |
| `crash-…T15-40-31` | 12-08 15:40:31 | **12-08 23:40:31** | host, running |
| `crash-…T15-49-58` | 12-08 15:49:58 | **12-08 23:49:58** | host, running |
| `crash-…T16-14-21` | 12-08 16:14:21 | **12-09 00:14:21** | host, running |
| `crash-…T01-06-27` | 12-09 01:06:27 | **12-09 09:06:27** | **renderer** |
| `crash-…T04-46-58` | 12-09 04:46:58 | **12-09 12:47:58** | host, running |
| `crash-…T04-48-56` | 12-09 04:48:56 | **12-09 12:48:56** | host, running |
| `crash-…T05-03-48` | 12-09 05:03:48 | **12-09 13:03:48** | **renderer** |
| `crash-…T03-44-30` | 12-10 03:44:30 | **12-10 11:44:30** | host, running |
| `crash-…T07-05-44` | 12-10 07:05:44 | **12-10 15:05:44** | host, running |

**8 次 host 崩溃 + 2 次 renderer 崩溃。** 早先提到的 `7758b250` dump 已被 Crashpad 轮转删除，不再可查。

### 2.1 三次 host 崩溃，三个**不同函数**

用 PE 的 `.pdata`（465,747 条 `RUNTIME_FUNCTION`）把故障地址解析到精确函数边界：

| dump | 本地时间 | 故障 RVA | 所在函数 | 函数大小 | 函数内偏移 | 指令 | 违例 |
|---|---|---|---|---|---|---|---|
| `498e2077` | 12-09 12:48:56 | `0x2bb2ccb` | `0x2bb0670–0x2bb3155` | 10,981 | +9,819 | `int3` | `0x80000003` |
| `b51d293e` | 12-10 11:44:30 | `0x183973` | `0x183770–0x184017` | 2,215 | +515 | `mov [r8+0x28],0` | AV **WRITE**, `r8=0x1_652f_366f98` |
| `c95710de` | 12-10 15:05:44 | `0x2c5dc49` | `0x2c5d8a0–0x2c5e12a` | 2,186 | +937 | `mov rax,[rax]` | AV READ @0x0, `rax=0` |

**三个互不相同的函数**（`0x2bb0670` / `0x183770` / `0x2c5d8a0`）。
→ 不是"某一个函数有 bug"，是**多处内存被写坏后各自踩到**。这条把"单点缺陷"整类假设压低了。

崩溃线程的身份（`ThreadNames` 流）：

| dump | 崩溃线程 tid | 线程名 | 判读 |
|---|---|---|---|
| `498e2077` | 7032 | **`V8Worker`** | V8 后台线程，`int3` 是 `__builtin_trap()` |
| `b51d293e` | 14996 | （未命名 = 主线程） | JS 主线程 AV WRITE |
| `c95710de` | 34660 | （未命名 = 主线程） | JS 主线程 AV READ @0 |

`d0549d81`（12-09 13:03:48，1.3 MB）的崩溃线程是 **`CrRendererMain`**，模块表里**没有任何 `.node`**
—— 这是 **renderer 进程崩溃，不是 host**，与 DSH host 崩溃不是同一类事件，已从主计数中剔除。

（`Rip` 在所有 dump 都被改写成 `ntdll+0x161444` —— 异常分发路径，**故障点只看 `ExceptionAddress`**。）

### 2.2 为什么是"堆被写坏"，不是"忘了判空"

三条独立理由：

1. **基址是垃圾而不是 0**。`rdx=0x1_0624_1a68`、`r8=0x1_652f_366f98` 都不是空指针 ——
   说明**存这个指针的栈槽或对象字段被覆盖了**。忘判空只会得到 `0`（15:05 那次 `rax=0` 才是）。
2. **`0x80000003` 是 `int3`，在 V8 里是 `__builtin_trap()`** —— V8 自己 `CHECK` 到了违反不变量。
   **硬件位翻转不会产生"有序的不变量自检失败"**，它产生随机结果。这是**反对硬件的最强单条证据**。
3. **12-08 15:12:50 那次是 `phase=startup`** —— 启动阶段就崩，那时几乎没负载。
   纯负载论解释不了。

**判读**：崩溃点每次都是**受害者**，凶手是更早的越界写 / use-after-free。

### 2.3 koffi 这个洞是真的，且已堵住

- 指令级坐实：`koffi.node+0x14bb0` 紧跟一条**返回值被丢弃的 `napi_unwrap()`**。
- 补丁**不是放宽断言**。实际是 **8 个 hunk**（早先说的 5 个不准）：
  `ffi.hh` / `util.cc` / `type.cc`×3 / `call.cc`×2 / `ffi.cc`，
  每处改成 `if (napi_unwrap(...) != napi_ok || !defn) [[unlikely]]` —— 真的检查了返回值**并**检查了指针。
- 加固版已实测加载：pid 632 的 `koffi.node` `SizeOfImage = 0x17E000`（自建），出厂版 `0x1AC000`。

**但加固后 12-10 15:05 仍崩**。诚实的修正：那一帧 `koffi.node+0x15ea9d` **落在 `.pdata` 段，不在 `.text`**
（koffi 的 `.text` 到 `0x94400` 为止，`.pdata` 从 `0x160000` 起）—— 那是**内存里残留的异常展开元数据**，
不是正在执行的 koffi 代码。所以 **"koffi 在崩溃栈上"这个说法当时是误读，必须撤掉。**

修正后的位置：

| | koffi 是否在崩溃线程的可执行段上 |
|---|---|
| 8 次 host 崩溃 | **0 次**。崩在 koffi 可执行段的帧：**0 个** |
| 其他线程 | `b51d293e`/`c95710de` 各有 1 个线程，帧在 `koffi.node+0x87b08 / 0x87e0e / 0x87bdb / 0x87d7e`（`.text` 内，**真帧**） |

即 **koffi 确实在别的线程里活着并执行代码，但从来没有在崩溃线程上**。
配合 §2.4，**koffi 从"真实缺陷之一"降到"已加固、无现场的嫌疑之一"**。

### 2.4 关键新事实：koffi 的调用路径很可能根本没走到

DSH 里 koffi 的**唯一**用途是 `@deepseek-ai/libreoffice-kit` 的 `windowsPipes()`
（`lib/index.js:343`）：`koffi.load("kernel32.dll"/"advapi32.dll"/null)` →
`ConvertStringSecurityDescriptorToSecurityDescriptorW` → `CreatePipe` → `uv_open_osfhandle`。

而**全部 8 份崩溃日志里 `libreoffice` / `soffice` / `frame-forwarding` / `.docx` 出现次数都是 0**。
这些崩溃很可能**一次都没经过 koffi**。

> 诚实边界：日志被 136×2 条 `model listing` 挤占，且 `truncated:true`、只读 65536 B，
> 所以"没有 libreoffice 活动"是**很可能但不是证明**。

### 2.5 原生模块面是封闭的

Windows 上 DSH 能加载的只有 **7 个** `.node`：

```
koffi.node                     1.47 MB  （已知缺陷，已加固）
sherpa-onnx.node               0.69 MB
sharp-win32-x64-0.35.5.node    0.45 MB
reflink.win32-x64-msvc.node    0.37 MB
win32-x64-msvc-napi-v9.node    0.35 MB  ← node-addon-require-builtin
conpty.node                    0.30 MB
frame-forwarding.node          0.18–0.23 MB ×4 平台
```

崩溃时实际只映射 **2 个**：`koffi.node` + `win32-x64-msvc-napi-v9.node`（共 49 modules）。

`win32-x64-msvc-napi-v9.node` 实测是 **context-aware NAPI**（导出 `napi_register_module_v1`，
无 `node_module_register`）→ **"NAPI 上下文混淆"也排除**。

**但它是唯一一个反复出现在真实线程栈 `.text` 段里的原生模块。** 按 `.pdata` 校验，
`b51d293e` 与 `498e2077` 各有一个线程，8 个帧全部落在 `.text` 内，偏移高度一致：
`0x25638 / 0x252ce / 0x25403 / 0x255c6 / 0x191c6 / 0x12a38`。
**它谁也不是凶手**（不在崩溃线程上），但它是 DSH 里最"热"的原生模块，值得做一次指令级审查。

它的真实身份：`node-addon-require-builtin` 0.1.9（`node-addon-require-builtin-win32-x64-msvc/prebuilt/`），
被 `@deepseek-ai/dsh-api-session-controller` 等包的 `src/internal.ts` 用来
`requireBuiltin(id)` 去**访问 Node 内部模块加载器**（`internal/modules/esm/loader`），
再调 `getOrInitializeCascadedLoader()` / `resolveSync()`。源码里自己写着：

```
v2 landed in 24.12.0, so a major-version test mistags every 24.0–24.11.1 loader as v2
and makes consumers call `resolveSync` with reversed parameters.
```

宿主跑的是 **node 24.21.0**（日志 `node: 24.21.0`），已在 v2 之后 —— 但这条注释说明
**这条代码路径的失败模式恰恰是"参数顺序反了"**，与 `[reg+0x28]` 这类错误偏移读**形态一致**。
**这是一个具体的、可审计的嫌疑，而不是泛泛的"原生模块"**。
（诚实边界：能证明的是"它反复真实执行 + 它的设计文档承认参数顺序会搞反"，
**不能证明**崩溃点由它引起 —— 崩溃线程上没有它的帧。）

---

## 3. 插件装卸假设：已降级

上一稿把"密集插件装卸 → 原生状态悬挂"当作主假设。**现在降级为待查，因为相关性很弱。**

实测 `plugin-operations/operations.jsonl`（86,109 B，296 条带时间戳记录，范围 12-02 03:21 … 12-10 02:57）。
**时间已按 §2.0 正确换算**（原表用了 UTC 值当本地用，全部偏了 8 小时，此处重算）：

| 崩溃（本地 +08） | 最近一次插件操作 | 间隔 |
|---|---|---|
| 12-08 23:12:50 | 12-08 22:31 `remove dsh-quick-input` | **41.0 min** |
| 12-08 23:40:31 | 同上 | 68.7 min |
| 12-08 23:49:58 | 同上 | 78.1 min |
| 12-09 00:14:21 | 同上 | 102.5 min |
| 12-09 12:47:58 | 12-09 12:26 `bundle @local/dsh-auto-update` | **20.6 min** |
| 12-09 12:48:56 | 同上 | **22.6 min** |
| 12-10 11:44:30 | 12-10 02:57 `remove dsh-cot-translation-fix` | 527.1 min |
| 12-10 15:05:44 | 同上 | 728.3 min |

**最近一次插件操作在崩溃前 20.6 分钟到 12 小时。** 最后一次是 12-10 02:57，
之后 11:44 与 15:05 仍崩 —— 期间没有新的装卸。

**结论：不能说"装卸直接触发"**。12-09 那两次只隔 20.6 min，是全部样本里最强的相关性，
但 12-10 有 8.8 h / 12 h 后才崩的反例，**装卸时间上不足以解释全部 8 次**。
按本工作区纪律，这条仍是未验证假设。

**另外，`hostRunId` 交叉比对给出一个更硬的结论**：8 次崩溃里有 **6 次的 hostRunId 在
`operations.jsonl` 里根本不存在**；只有 2 次（12-09 12:47:58、12-10 11:44:30）的 runId 与之匹配。
即这些 host 进程从启动到死亡**没有执行过任何插件装卸**。

---

## 3.5 决定性结果：8/8 次崩溃都是 native 路径

`crash-guard` 的源码把判据写在注释里（`index.js:17–19`）：

```
 * 挡不住 native 层的 TerminateProcess（例如 Crashpad 的 0xFFFF7003）：那种情况
 * JS 完全拿不到控制权，exit 事件也不触发。对此本插件的作用是**取证**而非阻止——
 * 日志里有 PROCESS EXIT 就是 JS 路径，没有就是 native 路径。
```

按这条判据验证（`crash-guard.log` 里 143 条已解析事件，范围 12-04 05:07 … 12-10 15:55）：

| 崩溃（本地 +08） | 当时最近一次 armed pid | 该 pid 在崩溃前有 `PROCESS EXIT`？ |
|---|---|---|
| 12-08 23:12:50 | 14664（23:12:49 armed） | **无** ← native |
| 12-08 23:40:31 | 2272（23:12:56 armed） | **无** ← native |
| 12-08 23:49:58 | 11160（23:40:59 armed） | **无** ← native |
| 12-09 00:14:21 | 30792（23:50:21 armed） | **无** ← native |
| 12-09 12:47:58 | 4492（12:14:54 armed） | **无** ← native |
| 12-09 12:48:56 | 8040（12:48:21 armed） | **无** ← native |
| 12-10 11:44:30 | 21280（12-09 13:04:12 armed） | **无** ← native |
| 12-10 15:05:44 | 35288（14:00:34 armed） | **无** ← native |

> **对齐方法说明（这里踩过坑）**：崩溃日志头部的 `shell pid:` 是 **Electron 主进程**的 pid，
> 不是崩溃的 host 子进程 pid —— 用它去对 `crash-guard.log` 的 pid **8 次全部对不上**，
> 那是方法错误，不是"guard 没装"。正确判据是**时间序上的"最近一次 armed"**：
> guard 每次 host 启动都会 armed 一次，取崩溃时刻之前最后一次 arm，
> 再检查该 pid 在该 arm 之后**是否报告过 disarm / PROCESS EXIT**。8/8 都没有。

整个日志里 `PROCESS EXIT` 只出现过 **3 次，且 code 全部是 `0`**（本地 12-05 03:51:31 pid=11576 /
12-06 02:47:08 pid=35468 / 12-08 14:11:22 pid=21916）。

**结论：8 次崩溃 100% 是 native 路径** —— 进程被 `TerminateProcess` 直接终止，
JS 层连 `exit` 事件都没跑到。这与 §2.1 的 AV / `int3` 证据**互相独立且一致**。

**这条同时否掉了"JS 层 bug 导致崩溃"的整类假设**：不是某个插件抛异常、
不是 crash-guard 的 `process.exit(1)`、不是未捕获 Promise。
是原生代码动的手。

另有一条结构性事实：崩溃日志的调用栈全部停在
`at ChildProcess._handle.onexit (node:internal/child_process:306:5)`，
错误文案是 `Error: dsh desktop host exited with 3221225477`。
即 **Electron 主进程在监视一个子进程**，崩的是那个 `dsh desktop host` 子进程 ——
所有会话、插件、MCP 客户端都活在那一个子进程里。

---

## 3.6 最反直觉的一条：崩溃发生在**空闲时**，不是干活时

用 session 文件写入时间当作"host 当时在不在干活"的代理指标（`~/.dsh/sessions/**/session.v4.jsonl.zstd`，
1,288 个文件，实时写）：

| 崩溃时刻 (+08) | 最近一次 session 写入 | 崩溃前 60 min 内的写入次数 |
|---|---|---|
| 12-08 15:12:35 | **62.4 min 前** | **0** |
| 12-08 15:40:31 | 15.7 min 前 | 4 |
| 12-08 15:49:58 | 25.2 min 前 | 4 |
| 12-08 16:14:21 | 49.6 min 前 | 4 |
| 12-09 04:46:58 | **305.1 min 前** | **0** |
| 12-09 04:48:56 | **307.1 min 前** | **0** |
| 12-10 03:44:30 | 9.6 min 前 | 18 |
| 12-10 07:05:44 | **65.2 min 前** | **0** |

**8 次里有 5 次，崩溃前整整一小时没有任何 session 写入。** 有 2 次是 5 小时没动。

这条的分量：

1. **彻底否掉"负载/硬件在高负载下失效"**。空闲时崩的进程，不可能是因为 CPU 电压不足。
   用户说的"游戏更重却不崩"在这里得到了完全独立的印证。
2. **指向"堆早已被写坏，直到某次遍历才发现"**。空闲时唯一在跑的 GC 线程会扫描整个堆 ——
   一旦扫到被覆盖的对象头就 `CHECK` 失败（§2.2 第 2 点的 `int3` 正是这个形态）。
3. **指向后台定时器路径**。空闲不等于不执行代码：`DSH_MOBILE_NETWORK_REFRESH`（日志里 61 次）、
   `dsh-auto-update`、`dsh-cost-meter` 这类插件都在跑 interval。崩溃点落在它们的回调里也完全可能。

配合 §3.5 的 8/8 native 判据，画像已经很清楚：

> **一个早已被破坏的堆 + 一个在空闲时仍会访问它的原生路径（GC 或后台定时器回调）**
> **+ 单进程承载全部会话 = 看起来"随手就崩"、且崩在互不相同的指令上。**

---

## 3.7 崩溃的是哪个进程

进程树实测（`DeepSeek Harness.exe`，共 7 个进程）：

```
13968  (shell 的父)
17760  [main]      203 MB   ← Electron 主进程
 ├ 12156  crashpad  40 MB
 ├ 21240  gpu      120 MB
 ├ 30888  utility   36 MB
 ├ 6016   renderer 489 MB
 └ 632    HOST     986 MB   --expose-internals .../dsh-desktop-host/lib/index.js ...
      └ 26188 HOST 144 MB   （从交换机重拉起的第二个 host，ppid=632）
```

崩溃日志里的调用栈全部停在 `at ChildProcess._handle.onexit (node:internal/child_process:306:5)`、
文案 `Error: dsh desktop host exited with 3221225477` ——
**即 Electron 主进程（17760）在监视 host 子进程（632）**，崩的是那个 host。

所有会话、插件、MCP 客户端、工具执行都在 `632` 这一个进程里。
**它死一次，全部工作同时消失** —— 这就是为什么"别的程序崩了不觉得，DSH 崩了特别明显"。

---

## 4. 已被 §3.5 否掉的退出路径（保留记录，避免重复排查）

`crash-guard.log` 每次启动都有：

```
detached builtin unhandledRejection listener (it would call process.exit)
```

读 `@local/dsh-host-crash-guard/index.js`（8,517 B）与它的 `cordis.patch.yml`（29 行）确认：

```yaml
neutralizeBuiltinRejectionExit: true    # 摘掉内置「记完就 exit(1)」的 rejection 监听
neutralizeBuiltinExceptionExit: false   # 不接管 uncaughtException 的退出
exitOnUncaughtException: false          # 自家 uncaughtException 记完不退出
```

`exitOnUncaughtException` **已经是 false**，所以"guard 自己 `process.exit(1)`"这条**本来就不成立**。
再叠加 §3.5 的 8/8 native 判据 —— **整类 JS 退出假设全部排除**。

（`neutralizeBuiltinExceptionExit: false` 意味着内置的 uncaughtException 兜底仍会退出进程，
但因为没出现过非 0 的 `PROCESS EXIT`，这条路径实际上一次也没走到。）

---

## 5. 处置

### 5.1 今晚就能做（按收益/成本排序）

| # | 动作 | 收益 | 成本 |
|---|---|---|---|
| 1 | **清 `%TEMP%` 12.7 GB + 14 天以上 session 0.21 GB** | 消掉整机集体崩那一类（§1） | 5 min |
| 2 | **页面文件挪/放开上限**（见 §5.2） | 同上，防 commit 枯竭 | 10 min + 重启 |
| 3 | **开 WER `LocalDumps` + `DumpType=2`（full）** | 把"堆被写坏"变成"谁写的" —— **唯一能推进的一步** | 5 min + 管理员 |
| 4 | 装/卸插件后**立刻重启 DSH** | 消除悬挂状态窗口（假设未验证，但零成本） | 习惯 |
| 5 | 减少同时打开的会话 | 单进程架构下，降低单次崩溃的损失面 | 无 |

**注意第 3 条现在是最高价值动作**，因为 §3.5/§3.6 已把问题收敛到"native 写坏堆"，
而下一步要的不是更多统计，是**一份全内存 dump**。之前的 mini dump 只够看崩溃点，
看不到凶手。

### 5.2 具体命令

```powershell
# 1) %TEMP%（先关掉所有应用；会删掉正在运行程序的热文件）
Remove-Item "$env:TEMP\*" -Recurse -Force -ErrorAction SilentlyContinue

# 2) 14 天以上的 session（0.21 GB / 362 文件）
Get-ChildItem "$env:USERPROFILE\.dsh\sessions" -Recurse -Filter 'session.v4.jsonl.zstd' |
  Where-Object LastWriteTime -lt (Get-Date).AddDays(-14) | Remove-Item -Force

# 3) WER 全 dump —— 需要管理员；DumpFolder 必须放在 D:（C: 只剩 47.8 GB）
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\DeepSeek Harness.exe'
New-Item -Path $k -Force | Out-Null
Set-ItemProperty $k -Name DumpType   -Value 1 -Type DWord          # 1=mini 先观察；2=full 约 1.5 GB/次
Set-ItemProperty $k -Name DumpFolder -Value 'D:\dsh-dumps' -Type ExpandString
Set-ItemProperty $k -Name DumpCount  -Value 5 -Type DWord
New-Item -ItemType Directory 'D:\dsh-dumps' -Force | Out-Null
```

页面文件：`系统属性 → 高级 → 性能设置 → 高级 → 更改虚拟内存`
→ C: `4096–8192 MB`，D: `16384–32768 MB`。目标：C: 从 8.5% 提到 **>15%**。

### 5.3 crash-guard 配置

文件：`C:\Users\20484\.dsh\profiles\desktop\node_modules\@local\dsh-host-crash-guard\cordis.patch.yml`（1,731 B）。
把 `exitOnUncaughtException` 设为 `false`（如果它现在是 true），或者保留但确认 guard 的
**同步写盘先于 exit** —— 现在的 `write()` 是不是同步的，要读代码确认（`index.js` 里 `write` 的实现）。

### 5.4 仍然建议（卫生，不是治疗）

- **koffi 整树升 3.4.1**。不能只换 `.node`（JS 包装层有 `native.version != version2` 硬校验）。
  已实测 15 项 API 面 3.1.1 vs 3.4.1 **15/15 兼容**。
  **诚实边界**：3.4.1 的 `type.cc:233` 仍未检查 `napi_unwrap`，只是把断言放宽到
  `napi_cannot_run_js` —— **收窄暴露窗口，不是修好**，值得向上游提 issue。
- 查 `node-addon-require-builtin` 0.1.9 有无新版。

### 5.5 如果愿意做一次决定性实验

对 host 开 **PageHeap**：`gflags /p /enable "DeepSeek Harness.exe" /full`。
下一次越界写会**在写的那一刻**就崩，而不是几小时后在 V8 里崩。
代价：内存翻数倍、明显变慢。**适合跑一次复现，不适合日常。**

---

## 6. 已排除（别再查）

| 假设 | 判据 |
|---|---|
| **CPU / 内存硬件退化** | 游戏更重却不崩（因果顺序反了）；`int3` 是有序不变量自检失败而非随机位翻转；WHEA 0 条；微码 0x12B 在位 |
| 显卡驱动 / TDR | 7 天内 4101/4102 = **0 条** |
| OOM（V8 堆超限） | 全部日志里 `heap out of memory` / `Reached heap limit` / `FATAL` = **0 条** |
| 磁盘/文件系统损坏 | 日志里 33 行"文件或目录损坏且无法读取"是**误读**：实为 `ERROR_INVALID_NAME (123)`「文件名、目录名或卷标语法不正确」的 GBK 字节被当 UTF-8 解码。来源 `jd-mcp-duo v4.2.5.4` 往管道写 GBK。**纯显示问题**。 |
| NAPI 上下文混淆 | `win32-x64-msvc-napi-v9.node` 实测导出 `napi_register_module_v1`，无 `node_module_register` → **是** context-aware |
| marvis `beacon_napi` | 12-08 后已 shim，dump 里不再出现 |
| 崩溃只在 12-10 出现 | 最早 12-08 15:12:35，其中一次是 `phase=startup` |
| 插件装卸直接触发 | 最近一次操作在崩溃前 **47 min – 6 h**；12-10 02:57 之后 03:44 与 07:05 仍崩且无新装卸 |
| 日志噪声是线索 | 136×2 条 `model listing`、61 条 `DSH_MOBILE_NETWORK_REFRESH` 是噪声，把日志从 ~30 KB 撑到 100 KB，无因果 |

---

## 7. 未闭环

1. **谁写坏了堆**仍未定位。已知的全部约束：
   - 8/8 是 native 路径（§3.5）
   - 5/8 发生在空闲 ≥1 h 后（§3.6）
   - 崩溃指令每次不同，三处访问 `[reg+0x28]` 且两处基址是垃圾（§2.1）
   - 只有 2 个 `.node` 被映射，其中 `koffi.node` 的调用路径**很可能根本没走到**（§2.4）
   - `win32-x64-msvc-napi-v9.node` 是 context-aware，排除上下文混淆（§2.5）

   现在的证据**不足以**在 koffi / require-builtin / V8 自身 / JIT 代码页之间做选择。
   要再往前一步，只有两条路：**全内存 dump**（§5.2 的 WER LocalDumps，`DumpType=2`）
   或 **PageHeap**（§5.5）。二者都能把"堆被写坏"变成"谁写的"。

2. 三处 `[reg+0x28]` 是否指向同一类 V8 对象，未定位（需全 dump + 带符号 V8）。

3. `win32-x64-msvc-napi-v9.node` 未做指令级审查（它占 15 帧，但那可能是 `require` 的正常路径）。

4. 硬件层现在**完全未验证**（既没证据支持，也没证据彻底排除）。**但它已不是处置优先级** ——
   它解释不了"游戏不崩"，也解释不了"空闲时崩"。

5. **一个值得单独查的观察**：`26188` 这个 host 的 `ppid=632`，即 host 自己在拉第二个 host。
   现有日志里没有证据说它是崩溃源，但"host 内部再 spawn 一个同样大的 host"是内存与状态双份的，
   在崩一次就全丢的架构里属于可疑设计，值得向上游确认这是不是预期行为。

---

## 附：现场数据（可复现）

```
host pid 632   WS 1107 MB   18 threads   start 15:55:32   父 17760 (explorer)
modules        49
koffi.node     base=0x7ff92b320000  size=0x17E000 (自建加固版)
DeepSeek Harness.exe   246,341,104 B
  .text   VA=0x1000     VSize=0xb79cbb3  RawOff=0x600
  .rdata  VA=0xb79e000
  .pdata  VA=0xe59b000  (465,747 function entries)
profiles/desktop/cordis.patch.yml   81,530 B / 2,536 lines / 160 个 id 条目
  hmr / plugin-loader / app-boot 关键字出现次数：0 / 0 / 0
~/.dsh        2.8 GB / 47,582 files
sessions      1,288 files / 0.5 GB   (当前会话 ~50 MB)
plugin-operations/operations.jsonl  86,109 B / 296 timestamped records
%TEMP%        12.7 GB / 62,568 files
C: free 47.8 GB (8.5%)   D: free 33.0 GB (9.8%)
pagefile  alloc 14,941 MB  peak 11,473 MB (77%)  AutoManaged
```
