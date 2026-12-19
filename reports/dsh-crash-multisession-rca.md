# DSH 崩溃：日志证据链、发生机制与处置

> **读前须知（2026-12-19 补）：本文 §5.1「把 koffi 从 Host 里赶出去」已被推翻（2026-12-09 19:20），该节原建议作废、仅留档。** 另：§2.3 指出 `dsh-crash-rca.md` 2026-12-06 修订版「没有 Crashpad 目录」的断言**现在不成立**。

调查时间：2026-12-09 18:00–18:30 (UTC+8)
对象：`DeepSeek Harness` 桌面版 0.2.0.5 / `@deepseek-ai/dsh-desktop` 0.2.2-rc.5 / Electron 44.7.0 / Node 24.21.0
新增样本：**8 份 DSH 自写 `crash-*-host.log`** + **4 份 Crashpad minidump**（12-08 23:49 之后）

> 本文只补上前几份报告没覆盖的部分：**崩溃日志本身写了什么**、**新出现的两个原生模块**、
> **为什么"并行开会话"会把概率放大**。根因总账见 `reports/dsh-crash-rootcause.md`
> 与 `reports/dsh-crash-rca.md`，规避方案见 `reports/dsh-cloud-beacon-isolation.md`。

---

## 〇、一句话结论

**崩溃的是共享 Host 进程，不是 UI、不是某个会话。** 所有会话（含子代理）都在**同一个
`DeepSeek Harness.exe --expose-internals … dsh-desktop-host/lib/index.js` 进程**里，
一个 V8 isolate、一根事件循环。任何一处内存被写坏 → 整个 Host `0xC0000005` → **所有会话同时消失**。
所以"多开一个会话"不是崩溃的原因，而是**把同一份崩溃概率平摊到更多工作上的乘数**。

而 12-08 之后 shim 已生效（`beacon_napi` 从 dump 里消失），**崩溃没有停** ——
换成了 `koffi.node` 与 Electron/V8 自身。这一层是**新证据**，之前三份报告没有。

---

## 1. 用户问的"崩溃日志"在哪

DSH 自己在崩溃时写一份完整报告，这才是第一手材料（`%APPDATA%\@deepseek-ai\dsh-desktop\logs\`）：

```
crash-2026-12-08T15-06-47-675Z-host.log   92,697 B
crash-2026-12-08T15-12-35-409Z-host.log   69,743 B
crash-2026-12-08T15-12-50-232Z-host.log   30,217 B   ← phase: startup
crash-2026-12-08T15-40-31-629Z-host.log   75,357 B
crash-2026-12-08T15-49-58-208Z-host.log   69,372 B
crash-2026-12-08T16-14-21-676Z-host.log   71,450 B
crash-2026-12-09T01-06-27-606Z-renderer.log 30,140 B
crash-2026-12-09T04-46-58-075Z-host.log   70,599 B
crash-2026-12-09T04-48-56-924Z-host.log   50,608 B
crash-2026-12-09T05-03-48-889Z-renderer.log 30,507 B
```

结构固定：头部元数据 → `--- error ---`（Host 的 **stderr 尾 64 KiB**）→ `--- renderer console ---`
→ `--- recent plugin operations ---`（插件操作日志，带 omission 计数器）。

### 1.1 退出码：8 份 host 崩溃全是原生异常，没有一次是 JS 异常

| 日志 | phase | 退出码 | 十六进制 | 含义 |
|---|---|---|---|---|
| 12-08 23:06:47 | running | 3221225477 | `0xC0000005` | ACCESS_VIOLATION |
| 12-08 23:12:35 | running | 3221225477 | `0xC0000005` | ACCESS_VIOLATION |
| 12-08 23:12:50 | **startup** | 3221225477 | `0xC0000005` | ACCESS_VIOLATION（**还没跑起来就崩**） |
| 12-08 23:40:31 | running | 3221225477 | `0xC0000005` | ACCESS_VIOLATION |
| 12-08 23:49:58 | running | 3221225477 | `0xC0000005` | ACCESS_VIOLATION |
| 12-09 00:14:21 | running | 3221225477 | `0xC0000005` | ACCESS_VIOLATION |
| 12-09 12:47:58 | running | 3221225477 | `0xC0000005` | ACCESS_VIOLATION |
| 12-09 12:48:56 | running | 2147483651 | `0x80000003` | BREAKPOINT（V8 `abort()`） |

**判读**：7/8 是 `0xC0000005`。`0xC0000005` **不可能**由 JS 代码产生 —— JS 抛异常走的是
`unhandledRejection` / `uncaughtException`，Host 的 fail-loud 策略会给 `exit(1)`。
`0xC0000005` 只能来自原生代码（C/C++/Rust/JIT）。
`0x80000003` 是 V8 自己 `__debugbreak()` 的路径（`Isolate::PushStackTraceAndDie`、
`FatalProcessOutOfMemory`、`CHECK` 失败），也不是 JS。

**`crash-guard.log` 交叉验证**：25,458 B、58 次 armed / 18 次 disarmed、
**只有 3 条 `PROCESS EXIT`，全部 code=0**、**0 条 rejection/uncaught 载荷**。
→ Host 死之前**没有**任何 JS 层异常。这 8 次崩溃完全绕过 JS。

### 1.2 崩溃日志里的 stderr 是什么（重要，别误读）

`lib/main.js:11818`：

```js
child.stderr?.on("data", (chunk) => {
  this.stderr = (this.stderr + chunk).slice(-65536);
});
```

所以 `--- error ---` 段只是 Host 的 **最后 64 KiB stderr**，不是崩溃栈，也不是完整日志。
里面出现的是 **MCP server 的启动横幅和 `--help` 输出**：

```
xerj-mcp v1.0.0-rc.101 — MCP stdio server, proxying to http://127.0.0.1:9200
[MCP-DrawIO] [INFO] MCP server running on stdio
[re-mcp] root=C:\Users\20484\Documents\Default Project pwsh=… python=D:\python.exe
chrome-devtools-mcp … Update available: 1.12.0 -> 1.15.0
jd-mcp-duo v4.2.5.4 … Listening on stdin for JSON-RPC 2.0 frames...
An extremely fast Python package manager.  Usage: uv [OPTIONS] <COMMAND>
...
[MCP-DrawIO] [INFO] Shutting down: stdin ended
```

注意 `uv` 打出了整整 60 行 usage —— 这是**某个插件把 `uv` 当成子进程拉起来、没带参数**，
`uv` 于是打印 help 就退了。这类噪声把 64 KiB 环形缓冲区**占满**，真正有价值的那几行
（崩溃前的最后输出）被挤掉了。**这是当前取证能力的一个真实缺口**，不是崩溃原因。

---

## 2. 进程拓扑：为什么"多开会话"会放大

### 2.1 只有一个 Host 进程

`lib/main.js:20531`，全文件**唯一一处**：

```js
const host = new DesktopHostProcess(resources.node, resources.dsh, activeProject,
                                    hostInspectPort, { ...hostEnvironment }, onFailure, ...);
```

实盘进程树（`Get-CimInstance` + 模块枚举）：

```
pid=3232   MAIN            DeepSeek Harness.exe            ← Electron 主进程
 ├ pid=4884  crashpad-handler  --database=…\Crashpad        ← 现在**存在**了（见 §2.3）
 ├ pid=6500  gpu-process
 ├ pid=19124 renderer        (ffmpeg.dll)                   ← 一个渲染器
 ├ pid=19992 utility         network.mojom.NetworkService
 └ pid=21280 HOST            --expose-internals …dsh-desktop-host/lib/index.js
                                                    ← 所有会话都在这里
    └ pid=4772 RUNNER  …dsh-subprocess-local/lib/runner.js
       └ pid=504  node  …context-mode/cli.mjs server --agent codex
```

Host 入口 `dsh-desktop-host/lib/index.js:341` 的 `main()` 调：

```js
const application = runProfile({
  environment: loadLayeredEnv("dsh"),
  profile: "desktop",
  ...
  args: ["--no-open", "--host", "127.0.0.1", "--port", "0"],
```

`runProfile` 把整个 profile（所有 bundle、所有插件、**所有会话**）装进**同一个 Node 进程**。
全文件**没有任何 `worker_threads` / `new Worker` / `child_process.fork` 用于会话隔离** ——
会话是同一 isolate 里的对象，不是线程也不是进程。

### 2.2 后果：崩溃半径 = 全部会话

一个 V8 指针压缩 cage（`0x1d500000000`，见 12-07 dump 的 `Rip=0x1d5263d4101`）被写坏一个
byte，整个 isolate 的堆就是不可信的。此时任何一次 GC、任何一次 JIT 代码页跳转、任何一次
字符串派发都可能踩到坏 Map —— 于是：

| 观察 | 解释 |
|---|---|
| "有时候能坚持很长时间" | 坏写是概率事件，等到下一次 GC/JIT 才引爆 |
| "有时候马上崩溃" | 坏写直接落在正在执行的路径上 |
| "单个任务也会崩" | 崩溃与并发无关，只要有那条 addon 路径就会 |
| **"多开会话更容易崩"** | **不是并发 bug**，是同一份单位时间故障率 × N 份工作 = N 倍的暴露面；且 Host 只有一根事件循环，会话越多 GC 越频繁 → 坏堆被触碰的次数线性上升 |

也就是说：**并行会话不是病因，是放大器。** 这与你观察到的一致。

### 2.3 一个被证伪的旧结论

`dsh-crash-rca.md` 2026-12-06 修订版断言"DSH 从未调用 `crashReporter.start()`，
所以没有 `crashpad_handler.exe`、没有 `Crashpad` 目录"。

**现在不成立了**：`%APPDATA%\@deepseek-ai\dsh-desktop\Crashpad\` 存在，
`settings.dat` 40 B、`metadata` 408 B、`reports/` 4 份 dump，
且有活着的 `--type=crashpad-handler --database=…\Crashpad --url=https://crash.invalid/submit`
子进程（pid 4884，随 Host 一起起）。

结论修正：**现在能拿到 dump 了**（这 4 份就是本次分析的关键证据）。
"当初为什么没有"不影响下文的根因判定，但那条"从不 start()"的记载**必须更新**，
否则后续排查会照着错误前提走。

---

## 3. 新证据：shim 生效了，崩溃换人了

`MARVIS_BEACON_ADDON`（用户级环境变量）已指向
`C:\Users\20484\.dsh\marvis-beacon-shim\1.60.3700.78\beacon_napi.cjs`（12-08 00:32 落地）。
效果**可验证**：

| dump | 时间 | `.node` 模块 | 腾讯模块 |
|---|---|---|---|
| 12-07 18:43（WER，旧） | 旧 | `koffi.node`, `win32-x64-msvc-napi-v9.node` | **`beacon_napi.node` / `client_extension_v2.dll` / `qimei.dll`** |
| `ce726146` | 12-08 23:49:58 | `koffi.node`, `win32-x64-msvc-napi-v9.node` | **无** |
| `7758b250` | 12-09 09:01:03 | `koffi.node` | **无** |
| `498e2077` | 12-09 12:48:56 | `koffi.node`, `win32-x64-msvc-napi-v9.node` | **无** |
| `d0549d81` | 12-09 13:03:48 | 无 | **无**（`ffmpeg.dll` → renderer） |

**beacon 那条路确实被切断了。** 但崩溃继续。现在的主嫌换成了：

### 3.1 `koffi.node` —— 被 `@deepseek-ai/libreoffice-kit` 拉进 Host

`@deepseek-ai/libreoffice-kit/lib/index.js:343`：

```js
let pipeAttributes;
function windowsPipes() {
	const koffi = createRequire(import.meta.url)("koffi");
	const kernel = koffi.load("kernel32.dll"), advapi = koffi.load("advapi32.dll"), node = koffi.load(null);
	...
```

调用点 `index.js:447`：`const { pipe } = windowsPipes();`（`editor.js:1125` 同形）。
koffi 是 **FFI（调用任意原生函数）**，它自己也是一份原生 addon。

`7758b250` 的崩溃点**就在 koffi 里**：

```
code=0xc0000005   access=READ   target=0x28
owner=koffi.node+0x14bb0
```

`0xC0000005` + `READ @0x28` = **对近空指针做结构体字段读取**（典型的 `ptr->field`，`ptr == NULL`）。
这不是 JS 能干出来的事，是 FFI 桥接层里的空指针解引用。

**谁在用它**：`dsh-tool-office`（profile `cordis.patch.yml:807`，`@deepseek-ai/dsh-tool-office`）
→ `libreoffice-kit` → `dsoffice.exe`（asar 里 **185,909,744 B**，全包最大文件）
→ `windowsPipes()` → `koffi`。也就是 **Office 文档能力一被用到，Host 就把 FFI 加载进自己体内**。

现场核对：`pid=21280 HOST koffi=1 napi9=1`。**koffi 现在正躺在会话所在的 Host 里。**

### 3.2 Electron / V8 自身的两条

- `ce726146`（12-08 23:49:58）：`owner=DeepSeek Harness.exe+0x2c5e1b8`，`READ @0x15`，
  线程名**空串**（Electron 崩溃时把线程名清了）。
- `498e2077`（12-09 12:48:56）：`code=0x80000003`（BREAKPOINT），
  `owner=DeepSeek Harness.exe+0x2bb2ccb`，栈上有
  `+0x1d3ecb4 / +0xe4ea480 / +0x3164767 / +0x31238cd / +0x1dad025 / +0x2a44d8f`。
  `0x80000003` 是 V8 主动 `__debugbreak()`：`CHECK` 失败 / OOM / 堆校验失败。
  **与 crash-guard 的"0 条 JS 异常"完全一致** —— 它在 JS 之下。
- `d0549d81`（12-09 13:03:48）：`CrRendererMain`，**renderer** 崩溃（`ffmpeg.dll`），
  32/49 模块数是 renderer 特征。这类只死一个渲染器，页面刷新可恢复，**与 Host 崩溃不是一类**。

---

## 4. 归因排序（按证据强度）

| 名次 | 责任方 | 证据 | 强度 |
|---|---|---|---|
| 1 | **`koffi.node`（libreoffice-kit / tool-office）** | `7758b250` 崩溃点 `koffi.node+0x14bb0`、`READ @0x28`；3/4 新 dump 含它；live Host `pid=21280` 里正在 | **强** |
| 2 | **V8 堆已损坏后的 `abort()`** | `498e2077` `0x80000003`，栈在 exe 内 V8 区域，crash-guard 无 JS 异常 | **强（是后果，不是起因）** |
| 3 | **Electron 主进程自身** | `ce726146` `exe+0x2c5e1b8` `READ @0x15` | 中 |
| 4 | ~~`beacon_napi.node`~~ | shim 生效后 4/4 新 dump **不含** | **已解决** |
| 5 | renderer 崩溃 | `d0549d81`，`ffmpeg.dll`，`CrRendererMain` | 不同故障面，单独处理 |

`ce726146` / `498e2077` 也可能是 **koffi 写坏内存后的下游表现**（都含 koffi）。
在拿到 koffi 卸载后的对照之前，不能把它们判成独立起因 —— 这正是
`AGENTS.md §0.4` 那条纪律：**阴性结论的价值上限 = 阳性对照的强度**。

---

## 5. 怎么解决

### 5.1 ~~把 koffi 从 Host 里赶出去~~ —— **已被推翻（2026-12-09 19:20 更正）**

> **本节原建议作废，保留原文留档。** 原建议是「给 `tool-office` 加 `disabled: true`，
> 然后看 koffi 是否退出 Host」。这个实验**做了也不会得到干净的对照**，原因见下。

在 app.asar（209,931,914 B）原始字节里逐包核对，**11 个包 / 42 个文件**提到 koffi。
（**注意**：这里有一个我自己踩过的坑 —— 第一版扫描脚本用了区分大小写的 `koffi\.`，
漏掉了 `import type koffi from 'koffi'` + `Koffi` 这类写法，只报出 6 个包。
改成大小写不敏感（`tmp/asar_koffi_real.py`）后是 11 个包。）

真正的运行时消费者（文档/误命中已剔除）：

| 包 | 文件与命中数 | 触发时机 |
|---|---|---|
| `@deepseek-ai/dsh-win32-process` | `src/ffi.ts`(52)、`src/process.ts`(11)、`lib/index.js`(49) | 任何 Win32 进程表 / 信号操作 |
| `@deepseek-ai/dsh-sandbox-windows-acl` | `src/ffi.ts`(23)、`lib/types-DXWX0PXB.js`(21) | 沙箱 ACL 读写 / token |
| `@deepseek-ai/dsh-subprocess-local` | `src/windows-inspector.ts`(52)、`lib/runner-launch-CKTiL8M8.js`(45) | spawn 子进程 |
| `@deepseek-ai/dsh-fs-local` | `src/win32.ts`(5)、`lib/index.js`(5，ESM 动态 `import("koffi")`) | 本地文件原子替换 |
| `@deepseek-ai/dsh-session-persistence-jsonl` | `src/win32.ts`(4)、`lib/worker.cjs`(2) | 会话落盘 |
| `@deepseek-ai/dsh-host-directory-picker-native` | `src/win32-dialog-bindings.ts`(44)、`lib/worker.cjs`(27) | 打开目录选择框 |
| `@deepseek-ai/dsh-desktop-host` | `lib/cli.js`(8) | `installWindowsCliSignals()`，**启动即注册 console ctrl handler** |
| `@deepseek-ai/libreoffice-kit` | `lib/{index,cli,editor}.js` 各 11 | Office 管道（原建议针对的就是这条） |

非运行时命中：`dsh/docs/dependency-catalog.json`(38)、
`dsh-experimental-client-ui-cot-translation/src/client/locales.ts`(8)、
`libreoffice-kit-win32-x64/sources/scripts/platform-matrix.mjs`(1)。

`dsh-desktop-host` 那条尤其关键：`SetConsoleCtrlHandler` 的回调由 **Windows 在独立线程调用**，
且注册成功后**永不 `unregister`** —— 这正是上游 koffi#271 描述的场景，
也是 `koffi 3.1.2` 专门修的那个崩溃（见 `reports/dsh-crash-koffi-rootcause.md` §3）。

**结论**：DSH 只要有正常的 Win32 自动化（spawn 子进程 / 文件原子替换 / 沙箱 ACL / 会话落盘）就会加载 koffi，
`tool-office` 只是八条入口之一。**「停 office 看崩溃是否停止」不能作为 koffi 归因的判据。**

**真正有效的动作**：见 `reports/dsh-crash-koffi-rootcause.md` §5.1 ——
把 DSH 内置 koffi 的**整个目录树**从 `3.1.1` 换成 `3.4.1`（wrapper 与 binary 必须一起换，
只换 `.node` 会被版本守卫拒绝），并用 `tmp/dbg_launch.py` 做升级前后的 A/B 对照。

**长期**：DSH 应把 koffi 换到已修复版本，并把所有 FFI 使用收敛到一个专属子进程
（`dsh-subprocess-local` 已有现成 runner 通道），Host 进程永不 `dlopen` 任何 FFI。

### 5.2 已经在做且被证明有效的：beacon shim —— 保留

`MARVIS_BEACON_ADDON` → `.dsh\marvis-beacon-shim\`。4/4 新 dump 无 beacon 即为其效力证据。
**不要因为"还在崩"就撤回它** —— 它确实消掉了一个独立的故障面。

### 5.3 让下一次崩溃可诊断（低成本，高回报）

当前最大障碍不是没有证据，而是**证据被噪声挤掉**：

1. **stderr 环形缓冲区被 MCP 横幅打满**。`uv` 无参调用打印 60 行 help，
   把 `slice(-65536)` 全占了。建议给 `child.stderr` 加**按来源分流**
   （`[MCP-`、`[re-mcp]`、`uv` 前缀的行单独落盘），别再和崩溃前输出抢同一个 64 KiB。
2. **把 `uv` 那次误调用修掉**（查找哪个插件无参 spawn `uv`）。
3. **crashpad `--url=https://crash.invalid/submit`** 是占位地址，dump 只留在本地。
   保留本地 dump 即可，但要**定期清理**（现在单份 38–51 MB，
   `%LOCALAPPDATA%\CrashDumps` 里已经积累到 ~190 MB）。

### 5.4 降低暴露面（治标但立刻有用）

既然崩溃半径 = 整个 Host：

- **别同时挂太多长任务**。不是"多开会话错了"，而是**每个会话都在给同一份故障率乘系数**。
  长任务串行跑，比并行跑更不容易在某次 GC 上撞车。
- **别在崩溃敏感时段用 Office 文档能力**（触发 koffi 加载）。
- **但 Office 只是八条入口之一（2026-12-09 补）**：`dsh-subprocess-local/lib/index.js:1611`
  在 win32 上**每次普通 spawn** 都调 `probeWindowsJob()` → `loadWin32ProcessBindings()`，
  无环境变量开关。所以「少用 Office 就不崩」是**错的**——真正的降面是**少 spawn**
  （少并行长任务、少反复起子进程）。
- **没有 dump 不等于没崩**：全量清点是 10 次事件 / 4 份 dump，
  其中 koffi 那次（`7758b250`）**没有对应日志**，而 1 份 renderer dump 里**没有任何 `.node`**。
  两处证据源都要查，见 [dsh-crash-koffi-rootcause.md](dsh-crash-koffi-rootcause.md) §6.6。
- 崩溃后**先看 `crash-*-host.log` 的退出码**：`0xC0000005` / `0x80000003` = 原生层；
  `1` = JS 层（那是另一个故事，crash-guard 会记到 `crash-guard.log`）。

---

## 6. 还没回答的问题

1. ~~`koffi.node+0x14bb0` 具体是哪一行？~~ **已答（2026-12-09）**：
   `mov rax,[rax+0x28]`，对应 `koffi-3.1.1/src/koffi/src/type.cc:166-173` 的
   `NAPI_OK(napi_unwrap(...)); return defn->GetType();` —— `NAPI_OK` 在 release 下被
   编成 `(void)sizeof(...)`，`defn==nullptr` 直接解引用 `+0x28`。
   指令级证据 + 3.4.1 仍未修 → [dsh-crash-koffi-rootcause.md](dsh-crash-koffi-rootcause.md) §1、§5.1.1。
2. 哪个插件无参 spawn 了 `uv`？—— 与崩溃无关，但在污染 stderr。
3. `ce726146` 的 `exe+0x2c5e1b8` 落在哪个函数？需要 exe 的符号。
4. **koffi 卸载后的对照实验还没做** —— 这是把"强相关"升级为"因果"的唯一一步。

---

## 7. 复现用命令

```powershell
# 崩溃日志清单（DSH 自写）
Get-ChildItem "$env:APPDATA\@deepseek-ai\dsh-desktop\logs" -Filter 'crash-*.log' |
  Sort-Object LastWriteTime | Select-Object LastWriteTime, Length, Name

# dump 清单
Get-ChildItem "$env:APPDATA\@deepseek-ai\dsh-desktop\Crashpad\reports" -Filter *.dmp |
  Sort-Object LastWriteTime

# 谁在 Host 里加载了原生模块
Get-CimInstance Win32_Process -Filter "Name='DeepSeek Harness.exe'" |
  Where-Object { $_.CommandLine -notmatch '--type=' } | ForEach-Object {
    $p = Get-Process -Id $_.ProcessId
    "{0} koffi={1}" -f $_.ProcessId, @($p.Modules | ? ModuleName -eq 'koffi.node').Count
  }
```

分析脚本（本次使用，留在工作区）：`tmp/summary_stats.py`、`tmp/tnames.py`、
`tmp/report_data.py`、`tmp/ring.py`、`tmp/extract_host.py`、
`tmp/wer_recent.ps1`、`tmp/mods.ps1`、`tmp/cmdl.ps1`、`tmp/koffi_owner.ps1`。
