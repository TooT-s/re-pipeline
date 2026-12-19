# DSH 执行任务时的崩溃：日志、成因与处置

> **读前须知（2026-12-19 补）：本文有两处已作废的结论** —— ① §〇 之后 2026-12-06 修订已推翻「安装包漏打 crashpad_handler.exe」的归因；② 「把 `koffi.node` 改名 `.bak` 试启动」这条二分法作废（app.asar 里 11 个包 / 42 个文件引用 koffi）。两处撤回都在正文中，此处提前告知。

调查时间：2026-12-04 03:40 (UTC+8)
对象：`DeepSeek Harness` 桌面版 —— exe 0.2.0.5 (246,341,104 B) / `@deepseek-ai/dsh-desktop` 0.2.2-rc.5 / Electron 44.7.0 / Node 24.21.0
样本：12-03、12-04 两天**全部 6 份** DSH 自写崩溃日志 + 1 份 WER 记录 + 1 份 minidump + `debug.log` + 反汇编实证

---

## 〇、一句话结论

**两天 6 次事件分 4 类机制。其中 3 次「神秘退出」（`4294930435`）的真凶已定案到指令级：`4294930435` = `0xFFFF7003` = crashpad 的 `kTerminationCodeStartHandlerNotCalled` —— 崩溃上报组件连不上 handler，于是用这个哨兵码 `TerminateProcess` 掉自己。它不是崩溃码。**

> ### ⚠ 2026-12-06 修订：上一版的根因归因是错的
>
> 上一版写「安装包漏打了 `crashpad_handler.exe`」。**这个归因已被三组实验推翻**，真正的根因是 **DSH 从未调用 `crashReporter.start()`**。
>
> 1. **Electron 官方发行包本来就不含 `crashpad_handler.exe`** —— 横扫 44.7.0 / 43.3.0 / 42.2.0 / 40.3.0 / 38.2.0 / 35.7.5 / 33.4.11 / 30.5.1 / 28.3.3 共 **9 个版本，全部没有**。44.7.0 的 zip 仅 73 个条目（`electron.exe`、`*.pak`、6 个 dll、`icudtl.dat`、两个 snapshot、`version`、`locales/`、两个 LICENSE、`default_app.asar`、`vk_swiftshader_icd.json`），连 Electron 文档提到的 `*_wer.dll` 也没有。→「补一个 handler 二进制」这条路从根上不成立。
> 2. **Electron 44 用 exe 自身充当 handler** —— 调 `crashReporter.start()` 后 `electron.exe` 会以 `--type=crashpad-handler --initial-client-data=...` 自我派生一个子进程，并创建 `Crashpad\settings.dat` + `Crashpad\reports\*.dmp`。
> 3. **DSH 侧三个证据一致指向「从未 start()」** —— `app.asar` 里 `crashReporter`/`crashpad` **各 0 命中**；`HKCU\...\Windows Error Reporting\RuntimeExceptionHelperModules` 键**根本不存在**（Electron 只在 `start()` 成功时写它）；`%APPDATA%`、`%LOCALAPPDATA%` 下没有任何 `Crashpad` 目录。
>
> **决定性验证（主进程 `start()` 救活 node 子进程）**：
>
> ```text
> 【现状】主进程不调 start() → spawn ELECTRON_RUN_AS_NODE 子进程 → process.crash()
>   子进程退出码         = 4294930435 = 0xFFFF7003
>   stderr 含 not connected = YES
>   落盘 dump 数          = 0
>
> 【修复】主进程先 crashReporter.start() 再 spawn 同一段代码
>   子进程退出码         = 3221225477 = 0xC0000005   ← 变成真实崩溃码
>   stderr 含 not connected = no
>   落盘 dump 数          = 1                        ← dump 到手
> ```
>
> 主进程自身同理：GUI 模式下不调 `start()` 时 `process.crash()` → `0xFFFF7003`（`settings.dat=false`，无 dump）；调了 → `0xC0000005`（`settings.dat=true`），`Crashpad\reports\` 下产出真 dump。
>
> **这是「应用没启动 crash reporter」的既定后果，不是 Electron 的 bug，也不是打包缺陷。** 同一段 `process.crash()` 在普通 `node.exe` v24.18.0 上得到 `rc=1`（普通 JS 异常），在 Electron 的 node 模式下得到 `0xFFFF7003` —— 差别不在 JS，在于 Electron 的 crashpad 客户端未连接时会主动自杀。
>
> **外部对齐**：上游 [discussion #13707](https://github.com/deepseek-ai/deepseek-harness/discussions/13707) 报告了相同现象（`0xFFFF7003` ×6、`0xC0000005` ×2、renderer Network Service 崩溃 ×2、无 dump）。**但那份报告把原因诊断为「安装器没带 `chrome_crashpad_handler.exe`」，与本修订第 1 条直接矛盾** —— 它同样没有调 `start()`，所以诊断停在了「缺 handler」这个旁证上，没到真正的开关。本报告的第 1、2、3 条实验是它没做的。

可靠性分级（重要，别混用）：

| 结论 | 证据强度 |
|---|---|
| `4294930435` = `0xFFFF7003` = crashpad 哨兵 | **强**：exe 内逐条反汇编（`rva 0x7531aa0`）+ 常量上游定义 + 6 份日志 ×1 精确对应 + `debug.log` 行毫秒级吻合 |
| 根因是「从未调用 `crashReporter.start()`」 | **强**：asar 0 命中 + 注册表键不存在 + 无 Crashpad 目录 + **A/B 实验**（加 start 即从 `0xFFFF7003` 变为 `0xC0000005` 并产出 dump） |
| Electron 官方包不含 `crashpad_handler.exe` | **强**：9 个版本 zip 中央目录横扫，全部无此文件 |
| B 类是 V8 cage 内 tagged 指针被当代码跳 | **中**：寄存器/栈/内存段/页保护全部吻合，但**无符号级归因** |
| `koffi.node` 是 B 类的污染者 | **弱（推测）**：唯一具备跨线程回调 V8 的模块，但栈上零 addon 帧 |
| ~~补上 handler 就能修好~~ | **已推翻**：handler 本就不该存在；正确做法是主进程调 `crashReporter.start()` |

> ### ⚠ 2026-12-09 追加：koffi 侧已做到指令级 + 源码行定位（但**不是** B 类）
>
> 12-08/12-09 的新一批 dump 里出现了**与 B 类不同**的形态：崩溃点就在 `koffi.node` 内，
> 且能一路追到缺陷源码。详见 **[dsh-crash-koffi-rootcause.md](dsh-crash-koffi-rootcause.md)**，要点：
>
> - `dump 7758b250`：`koffi.node+0x14bb0` / READ / target `0x28`，对应指令 `mov rax,[rax+0x28]`，
>   紧跟一条**返回值被丢弃的 `napi_unwrap()`**（`koffi-3.1.1/src/koffi/src/type.cc:166-173`，
>   `NAPI_OK` 在 release 构建下被 `K_ASSERT` 编成 `(void)sizeof(...)`）→ `defn == nullptr` 即解引用。
> - 本机内置 koffi 是 **3.1.1**（2026-07-10），卡在上游 **3.1.2**（「shutdown 期异步回调崩溃」，
>   = issue #271）与 **3.1.6**（「未 load 库就 `koffi.register()` 崩溃」）两条修复线之前。
> - **A/B 实测**：`3.1.1` 上两条 100% 复现的 koffi 崩溃（`+0x3A3B0`、`+0xD881`），`3.4.1` 上全部消失。
>   **但这两条在 DSH 的调用路径上走不到**（两处 `koffi.register` 前都有 `load`；`koffi.reset` 零引用），
>   所以它们是**版本有差异的能力证明，不是本机因果**。新报告 §6.5 专门写了这件事，
>   包括我自己第一版 A/B 出现「10 格全 ok 实为 10 个 LOAD_ERR」的教训。
> - 因此**「把 `koffi.node` 改名 `.bak` 试启动」这条二分法作废** —— app.asar 里 **11 个包 / 42 个文件**
>   引用 koffi（真正运行时消费者 8 个：`dsh-win32-process` / `dsh-sandbox-windows-acl` /
>   `dsh-subprocess-local` / `dsh-fs-local` / `dsh-session-persistence-jsonl` /
>   `dsh-host-directory-picker-native` / `dsh-desktop-host` / `libreoffice-kit`），
>   改掉会让 DSH 大面积失效，不是干净的对照。
> - **可执行解法**：把内置 koffi **整树**换成 `3.4.1`（只换 `.node` 会被版本守卫拒绝），
>   命令与风险见新报告 §5.1。
> - B 类（V8 cage 内 tagged 指针当代码跳）**仍未归因**，本条不改变 §八 对 B 类的判断。
>
> ### ⚠ 2026-12-09 21:10 追加：三处结论被后续实验收紧
>
> 1. **「升级到 3.4.1 就能修掉 `0x14bb0`」这个说法已收回。** 逐字对比：
>    `3.4.1/src/koffi/src/type.cc:232-235` 仍是
>    `TypeObject *defn = nullptr; NAPI_OK(napi_unwrap(...)); ... return defn->GetType();`
>    —— **没有加空值检查**。升级只做了两件别的事（删 `EXTERNAL_TYPES` 编译分支、
>    `Finalize` 里补 `mut->defn = nullptr`）＋把断言条件放宽到 `napi_cannot_run_js`。
>    所以升级是**减小暴露窗口**，缺陷在最新版仍活着；这条应作为上游 issue 提出。
> 2. **「koffi 只在 office 路径上」也是错的。** `dsh-subprocess-local/lib/index.js:1611`
>    在 win32 上**每次普通 spawn** 都走 `probeWindowsJob()` → `loadWin32ProcessBindings()`，
>    且无环境变量开关。所以 koffi 在**每一次 bash / 子进程调用**的路径上。
> 3. **「没有 dump」≠「没崩」而且反过来也成立。** 全量清点（`tmp/crash_ledger.py`）：
>    10 次崩溃事件只有 4 份 dump（采集率 40%）；而 `7758b250` 那份 koffi dump
>    **在 `logs\` 里没有对应记录**。两处证据源必须都查，只查一处会得出相反结论。
>    另有 1 份 dump（`d0549d81`）进程内**没有任何 `.node`**，是 renderer 崩溃，
>    不能算进 koffi 账上。细节见新报告 §6.6。

---

## 一、为什么"感觉没有崩溃日志"

崩溃证据散在五处，定位能力完全不同：

| 位置 | 实际内容 | 能回答什么 |
|---|---|---|
| `%APPDATA%\@deepseek-ai\dsh-desktop\logs\crash-<UTC>-<host\|renderer>.log` | DSH 自己 `reportFatal()` 落盘：time/source/phase/app/platform/electron/node/locale/shell pid + `--- error ---` + 子进程 stderr 尾窗 + 插件操作史 | 哪个进程、什么退出码、当时在跑什么。两天共 6 份。 |
| `%LOCALAPPDATA%\Programs\DeepSeek Harness\debug.log` | **只有 306 B / 恰好 3 行**，全是 crashpad 的 `not connected` | **本次破案的关键**：每发生一次『连不上 handler』就追加一行，是天然的计数器 |
| `C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_DeepSeek Harness_*\Report.wer` | 异常代码、模块、`StackHash`、bucket、91 条 LoadedModule | 异常类型与聚类 bucket |
| `%LOCALAPPDATA%\CrashDumps\DeepSeek Harness.exe.<pid>.dmp` | minidump：30 线程、91 模块、921 内存段、Exception 流、寄存器 | 崩在哪条指令、什么访问类型。**全盘只有 1 份** |
| `%APPDATA%\@deepseek-ai\dsh-desktop\`（无 `Crashpad` 子目录） | 空 | crashpad 从未建过数据库 → 从未产出过报告 |

两条结构性事实：

1. **安装目录里没有 `crashpad_handler.exe`**（`Get-ChildItem -Recurse -Filter *crashpad*` → 0 命中；25 个 exe 全表核对无它）。~~这是打包遗漏。~~ **修订：这不是缺陷** —— Electron 官方发行包 9 个版本全都不含该文件，Electron 44 用 exe 自身以 `--type=crashpad-handler` 充当 handler。真正缺的是「主进程没调 `crashReporter.start()`」（见〇节修订）。
2. `app.asar`（209,083,007 B / 21,722 文件）里 `crashReporter`、`crashpad`、`enable-crashpad`、`breakpad` **各 0 次命中** → **DSH 自己从未调用 `crashReporter.start()`**。**这一条才是根因**，另有两条独立佐证：`HKCU\Software\Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules` 键不存在；`%APPDATA%` / `%LOCALAPPDATA%` 下无任何 `Crashpad` 目录。

所以：Chromium 侧一份报告都没产出过，界面「什么都没发生」；现存唯一 dump 是 Windows WER 的产物，不是 Electron 的。

---

## 二、两天的完整事件表

| # | 本地时间 | 类型 | shell pid | 退出码 | 机制 |
|---|---|---|---|---|---|
| 1 | 12-03 01:14:51 | host 自终止 | 11672 | `4294930435` = 0xFFFF7003 | **crashpad 哨兵终止** |
| 2 | 12-03 19:36:27 | renderer 崩 | 31820 | `reason=crashed` | 无现场（见五） |
| 3 | **12-03 22:24:59** | **host 真崩** | 9700（子 29864） | **`3221225477` = 0xC0000005** | **取指违规（见四）** |
| 4 | 12-03 22:57:36 | renderer 崩 | 37120 | `reason=crashed` | 无现场（见五） |
| 5 | 12-04 00:59:43 | host 自终止 | 39496 | `4294930435` | **crashpad 哨兵终止** |
| 6 | 12-04 02:13:37 | host 自终止 + V8 fatal | 12236 | `4294930435` | **V8 致命 → 想 dump → 无 handler → 哨兵终止** |

### 交叉验证（决定性）

对 6 份日志逐个统计 `crashpad_client_win.cc` 与 `not connected` 的出现次数：

| 日志 | 退出码 | `crashpad_client_win` | `not connected` | V8 fatal |
|---|---|---|---|---|
| `crash-2026-12-02T17-14-51-763Z-host.log` | 4294930435 | **1** | **1** | 0 |
| `crash-2026-12-03T11-36-27-829Z-renderer.log` | crashed | 0 | 0 | 0 |
| `crash-2026-12-03T14-25-08-453Z-host.log` | **3221225477** | **0** | **0** | 0 |
| `crash-2026-12-03T14-57-36-297Z-renderer.log` | crashed | 0 | 0 | 0 |
| `crash-2026-12-03T16-59-42-969Z-host.log` | 4294930435 | **1** | **1** | 0 |
| `crash-2026-12-03T18-13-37-011Z-host.log` | 4294930435 | **1** | **1** | 2 |

**3 份 `4294930435` 各恰好 1 次；真崩那次和两次 renderer 各 0 次。** 一一对应，不是巧合。

而 `debug.log` 全文 306 字节：

```
[1203/011451.688:ERROR:third_party\crashpad\crashpad\client\crashpad_client_win.cc:867] not connected
[1204/005942.888:ERROR:third_party\crashpad\crashpad\client\crashpad_client_win.cc:867] not connected
[1204/021336.929:ERROR:third_party\crashpad\crashpad\client\crashpad_client_win.cc:867] not connected
```

**恰好三行，时间戳与 #1 / #5 / #6 三次 host 退出精确到毫秒对应。** 这是一份天然的计数器。

### 时间关系（复位一个此前的误判）

`not connected` 出现在日志的**最后**：以 #1 为例，1406 行是它（`[1203/011451.688]`，与日志头 `2026-12-02T17:14:51.763Z` 相差 75 ms），1407 行 `[MCP-DrawIO] Shutting down: stdin ended`，1408 行起是 JS 栈。也就是说 —— **这行是死前的最后动作，不是启动期噪音**。

**由此更正上一版报告的核心判断**：此前写「不管 host 怎么死，死前都刚跑完 9 轮 pyghidra-mcp 重启，所以这是同一个重试风暴」——**因果说反了**。9 轮重启发生在日志前半段，与退出机制无关；真正的死因是末尾这一行 crashpad。重启风暴的真实危害是另一件事：它用 60 KB 多的 stderr 把环窗灌满，**把早先可能存在的真错误挤了出去**（见三·D）。

---

## 三、A 类：`4294930435` = crashpad 哨兵 `0xFFFF7003`（已定案到指令级）

### 1. 常量身份

`0xFFFF7003` 是 Chromium / Crashpad 上游定义的固定常量：

```c
// crashpad/util/win/termination_codes.h
kTerminationCodeStartHandlerNotCalled = 0xffff7003,
```

语义：**「启动 handler 的流程从未被回调」→ 进程以该码终止**。上游把它用在 `CrashpadClient` 启动 handler 失败的分支里（见 [crashpad-dev: Handle non-crashing cases for server failure to start](https://groups.google.com/a/chromium.org/g/crashpad-dev/c/oZfUByTGHS0/m/ntYNp2CiCAAJ)、[win: Make DumpAndCrash() always terminate](https://groups.google.com/a/chromium.org/g/crashpad-dev/c/5PwF_tUjvJE)）。同类问题在其它 Electron 应用上也有记录（如 [openchamber#4862](https://github.com/openchamber/openchamber/issues/4862) 记录到同样的 `-36861 / 0xFFFF7003`）。

### 2. 在本机 exe 里的指令级实证

在 `DeepSeek Harness.exe`（image base `0x140000000`）中二分定位到唯一一处该立即数，`rva 0x7531aa0`（`.text`，222 字节，函数序言 `56 48 81 EC 60 01 00 00` 带栈 cookie）：

```asm
rva 0x7531aba  cmp   qword ptr [rip + 0x6e3471e], -1   ; crashpad 连接状态
rva 0x7531ac2  jne   0x147531b49                       ; 已连接 → 走正常收尾
rva 0x7531ac8  mov   ecx, 2
rva 0x7531acd  call  0x142cb76f0                       ; 特性开关判定
rva 0x7531ad2  test  al, al
rva 0x7531ad4  je    0x147531b15                       ; 不该记日志 → 直接终止
rva 0x7531ad6  lea   rdx, [rip + 0x621e223]            ; "..\..\third_party\crashpad\crashpad\client\crashpad_client_win.cc"
rva 0x7531ae5  mov   r8d, 0x363                        ; 行号 867
rva 0x7531af1  call  0x140af0f20                       ; 日志流构造
rva 0x7531afb  lea   rdx, [rip + 0x621e256]            ; "not connected"
rva 0x7531b02  mov   r8d, 0xd                          ; 长度 13
rva 0x7531b08  call  0x1426f8040                       ; 追加字符串
rva 0x7531b10  call  0x141170040                       ; flush
rva 0x7531b15  call  qword ptr [rip + 0x6d7bef5]        ; -> KERNEL32!GetCurrentProcess
rva 0x7531b1b  mov   rcx, rax
rva 0x7531b1e  mov   edx, 0xFFFF7003                   ; <<<< 哨兵码
rva 0x7531b23  call  qword ptr [rip + 0x6d7c73f]        ; -> KERNEL32!TerminateProcess
rva 0x7531b6d  ...  call __security_check_cookie (0x1431288b0)
```

- 两处 IAT slot 已用自写 IAT 遍历解析：`0xe2ae268 → KERNEL32.dll!TerminateProcess`（序号 364）、`0xe2bb?? → KERNEL32.dll!GetCurrentProcess`。
- 该记录点与字符串簇吻合：`.rdata 0xd74fd00` 处就是 `..\..\third_party\crashpad\crashpad\client\crashpad_client_win.cc`，紧接着 `CreateThread` / **`not connected`** / `crash server failed to launch, no dump captured` / `NtClose` —— 与 `debug.log` 里那行**逐字符一致**。
- 唯一调用链（全镜像扫描）：`envelope rva 0x7087760`（29 B：`GetSingleton()` → `→ wrapper 0x7531aa0`）→ 无一字节 8 字节指针引用它（说明它由上游 CRT/at_quick_exit 或编译器注册，非业务代码直调）。

### 3. 为什么会被走到 —— 主进程从未调用 `crashReporter.start()`

> **本节已修订。** 原版把原因写成「安装目录缺 `crashpad_handler.exe`」，该归因**已被推翻**，保留原表格作为证据记录，但结论改为下面的成因链。

| 检查项 | 结果 | 修订后的意义 |
|---|---|---|
| 安装目录 `*crashpad*` 文件 | **0 个** | **正常**：Electron 官方包也不含（9 版本横扫全无） |
| 任何 `*handler*` 文件 | 只有 pnpm/python/undici 的 `.js`/`.h`/`.py` | 同上，不是缺陷 |
| `%LOCALAPPDATA%\DeepSeek Harness\Crashpad` | 不存在 | **关键**：`start()` 成功才会建 |
| `%APPDATA%\DeepSeek Harness\Crashpad` | 不存在 | 同上 |
| `%APPDATA%\@deepseek-ai\dsh-desktop\Crashpad` | 不存在 | 同上 |
| `HKCU\...\WER\RuntimeExceptionHelperModules` | **键不存在** | **关键**：Electron 只在 `start()` 成功时写它 |
| exe 内的 handler 名/开关 | `--type=crashpad-handler` ×1、`--initial-client-data` ×5 | 证明 Electron **有**自我派生 handler 的能力 |
| asar 内 `crashReporter` | **0 次命中** | **决定性**：DSH 从未调用 |

**成因链（修订版）**：

1. Electron 44 的 GUI 主进程**不会**自动启动 crashpad —— 必须显式调 `crashReporter.start()`。官方文档：*"This method must be called before using any other `crashReporter` APIs. Once initialized this way, the crashpad handler collects crashes from all subsequently created processes."*
2. DSH 的 `app.asar`（21,722 文件，199.4 MiB）里 `crashReporter` / `crashpad` / `enable-crashpad` **各 0 命中** → 从未调用。
3. 于是 Electron 内的 crashpad 客户端状态恒为 **`-1`（`kNotConnected`）**。
4. 此后**任何一次请求转储**的动作（`process.crash()`、V8 fatal、显式 `DumpWithoutCrash`）都走到 `CrashpadClient::NotConnectedToHandler()`：记一行 `crashpad_client_win.cc:867] not connected`，然后 `TerminateProcess(GetCurrentProcess(), 0xFFFF7003)`。
5. 外壳（`lib/main.js`）只把退出码原样字符串化，界面上就是 `host exited with 4294930435`。

**这解释了「崩溃却不留 dump」与「没崩溃却以神秘码退出」这对矛盾**：不是崩溃被吞了，而是**「尝试记录崩溃」这个动作本身变成了进程终止** —— 并且因为客户端从未连接，真崩时同样产不出 dump。

**两条实证（2026-12-06）**：

| 实验 | 不调 `start()` | 调 `start()` |
|---|---|---|
| GUI 主进程跑 `process.crash()` | `rc=0xFFFF7003`，`settings.dat=false`，无 dump | `rc=0xC0000005`，`settings.dat=true`，**产出 dmp** |
| 主进程 spawn `ELECTRON_RUN_AS_NODE` 子进程跑 `process.crash()` | 子进程 `rc=0xFFFF7003`，`not connected=YES`，dump 数 0 | 子进程 `rc=0xC0000005`，`not connected=no`，**dump 数 1** |

→ **修一条就同时治好「神秘退出码」和「没有 dump」。**

**为什么不是「打包漏了 handler」**（三条硬证据）：

1. Electron 官方 zip 9 个版本（44.7.0 / 43.3.0 / 42.2.0 / 40.3.0 / 38.2.0 / 35.7.5 / 33.4.11 / 30.5.1 / 28.3.3）**全部**不含 `crashpad_handler.exe`。
2. 44.7.0 的 zip 只有 73 个条目，没有任何豁免的可能（连 `*_wer.dll` 都没有）。
3. Electron 44 的 exe 在 `start()` 后**自己**以 `--type=crashpad-handler` 起子进程，实测产物 `Crashpad\reports\<uuid>.dmp` 完整可读。

### 4. 为什么 3 次里只有 #6 看得到 V8 致命错误

#6 的 `not connected` 紧跟在 V8 的 fatal 之后（1411–1414 行）：

```
  7: 00007FF6AADA4AE1 v8::Exception::TypeError+63569
  8: 00007FF6AD425DFA v8::internal::compiler::CompilationDependencies::CompilationDependencies+878730
  9: 00007FF6E0636255
[1204/021336.929:ERROR:...crashpad_client_win.cc:867] not connected
```

因果非常清楚：**V8 fatal → Node 想写 crash dump → 没有 handler → 哨兵终止**。V8 侧的原始信息也在（`crash-2026-12-03T18-13-37-011Z-host.log:1353-1368`）：

```
# Fatal error with no security impact:
# Fatal JavaScript invalid size error -95 (see crbug.com/1201626)
----- Native stack trace -----
 1: 00007FF6AE0EF1BD node::MultiIsolatePlatform::DisposeIsolate+653
 3: 00007FF6AC35B8AD v8::Number::New+22957
 4: 00007FF6AC22A868 v8::Array::New+162088
```

而 #1 / #5 **没有任何 V8 错误**，却同样以 `0xFFFF7003` 收场 —— 说明触发 dump 的请求来自别处（关闭收尾路径、另一线程的 abort、或 IPC 断开后的清理）。**这一条是本次唯一没能定死的一环**（见九）。

### 5. 附带发现：stderr 环窗恰好 64 KiB

`lib/main.js` 里子进程 stderr 的收集方式是硬编码环窗：

```js
child.stderr?.setEncoding("utf8");
child.stderr?.on("data", (chunk) => {
  this.stderr = (this.stderr + chunk).slice(-65536);
});
```

而错误消息又把它整段拼进去：

```js
child.once("close", (code) => {
  const suffix = this.stderr.trim() === "" ? "" : `: ${this.stderr.trim()}`;
  if (code !== 0 && code !== null) this.fail(new Error(`dsh desktop host exited with ${String(code)}${suffix}`));
  else this.fail(new Error(`dsh desktop host stopped${suffix}`));
  resolve();
})
```

→ 任何超过 64 KiB 的 stderr 都会被截成「尾部 64 KiB」，**真错误在头部就永久丢失**；同时 `String(code)` 不做任何映射，`4294930435` 就这么原样流到用户眼前。这是"日志读不懂"的直接原因。

---

## 四、B 类：`0xC0000005` —— 真正的崩溃（12-03 22:24:59）

与 WER 对齐：`Application Error 1000 @22:24:59`（`异常代码 0xc0000005`、`出错模块 unknown 0.0.0.0`、`错误偏移 0x356266a8afd`、PID 0x74A8=29864）+ `WER 1001 BEX64 @22:25:07`（bucket `2184816236774792186`、`P4=StackHash_ae45`、`P7=PCH_B1_FROM_unknown+0x0`、`P8=c0000005`、`P9=0x8`）。**这一次没有 `not connected`**，所以它是真崩，不是哨兵。

minidump：`CrashDumps\DeepSeek Harness.exe.29864.dmp`（5,873,555 B，MDMP，15 streams，故障 tid `0x8b40`，30 线程，91 模块，921 内存段：

- `ExceptionCode=0xC0000005`、`ExceptionAddress=0x356266a8afd`、`NumParams=2`、**`Info[0]=0x8` → EXECUTE（取指 / DEP 违规）**
- 寄存器（CONTEXT 实测）：

```
Rip = Rcx = 0x00000356266a8afd   low3=5
Rax       = 0x00000356266a8cd5   low3=5
R9        = 0x00000356266a8c89   low3=1
Rsi       = 0x0000035601069605   low3=5
Rdi       = 0x00000356010793c1   low3=1
Rbp       = 0x000003560108649d   low3=5
R12       = 0x00000356145c525d   low3=5
R14       = 0x0000035600000000   low3=0   <<< 4 GiB 对齐
Rbx       = 0x00007ff6ad0fd8a0   = 主镜像 +0x2c5d8a0
```

- **`R14 = 0x35600000000` 精确 4 GiB 对齐 → V8 x64 指针压缩 cage 基址**。`Rip − R14 = 0x266a8afd` 是合法 32 位压缩偏移；`Rip/Rcx/Rax/R9/Rsi/Rdi/Rbp/R12` 全落在 `[0x35600000000, 0x35700000000)`，且 **8/8 低位为 1（`kHeapObjectTag`）** —— 命中概率 1/128，不是随机垃圾，是结构化 tagged 指针。
- 921 个捕获 region 中**只有 1 个**在 cage 内：`base=0x356266a8a7d size=0x100`，内容为 4 字节填充 `00000011`×28/64 + 碎片 `c40601e5 / 498a6a26 / 45ae0001` → **committed 但非 executable 的数据页**。
- **`[Rsp] == RIP`** → 故障转移是 **`jmp rcx`**，不是 `call rcx`（call 会先压返回地址，栈顶就不等于 RIP 了）。这一点推翻了此前「call 压栈、堆破坏」的假设。
- 栈上 1,199 个 qword 的归属：29 个落 `.text`、16 个落主镜像非 text、55 个落 V8 cage。29 个 `.text` 值全部能被 `.pdata`（465,747 条 `RUNTIME_FUNCTION`）解析到函数体，**没有一条帧来自 `koffi.node` / `beacon_napi.node`**。
- 全镜像仅两个函数含 `jmp rcx`：`main+0x2ef5c00`（`@0x2ef5cdf`）、`main+0x259e730`（`@0x259f43c`、`@0x259f5c1`）。
- `Rbx` 指向 `main+0x2c5d8a0`，字节 `41 57 41 56 41 55 41 54 56 57 53 48 81 EC D0 00` = `push r15/r14/r13/r12/rsi/rdi/rbx; sub rsp,0xD0` —— **是合法函数序言（代码地址）**，不是"被污染字段的宿主对象"。
- 其余 29 线程 RIP 全在 `ntdll.dll+0x160e44/161914/163d94/164a14`（等待态）。
- 模块指纹（有 `dxgi/windows.storage/shell32/combase/urlmon/schannel`，无 `libEGL/libGLESv2/d3d11`）→ **Electron 主/host 侧进程，不是 renderer**。
- 无 PDB（CodeView 只有 `electron.exe.pdb`，上游 Electron 的，无法符号化 Node/V8 内部），无 `.map`。

**判读**：主镜像内某条 `jmp rcx` 把一个 V8 cage 里的 tagged 堆对象指针当代码入口跳入 → 取指阶段 DEP 违规。属于**值/指针类型混淆**，不是"代码页被释放"，也不是 CPU 特性缺失（无 AVX 会得到 `0xC000001D` `STATUS_ILLEGAL_INSTRUCTION` 且 RIP 落在 addon 内，与证据不符 —— 已排除）。

### 三个 native addon 的静态取证

崩溃进程内加载的 `.node` **只有 3 个**：

| 模块 | 大小 / base | 静态导入 | delay-load 关键项 |
|---|---|---|---|
| `node-addon-require-builtin-win32-x64-msvc\prebuilt\win32-x64-msvc-napi-v9.node` | 354,288 B @ `0x7ff9a43d0000` ver 133.89573.0.0 | `VirtualProtect`、`GetProcAddress`、`LoadLibraryExW` | 32 个 `napi_*`，**无** threadsafe / make_callback / async_work |
| `@koromix\koffi-win32-x64\win32_x64\koffi.node` | 1,053,680 B @ `0x7ff944140000` ver 0.0.0.0 | `VirtualAlloc`、`VirtualProtect`、`GetProcAddress`、`LoadLibraryW/ExW`；另有 `.tls` 段 | 90 个 `napi_*` **+ `napi_create_threadsafe_function` / `napi_call_threadsafe_function` / `napi_release_threadsafe_function` / `napi_unref_threadsafe_function`**、`napi_create/queue/delete_async_work`、`uv_close/uv_poll_start/uv_ref/uv_unref` |
| `C:\Program Files\Tencent\Marvis\Application\1.60.3700.78\win32-native\beacon_napi.node` | 3,721,264 B @ `0x7ff9433c0000` ver 171.90246.0.0 | `VirtualProtect`、`HeapCreate`、`MapViewOfFile`、`CreateFile` 等 16 个 DLL（含 dxgi/ole32/setupapi/wlanapi/WS2_32） | 40 个 `napi_*`，**无** threadsafe，有 `napi_create/queue/delete_async_work` |

- 三者都只导出 `napi_register_module_v1` 与 `node_api_module_get_api_version_v1`（标准 NAPI）。
- **`koffi.node` 是唯一导入 `napi_create_threadsafe_function` + `napi_call_threadsafe_function` 的模块** → 唯一具备「在非 JS 线程回调 V8」的机制，是把 V8 堆/代码指针写坏的最强单一嫌疑。而栈上零 addon 帧与其「直接错调」的故事矛盾 —— 更可能是**污染者**而非现场犯错者。
- `beacon_napi.node` 带 31 个 C++ mangled 导出（`?InitSDK@BeaconClient@@SAX...`、`?Report@...`、`?BeaconDeviceId@...`），即腾讯 Beacon SDK，并连带加载 `client_extension_v2.dll`（0.47 MB @ `0x7ff97f420000`）、`qimei.dll`（0.92 MB @ `0x7ff978e10000`）。
- **它来自 `C:\Program Files\Tencent\Marvis\...`** —— 跨应用加载 Program Files 里的第三方原生模块，是独立的高危项（Marvis 更新即改变 ABI；开发者工具进程内被注入他厂遥测/设备指纹代码）。由 `dsh-connect-marvis/lib/cloud-beacon.js` 用 `createRequire` 直连加载，硬编码 `BEACON_APP_KEY="0WIN06Y06DKV1IUQ"`。

---

## 五、C 类：renderer `crashed` ×2 —— 结构上没有现场

#2（19:36:27）与 #4（22:57:36）两份文件**逐字节相同**（24,771 B），`--- renderer console (error level, oldest first) ---` 明确写 `(no error-level renderer console output was captured)`。

原因是结构性缺陷：

```js
window.webContents.on("render-process-gone", (_event, details) => {
  navigation = void 0;
  if (!quitting && !window.isDestroyed() && details.reason !== "clean-exit")
    reportFatal(new Error(`Desktop renderer exited: ${details.reason}`), "renderer");
});
```

`render-process-gone` 只给 `reason`，**永远不给栈**；同处另有 `did-fail-load`（`code !== -3` 时 `Desktop page failed to load`）与 `preload-error` 也走同一个 `reportFatal(..., "renderer")`。而 renderer console 只在 `details.level === "error"` 时收集 —— 这两次连一条 error 级 console 都没有。

Chromium 该给的现场要靠 crashpad（`not connected`，见三）或 renderer 自己的 LocalDumps（未开）。所以这两次只能确认"渲染进程被终止"，无法归因。旁证：12-03 22:24 那次 host 的进程启动时间为 `0x1DD831A8D147BBF` = 19:36:35，与 renderer #2 几乎同一时刻 → 同一轮会话里 renderer 先崩、host 后重启。

---

## 六、D 类：确定性复现的 pyghidra 重试风暴（不导致退出，但污染证据）

这是**独立缺陷**：与三次退出无关，但它把 64 KiB 的 stderr 环窗灌满，**遮住了真错误**。

### 现象

4 份 host 日志的 stderr 统计完全一致：`Server initializing` ×9、`pyghidra` ×189、`Allow insecure connections` ×6、`Change to the given directory` ×6、`Usage: uv [OPTIONS] <COMMAND>` ×5、`Traceback` ×18。9 轮 `Server initializing` 出现在行 70, 288, 336, 557, 705, 993, 1211, 1262, 1310，每轮恰好 1 处 Ghidra 错误。

三份 host 日志的 stderr 起点分别落在同一段 `uv` help 的**不同偏移**（`format Format Python code…` / `stributions to an index` / `Allow insecure connections…`）→ 环窗被冲掉前段的直接证据。

### 根因（已两次确定性复现）

```
INFO:pyghidra_mcp.server:Project: my_project
INFO:pyghidra_mcp.server:Project: Location pyghidra_mcp_projects
INFO:pyghidra_mcp.server:Server initializing...
Traceback (most recent call last):
  File "ProjectLocator.java", line 60, in ghidra.framework.model.ProjectLocator.<init>
Exception: Java Exception
  ...
  File "C:\Users\20484\AppData\Roaming\uv\tools\pyghidra-mcp\Lib\site-packages\pyghidra_mcp\context.py", line 225, in _get_or_create_project
    locator = ProjectLocator(project_dir_str, self.project_name)
java.lang.java.lang.IllegalArgumentException: Path element starting with '.' is not permitted
	at ghidra.util.NamingUtilities.checkName(NamingUtilities.java:108)
	at ghidra.framework.protocol.ghidra.GhidraURL.checkValidProjectPath(GhidraURL.java:440)
	at ghidra.framework.protocol.ghidra.GhidraURL.checkLocalAbsolutePath(GhidraURL.java:421)
	at ghidra.framework.protocol.ghidra.ProjectLocator.<init>(ProjectLocator.java:75)
```

链条：`--project-path` 默认相对路径 `pyghidra_mcp_projects` → `context.py:221-225` 做 `mkdir` + `absolute()` → DSH 起 MCP 子进程的 cwd 是 `C:\Users\20484\.dsh\profiles\desktop` → 那个"绝对路径"里带上 `.dsh` 这一节 → Ghidra 拒绝以 `.` 开头的路径节 → exit 1 → DSH 重试，共 9 轮。

### 对照实验（各跑一遍）

| cwd | 参数 | 结果 |
|---|---|---|
| `Documents\Default Project` | 默认 | 正常 |
| `.dsh\profiles\desktop`（**DSH 实际用的**） | 默认 | 12–20 s 后 exit 1，抛上述 Java 异常 |
| `.dsh\profiles\desktop` | `--project-path ghidra-projects-rel` | **仍 exit 1** → 证明凶手是 cwd 里的 `.dsh`，不是"相对/绝对"本身 |
| `.dsh\profiles\desktop` | `--project-path C:/Users/20484/tools/ghidra-projects` | **MCP `initialize` 正常返回 `serverInfo={'name':'pyghidra-mcp','version':'0.3.0'}`** |

### 为什么改源配置不管用

| 文件 | pyghidra-mcp 的 args | 状态 |
|---|---|---|
| `C:\Users\20484\.codex\config.toml:157-165` | ✅ 含 `--project-path` + `GHIDRA_INSTALL_DIR` | 正确 |
| `C:\Users\20484\.claude.json:78-88` | ✅ 含 `--project-path` + `GHIDRA_INSTALL_DIR` | 正确 |
| `C:\Users\20484\.dsh\overall-mcp\registry.json` 的 `pyghidra-mcp` 项 | ❌ **`"args": []`** | **DSH 实际读这份** |

`registry.json` 的 `scanned.at=2026-12-03T07:44:58.652Z` **早于**两个源配置正确化的时间，导入时把 args 丢了，之后再没重扫 → 一直用空 args 启动。

### 修复状态（本会话执行）

```diff
  "name": "pyghidra-mcp",
  "command": "C:/Users/20484/.local/bin/pyghidra-mcp.exe",
- "args": [],
+ "args": ["--project-path", "C:/Users/20484/tools/ghidra-projects"],
+ "env": {"GHIDRA_INSTALL_DIR": "C:/Users/20484/tools/ghidra_12.2_PUBLIC"}
```

- 备份：`.tmp\dsh-crash\registry.before-fix.json`（20,672 B）
- JSON 校验通过，args/env 已落盘
- **端到端验证**（完全按 registry.json 的 command/args/env + profile cwd 拉起真实进程）：无 args → `FAILED: exited code=1`；有 args → `OK: MCP initialize answered -> {'name':'pyghidra-mcp','version':'0.3.0'}`
- **该 server 已置 `enabled:false`**（从源头断掉 9 轮重试；你另有独立通道 `ghidra` @ `http://127.0.0.1:8080/mcp`）
- **已知隐患**：overall-mcp 每次回写 registry 都可能再次清空 args（本次调查中亲历一次回写覆盖）。若要保持该 server 可用，需在「关掉它」与「反复手修」之间二选一。

---

## 七、处置方案

### 立刻（针对 A 类，也就是 3/6 次事件）

> **本节已重写。** 原版建议「补一个 `crashpad_handler.exe`」和「报上游缺 handler」，两者都建立在被推翻的归因上 —— handler 本就不该存在，补它改不了任何事。

**1. 正确修法：让 GUI 主进程在最早时机调用 `crashReporter.start()`（一行）。**

这是唯一能同时解决「`0xFFFF7003` 神秘退出」和「崩溃不留 dump」的改动，因为它把 crashpad 从「未连接」变成「已连接」——此后请求转储会真的写 dump，而不再自杀。

```js
// lib/main.js —— 必须早于 app.whenReady()，也早于任何 spawn
const { app, crashReporter } = require('electron')

crashReporter.start({
  productName: 'DeepSeek Harness',
  submitURL: 'https://<上报地址>/submit',   // 或 uploadToServer:false 只落盘
  uploadToServer: false,                    // 先只落盘，确认稳定后再开上报
  compress: false,
  globalExtra: { _companyName: 'DeepSeek' },
})
```

三个硬约束（都实测过）：

- **必须在 spawn 任何 `ELECTRON_RUN_AS_NODE` 子进程之前调用** —— 官方文档：*"If the crash reporter is not initialized at the time a renderer process is created, then that renderer process will not be monitored"*。子进程无法自己启动（`require('electron')` 在 node 模式 `MODULE_NOT_FOUND`）。A/B 已证：主进程先 start 后，子进程的 `0xFFFF7003` 变为 `0xC0000005` 且 dump 成功落盘。
- **必须在最早期**（`app.whenReady()` 之前），否则早期崩溃不会被监控。
- **`submitURL` 与 `uploadToServer:false` 可并存**，但 `uploadToServer:true` 时 `submitURL` 必填，否则 Electron 抛 `submitURL must be specified when uploadToServer is true`（exe 内该字符串 x1）。

**不用做的事：**

- ~~补 `crashpad_handler.exe`~~ —— Electron 官方包 9 个版本全都不含，44 版用 exe 自身充当 handler。补一个第三方版本（如 Binary Ninja 的 `1.2.13.1-motley`）会引入 client↔handler 协议不兼容风险，**收益为零**。
- ~~加 `--disable-breakpad` / `--enable-crashpad`~~ —— 在 `ELECTRON_RUN_AS_NODE` 下这些 Chromium 开关**不被解析**，会被 node 参数解析器当位置参数拒绝（`bad option: --disable-breakpad`，`rc=9`）。**注意：`rc=9` 不是「抑制成功」，是 node 的 bad-option 码** —— 我一度误读为抑制生效，靠核对 stderr 仍含 `not connected` 才发现。
- ~~`--report-on-fatalerror`~~ —— 被忽略，仍 `0xFFFF7003`。
- ~~在 host 内 `process._linkedBinding('electron_browser_crash_reporter').start(...)`~~ —— 该 binding 在 node 模式**确实可调**（8 个位置参数：`productName, companyName, submitURL, uploadToServer, ignoreSystemCrashHandler, rateLimit, globalExtra, compress`），但只记录状态：`getParameters()` 返回 `{}`、不派生 handler、不建 `Crashpad` 目录。browser 层实现依赖 GUI 的 `app` 上下文。
- ~~换普通 node 跑 host~~ —— 本机虽有 `C:\Program Files\nodejs\node.exe` v24.18.0，但 `resources\runtime\` 只有 `bin/cli/primary-runtime`（内含 `dependencies/python/python.exe`），**没有 node.exe**；`app.asar.unpacked\dsh` 只有 `node_modules`（`@deepseek-ai` 下仅 2 项），不是完整可跑树。且普通 node 读不了 asar。

**2. 验证修法是否生效（不用等复现）：**

```powershell
# ① 崩溃前：这两个都应「存在」
Test-Path "$env:APPDATA\DeepSeek Harness\Crashpad\settings.dat"
Get-ItemProperty "HKCU:\Software\Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules" -EA SilentlyContinue

# ② 计数器：这条命令的行数不再增长 = 不再走自杀路径
(Get-Content "C:\Users\20484\AppData\Local\Programs\DeepSeek Harness\debug.log").Count

# ③ dump 落地：真崩后这里应有 .dmp
Get-ChildItem "$env:APPDATA\DeepSeek Harness\Crashpad\reports"
```

当前状态：`debug.log` **15 行**（全部是 `not connected`，时间戳 12-03 01:14:51 至 12-06 16:30:30）；`settings.dat` 不存在；`RuntimeExceptionHelperModules` 键不存在。

**3. 把已有的 6 次 A 类退出从"崩溃"降级为"已知退出"。**

它们不是内存破坏，是 crashpad 未连接时的既定行为。真正需要盯的只有 B 类 `0xC0000005` 和它之前的 V8 fatal。

**4. 可选的取证增强：WER full dump（需管理员）。**

`HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\<exe名>` 是 WER 唯一读取的位置，**`HKCU` 下写同名键无效**（实测：写 HKCU 后真崩仍无 dump；HKLM 下已有 34 个条目证明它是有效位置）。当前会话**非管理员**，无法写入，故未落地。若要以管理员身份启用：

```powershell
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\DeepSeek Harness.exe'
New-Item -Path $k -Force | Out-Null
Set-ItemProperty $k -Name DumpFolder -Value 'C:\CrashDumps\DSH' -Type ExpandString
Set-ItemProperty $k -Name DumpType   -Value 2 -Type DWord   # 2 = full
Set-ItemProperty $k -Name DumpCount  -Value 10 -Type DWord
# 回滚：Remove-Item -Recurse $k
```

注意 WER 对 `0xFFFF7003` 这类**进程自终止**不产生 dump（它不是未处理异常）—— 这条路只能补 B 类的证，不能替代第 1 条。

### 已在本地落地：JS 层兜底（只管 JS 路径，不解决本报告主问题）

前面所有 A/B/C/D 类都指向 native / Electron 打包层，用户侧改不动。真正能在本地改的只有一处：**宿主进程里「一个没人 `.catch()` 的 Promise 会终结整场会话」这条 JS 路径。**

#### 这里有一个必须先纠正的误解

我最初判断"宿主没有进程级兜底"，因为宿主入口 `dsh-desktop-host/lib/index.js`（20,246 字符）里 `unhandledRejection` / `uncaughtException` 各出现 **0 次**。**这个判断是错的。** 兜底在它引用的 `@deepseek-ai/dsh/profile-boot` 里，`runProfile()` 在 `boot()` 之前就调了：

```js
installFailLoud(NAME, process, async () => { await app.current?.fiber.dispose() })
```

`installFailLoud` 在 `@deepseek-ai/dsh-app-boot/lib/index.js`（227,082 字符），语义是**记一行 stderr 然后退出**：

```js
const report = (err, label) => {
  if (exiting) return
  exiting = true
  proc.stderr.write(`${binName}: ${label}: ${inspect(err, {depth:4, maxArrayLength:50})}\n`)
  if (release === void 0) { proc.exit(1); return }
  (async () => { /* await release() 或 2s 超时 */ proc.exit(1) })()
}
proc.on('unhandledRejection', (err) => report(err, 'fatal load failure'))
proc.on('uncaughtException',  (err) => report(err, 'fatal uncaught exception'))
```

上游注释写明理由：`a listener that threw mid-update ... leaves silently wrong results behind if it were resumed` —— 他们认为可恢复性不成立，所以主动退出。**所以「只加一个监听」并不能阻止宿主死亡**：内置那条仍然会 `exit(1)`。实测宿主里 `listenerCount('unhandledRejection')` = 2，rejection 之后进程照样 `status=1`。

#### 因此实际做法

`plugins/dsh-host-crash-guard`（`@local/dsh-host-crash-guard` v1.1.0，已装入 profile `desktop`，`dumps` 走 `link:`）：

1. **摘掉内置那条「记完就 `exit(1)`」的 `unhandledRejection` 监听**（`neutralizeBuiltinRejectionExit: true`，默认开）。这是唯一真正起作用的一步。摘下来的函数**会被保存，插件停用 / HMR 时原样装回**。
2. 装自己的 `unhandledRejection` / `uncaughtException`，把栈、`code`/`errno`/`syscall`、`cause` 链、pid、命令行、Node/Electron/Chrome 版本**同步**追加到 `%LOCALAPPDATA%\DeepSeek Harness\crash-guard.log` —— 绕开宿主那 64 KiB 的 stderr 环窗，不会被 pyghidra 那种重试风暴挤出窗口。
3. 装 `exit` 钩子记录真实退出码。

`uncaughtException` **默认不摘**（`neutralizeBuiltinExceptionExit: false`）：进程状态已损坏时继续跑风险远大于收益。

#### 验证（不是推断，是对照实验）

- `smoke.mjs` —— 25 项：接管 / cleanup / exit 码记录，全 PASS。
- `smoke-neutralize.mjs` —— 子进程复刻宿主启动顺序（先 `installFailLoud` 再 arm），两种配置跑出相反结果：摘 → 存活；不摘 → `exit(1)`。
- `verify-real-failloud.mjs` —— **最强证据**：`build-real-failloud.mjs` 从 `@deepseek-ai/dsh-app-boot/lib/index.js` 按大括号配平**逐字切出**真正的 `installFailLoud`（1,022 字符 / 39 行，连同它依赖的 `assembledActivationRejections` 与 `retain`/`release`），用它做对照：

  ```
  [对照组] 只有上游 installFailLoud      status=1   dsh: fatal load failure: Error: real failloud probe
  [实验组] 上游 installFailLoud + 插件   status=0   SURVIVED   AFTER_CLEANUP rejection=1
  ```

  `AFTER_CLEANUP rejection=1` 证明 cleanup 后上游那条被原样装回，插件不会永久改变进程行为。

#### 它管不到什么（别高估）

- **管不到 `0xFFFF7003`。** 那是 native 层 `TerminateProcess`，JS 拦不住，`exit` 事件也不触发。对那 3 次退出的作用只是**取证**：日志里没有 `PROCESS EXIT` 就是被硬杀的。
- **管不到 renderer `crashed`。** 走 Chromium 自己的进程模型。
- **管不到 `0xC0000005`。** 内存破坏在 JS 之下。
- **只在当前版本有效。** 它靠"摘掉已存在的监听"工作；若上游某天改成用 `prependListener` 或换了安装位置，摘除仍然生效（摘的是监听本身而非某一行代码），但若上游**不再安装**该监听，本插件就退化成单纯的记录器——这不会造成故障，只是不再有"保活"效果。

### 针对 B 类（`0xC0000005`，唯一真正的内存破坏）

**5. 让下一次真崩拿得到 dump —— 已就绪，无需管理员。**

上一版报告说"需要管理员"，**这是错的**。实测 `IsInRole(Administrator)=False` 下写入成功：

```powershell
$k='HKCU:\Software\Microsoft\Windows\Windows Error Reporting\LocalDumps\DeepSeek Harness.exe'
New-Item -Path $k -Force | Out-Null
New-ItemProperty $k -Name DumpFolder -Value "$env:LOCALAPPDATA\CrashDumps" -PropertyType ExpandString -Force
New-ItemProperty $k -Name DumpType   -Value 2 -PropertyType DWord -Force   # 2 = 完整 dump
New-ItemProperty $k -Name DumpCount  -Value 10 -PropertyType DWord -Force
```

**本次已经落地并生效**（`DumpFolder=C:\Users\20484\AppData\Local\CrashDumps`、`DumpType=2`、`DumpCount=10`）。注意：这次能拿到 `29864.dmp` 只是因为当时是默认配置；WER 的 `Temp` 里两个 `tmp.dmp` 已被清理，说明默认路径不可靠。

**6. 二分 native addon**（唯一能真正抓到 B 类的办法，按嫌疑排序）

| 顺序 | 目标 | 怎么切 | 为什么 |
|---|---|---|---|
| 1 | ~~`koffi`（`@deepseek-ai/dsh-win32-process`）~~ **本法已作废，见 2026-12-09 追加** | 不要改名 `.bak`：6 个核心包懒加载 koffi，禁掉会让 spawn / 文件原子替换 / 沙箱 ACL / console ctrl handler 全失效。改为**换版本**（3.1.1 → ≥3.1.2，建议 3.4.1），见 [koffi 报告 §5.1](dsh-crash-koffi-rootcause.md) | 唯一导入 `napi_create_threadsafe_function` + `napi_call_threadsafe_function` 的模块；缺陷已定位到 `type.cc:166-173` 未检查的 `napi_unwrap` |
| 2 | `beacon_napi.node`（腾讯 Marvis） | 在插件层断：让 `cloud-beacon.js` 的 `findBeaconAddon()` 返回 `null`，或置环境变量短路（该文件本就有"找不到就降级"分支）。**`client_extension_v2.dll`/`qimei.dll` 会连带加载，要一起断干净** | 进程内最大黑盒；跨应用从 Program Files 加载 |
| 3 | `win32-x64-msvc-napi-v9.node` | 无需切 | 纯 `process.binding` 名字解析垫片，无 JIT、无线程、无回调 |

**7. 每轮只看 5 个字段**（新 dump）

| 判据 | 含义 |
|---|---|
| 栈上是否出现 `koffi.node` / `beacon_napi.node` 帧 | **出现即定案**（≥95%） |
| `Rip == Rcx` 且低位为 1，`R14` 4 GiB 对齐 | 同一机制复发（tagged 指针当代码） |
| `Rip` 的 cage 高位是否**逐次漂移**（`0x3562` vs 别的） | 漂移 = 随机堆破坏（污染型）；固定 = 确定性跳转表错（直接型） |
| 含 RIP 的 region 的 `Type/Protection/Size` | `MEM_PRIVATE` 增长型 = NT 堆；64 KiB `MEM_MAPPED` = libffi/koffi thunk |
| `[Rsp]` 是否 `== Rip` | 是 → `jmp`；否 → `call`，两者指向不同的代码路径 |

**8. 给 host 更多堆**：崩溃前 host 常驻 WS 600 MB / Private 626 MB。32 核 / 16 GB 机器上把 `--max-old-space-size` 抬到 4096 无害，可排除"接近上限触发 V8 尺寸校验"这条支线（对应 #6 的 `invalid size error -95`）。

**9. 版本面**：当前 exe 0.2.0.5 + `dsh-desktop` 0.2.2-rc.5；`app-update.yml` 指向 `https://download.deepseek.com/dsh-desk/feeds/win-x64/`（channel=stable）。`gui-rollback.log` 里还有一条 `Update for version 0.2.3-alpha.2 is not available (latest version: 0.2.2-rc.5, downgrade is disallowed)` —— 当前在 rc 通道。建议升正式版或回退做对照。

---

## 八、结论

- **A 类（3/6 次，含昨天 2 次、今天 1 次）：`4294930435` = `0xFFFF7003` = crashpad 的 `kTerminationCodeStartHandlerNotCalled`。** 根因**不是**「安装包缺 handler」（Electron 官方包 9 个版本全都不含，44 版用 exe 自身充当 handler），而是 **DSH 从未调用 `crashReporter.start()`**（asar 0 命中 + `RuntimeExceptionHelperModules` 键不存在 + 无 `Crashpad` 目录，三条独立佐证）。客户端状态恒为 `-1` → 任何请求转储的动作都走到 `TerminateProcess(GetCurrentProcess(), 0xFFFF7003)`（exe `rva 0x7531aa0` 已逐条反汇编证实，前置日志 `crashpad_client_win.cc:867] not connected` 与 `debug.log` 15 行完全吻合）。**这不是崩溃码。**
- **修法已验证**：主进程补一行 `crashReporter.start()`，子进程的 `0xFFFF7003` 即变为真实崩溃码 `0xC0000005`，`not connected` 消失，dump 成功落盘（0→1）。GUI 主进程同样从 `0xFFFF7003` 变 `0xC0000005` 并产出 dmp。
- **B 类（1 次，12-03 22:24:59）：真正的 `0xC0000005` 取指违规。** 主镜像内一条 `jmp rcx` 跳进 V8 指针压缩 cage（`R14=0x35600000000`，4 GiB 对齐）里的 tagged 堆对象（8/8 低位为 1），目标页是数据页。栈上 29 个返回地址全在主镜像、零 addon 帧 → 更像"别处写坏了 V8 侧指针，worker 线程照常跳"。嫌疑：`koffi.node`（唯一具备跨线程回调 V8 能力）> `beacon_napi.node` > V8 自身。**无符号级归因。**
- **C 类（2 次）：renderer 被终止，结构上不可能有栈**（`render-process-gone` 只给 `reason`，crashpad 又连不上）。系统日志无任何 GPU TDR 事件，已排除显卡驱动复位。
- **D 类（1 次）：V8 `invalid size error -95`** → Node 想写 dump → 未连接 → 落到 A 类哨兵终止。**所以 #6 是"真错 + A 类封口"的复合体。**
- **pyghidra 的 9 轮重试风暴是独立缺陷**，不导致退出，但用 60+ KB stderr 把 64 KiB 环窗灌满，**遮住了真错误**。已修复并端到端验证。
- **"没有崩溃日志"的完整答案**：① 从未调 `crashReporter.start()`，所以一份 dump 都没有；② DSH 不写持续日志（`~\.dsh\logs` 最新只到 12-02，且全是启动 banner）；③ stderr 只留尾部 64 KiB，真错误在头部就被丢掉；④ 退出码不映射，`4294930435` 原样输出。
- **A/B/C 类都是 native 层，JS 层只能取证不能阻止**：`C:\Users\20484\AppData\Local\DeepSeek Harness\crash-guard.log` 194 行里真 `UNCAUGHT`/`UNHANDLED` 块为 **0**，只有两次 `PROCESS EXIT code=0` —— 12 次退出全部是 native 硬杀，guard 一次都没拦到。JS 路径的兜底（`plugins/dsh-host-crash-guard`）仍然有价值（它把上游「记一行然后 `exit(1)`」改为接管 + 落盘 + 记账），但**不解决本报告的主问题**。

### 已定位并修复的确定性根因（2026-12-06 新增）

`crash-2026-12-05T17-56-29-886Z-host.log`（本地 12-06 01:56:29，`exit=134`）是唯一一份带 V8 `FATAL ERROR` 的记录，它的帧表直接指到了 `C:\Users\20484\Documents\Default Project\v3\out\plugin\index.js`：

```
FATAL ERROR: Isolate::PushStackTraceAndDie invalid string dispatch

[1]: /* anonymous */ [index.js:~1520]  path = String[80] "logs/jadx-full/sources/kotlinx/.../ConflatedBufferedChannel.java"
     source: function (prefix) => path === prefix || path.startsWith(`${prefix}/`)
[2]: some   this = JSArray[17090]
[3]: /* anonymous */ [index.js:~1521]  path = String[98] "logs/jadx-full/sources/.../ChannelLimitedFlowMerge$collectTo$2$1.java"
[4]: filter this = JSArray[17123]
[5]: buildCoverage [index.js:1521]
     var excluded = JSArray[17090]
     var under    = JSFunction under
[6]: execute [index.js:~3255]  var target = String[44] "C:\Users\20484\Documents\Default Project\ops"
```

`buildCoverage` 的成员判定是 O(N×M) 且**每次比较分配一个模板字符串**：

```js
const under = (path) => excluded.some((prefix) => path === prefix || path.startsWith(`${prefix}/`))
const reviewable = files.filter((path) => !under(path))
```

崩溃现场的规模来自两份真实数组：`filter` 的 `this` = `JSArray[17123]`（`digestPaths`）、`some` 的 `this` = `JSArray[17090]`（`excluded`）。**2.93 亿次比较 / 2.93 亿个临时字符串**，本机实测旧实现耗时 **22.9 秒**，随后 V8 isolate 在字符串分配上 fatal → `abort()` → `exit=134`。

**两个数字都与磁盘实证吻合**：`ops/` 实际 17,370 个文件（扣除 247 个符号链接 ≈ 17,123）；其中 `ops/logs/jadx-full/` 贡献 15,520 个 `.java` 加大量目录，正好构成 17,090 条盲点。触发者是 `12-06 01:56` 那次 `audit_spawn(target='…\ops')` —— 审计目标目录里藏着一棵 jadx 反编译产物树。

**这一条是本次唯一一个既定位到代码行、又能彻底消除的崩溃源**（其余 A/B/C 类都停在"native 层某处"）。

**修复**（`v3/out/plugin/index.js:1520`，已改并验证）：

```js
const excludedExact = new Set(excluded)
const under = (path) => {
  if (excludedExact.has(path)) return true
  for (let i = path.indexOf('/'); i >= 0; i = path.indexOf('/', i + 1)) {
    if (excludedExact.has(path.slice(0, i))) return true
  }
  return false
}
```

判定依据：前缀 P 覆盖路径 X ⟺ `X === P` 或 `X` 以 `P/` 开头；后者等价于"X 在 |P| 处有分隔符且之前文本等于 P"，所以候选只有 X 本身和它在每个分隔符处的前缀切片 —— 至多 `depth` 个，全程无临时字符串分配。

> 尝试过但**错误**的方案：把前缀排序后二分找"最大的 ≤ path 的前缀"。反例：`excluded = ['a','a/b','a/b/c']` 查 `'a/x'`，最大的 ≤ 是 `'a/b/c'`（不是祖先），真正的祖先 `'a'` 被跳过 → 判定 false，而正确答案是 true。等价性测试抓到了这个错误（42 次定向判定中 2 次不一致、40,000 次模糊中 38 次不一致）。

**验证矩阵**（全部通过）：

| 项目 | 结果 |
|---|---|
| `node --check` | 通过 |
| 定向等价用例 50 条（嵌套前缀 / 重复项 / 尾部斜杠 / 空串前缀 / 空列表 / 前缀非祖先 / 大小写 / 连续斜杠 / 中间跳级 / 长前缀链） | 差异 **0** |
| 随机模糊 5,000 组 × 25 路径 = 125,000 次判定 | 差异 **0** |
| 真实项目路径 17,316 条 | 差异 **0** |
| 崩溃规模端到端（17,123 × 17,090，跑真实 `buildCoverage`） | 旧 **22,979 ms** → 新 **21 ms**（其中 `under` 本身 2 ms），输出一致 |
| 更坏形态（512,896 × 17,090，6 层路径） | 旧 >13 分钟未完成（已终止） → 新 **152 ms** |

**回滚**：改动前的原文件在 `.tmp/cold-audit-fix/index.js.orig`（sha256 `d3d40dda…`，193,522 B）；改后 sha256 `3d1faf1d…`，195,275 B。`v3/out/plugin/index.js` 未纳入 git，diff 只有 `@@ -1517,7 +1517,36 @@` 一个 hunk。

**可复跑的验证证据**在 `.tmp/cold-audit-fix/evidence/`：
- `equiv2.mjs` — 50 条定向用例 + 125,000 次随机模糊的等价性判定（会打印每类差异）
- `real_scale.mjs` — 崩溃现场真实规模（17,123 × 17,090）新旧实现耗时与输出对比
- `e2e2.mjs` + `slice2.mjs` — 从当前 `v3/out/plugin/index.js` 抽出真实 `buildCoverage` 及其依赖，端到端跑一次（不依赖 DSH 运行时）

---

## 八·五、重启后的两次崩溃：补丁生效，但暴露两个新类别（2026-12-07 新增）

### 先确认：asar 补丁有效，且未损坏归档

用户重启后（宿主 12-07 16:13:56 启动，pid 33932/4840/18356/24312/30032/13988），首次拿到真实 dump，`not connected` 也不再出现。

**补丁完整性 A/B 验证**（`app.asar` 新 vs `.tmp/asar-backup/app.asar.orig`）：

| 项 | 原始 | 补丁后 | 判定 |
|---|---|---|---|
| 文件字节 | 209,083,007 | 209,931,914 | +848,907（= 注入代码长度） |
| header pickle | 5,671,400 | 5,671,400 | **完全不变** |
| header JSON 长度 | 5,671,389 | 5,671,389 | **完全不变** |
| 数据区起点 | 5,671,408 | 5,671,408 | **完全不变** |
| 文件条目总数 | 21,722 | 21,722 | **一致（仅 0 差异）** |

字节级 diff 只有 **13 个区段**，全部落在 `main.js` 条目的 `size`/`offset`/`integrity.hash`/`integrity.blocks` 字段上；数据区前 5,663,453 字节逐字节相同；尾部追加 848,907 B（`crashReporter.start()` 注入块 + 原 `main.js`）。

> **我自己犯过的一次判读错误，记录在此以防重犯**：首轮比对时我用了一个带 `return` 的递归统计函数，`return` 提前终止了 `for` 循环所在的层，导致输出“少了 1,637 个文件条目、数据少 266 MB”。改用 `flatten()` 全量展开后差异为 **0**。教训：**统计递归目录树时，`return` 必须只跳出当前节点，不能跳出整个遍历**。

### 崩溃 A：renderer 进程（12-07 14:48:31，有 dump）

```
logs/crash-2026-12-07T06-48-31-695Z-renderer.log
source: renderer   electron 44.7.0   node 24.21.0   shell pid 4044
Error: Desktop renderer exited: crashed
    at WebContents.<anonymous> (app.asar/lib/main.js:21521:107)
```

`Crashpad/reports/2db69e9b-dc6c-4ace-bb19-d14064793cfa.dmp`（1,601,504 B，12-07 14:48:30，与日志同秒）解析结果：

| 字段 | 值 |
|---|---|
| `ExceptionCode` | **`0x80000003`** = `BREAKPOINT`（不是访问违例） |
| `ExceptionAddress` | `0x00007ff782e9a46e`，落在 `DeepSeek Harness.exe` 内 `+0x1d5a46e` |
| 崩溃指令字节 | `cc 0f 0b` = **`int3; ud2`** = Chromium 的 `IMMEDIATE_CRASH()` |
| 崩溃线程 | tid 11532，线程名 **`CrRendererMain`** |
| 崩溃点所属函数 | `.pdata` → 函数基址 `+0x1d5a220`，函数大小 1,485 B，偏移 `+0x24e` |
| 模块数 | 29 |
| 线程数 | 42（含 `Compositor`/`ThreadPoolForegroundWorker`×3/`PerfettoTrace`/`Chrome_ChildIOThread`） |
| 提交内存 | **953 MB**（`MemoryInfoList` 4210 条：PRIVATE 477 MB + 共享 275 MB + IMAGE 201 MB） |
| 系统提交水位 | 19,137 / 65,079 MB = **29.4 %**（16 GB 物理，余 7,343 MB） |

**这是 Chromium 的 `CHECK()`/`DCHECK()` 失败路径**——不是内存耗尽、不是 UAF 的 AV，而是**主动 trap**。但函数无符号表（目录内无 `.pdb`/`.map`），`RIP` 相对引用扫描在该函数内 0 命中（该函数全部是寄存器/栈间接寻址），且字符串引用需要重定位信息才能解，故**无法定到具体 CHECK 语句**。

**崩溃前插件操作时间线**（取自日志内嵌的 `recent plugin operations`，100 条记录）：
```
06:45:57 remove dsh-context
06:46:06 remove dsh-free-search
06:46:14 install→remove dsh-mnemon（同一毫秒 14.654→14.663，install+remove 交替）
06:46:23 remove dsh-mobile
06:46:34 remove dsh-mole
06:47:09 remove dsh-mole          ← 最后一次操作
06:48:31 renderer crashed         ← 82 秒后
```
`journal = {dropped:0, failed:0, repairedSegments:0, queuedBytes:0, disabled:false}`，`bytesRead=36,517 truncated=true`。**卸载/重装插件的密集操作与崩溃在时间上相邻，但 82 秒间隔内无其他记录，不能据此判定因果**——需要 dump 里有插件相关帧才能成立，而本次帧表全是 Chromium 原生函数。

### 崩溃 B：host 子进程（12-07 16:04:27，无 dump）

```
logs/crash-2026-12-07T08-04-27-106Z-host.log
Error: dsh desktop host exited with 3758096392: /localhost:9876: Connection refused: getsockopt
```

**退出码 `3758096392` = `0xE0000008`**。在 exe 里检验该家族：

| 常量 | 出现次数 |
|---|---|
| `0xE0000000` (RESULT_CODE+0) | 37,577 |
| `0xE0000008` (RESULT_CODE+8) | 20 |
| `0xE0000001..0xE0000010` | 4–218 各若干 |

→ 这是 **Chromium `content::ResultCode` 家族**（基址 `0xE0000000`，逐项 +N），不是本应用自定义的哨兵码。对照：`0xFFFF7001`（6 处）、`0xFFFF7003`（4 处）在 exe 里也能找到，属于 Electron 自身的哨兵常量。

**关键：host 子进程是被 `child.stderr?.pipe(this.out)` 直通到主进程日志的**，因此 crash log 里的 `SseClient` 洪泛**不是崩溃原因，而是被倒灌进来的另一个进程的输出**：

```
app.asar @0x5c4d56a / @0x5d71328:
  stdio: ['ignore','pipe','pipe','ipc']
  child.stdout?.pipe(this.out)
  child.stderr?.pipe(this.out)      ← 子进程 stderr 直通宿主日志
```

**洪泛的真实来源已实证确认** —— `burp` MCP server（`registry.json` 里 `enabled:true`，`transport:stdio`）：

```
C:/Users/20484/tools/jdk-21.0.12.1+1/bin/java.exe -jar C:/Users/20484/tools/burp-mcp-server/libs/mcp-proxy-all.jar
```

它的 `mcp-proxy-all.jar`（14,817,542 B / 8,578 条目）里含 `net/portswigger/SseClient.class` 等 14 个类。**我手工启动该 jar 一次，9 秒内完整复现了同样的三行输出**：

```
INFO Main - Starting Burp MCP proxy with SSE URL: http://localhost:9876
INFO Protocol - Starting transport
ERROR SseClient - Failed to connect to SSE server at http://localhost:9876: Connection refused: getsockopt
```

Burp Suite 未运行时，9876 无监听，`SseClient` 每 3 秒重连一次并打一条 ERROR：`15:51:25 → 16:04:25` 共 **260 条**，正好覆盖 12.9 分钟。9 份 crash 日志里 8 份含此洪泛（仅 14:48 renderer 那份 0 条，因为 renderer 不跑 MCP 子进程）。

**但 260 条日志（约 30 KB）不足以压垮进程，且系统提交水位仅 29.4 %** —— 所以 `0xE0000008` 的成因**未定**。这条日志只能说明：host 子进程以 Chromium 结果码退出，且退出前 Burp proxy 在向它的 stderr 刷屏。**Burp 需要被关掉，但它是噪音来源，不是已证实的崩溃原因。**

### 这两次与 `buildCoverage` 无关

`buildCoverage` 的 `exit=134` 特征是 V8 `PushStackTraceAndDie` fatal + `exit 134`；本次是 `0x80000003`（renderer，主动 trap）和 `0xE0000008`（host，Chromium 结果码）。**三个不同的终止路径**，修复仍只覆盖第一条。

### 本轮新增的可操作结论

1. **asar 补丁保留**——它工作正常，是唯一能拿到 dump 的途径，且不损坏归档。
2. **`Crashpad/reports/` 里现在有 1 份 dump，这是历史第一份可解析的**。
3. **关掉 `burp` MCP server**（或先启动 Burp Suite 再启动 DSH）能消除 260 条/12.9 分钟的 stderr 洪泛；`~/.dsh/overall-mcp/registry.json` 里把 burp 的 `enabled` 改 `false` 即可。**这是降噪，不是修崩溃**。
4. **renderer 的 `0x80000003` 需要符号才能继续**——本机无 PDB；若后续要查，只能向 Electron 官方 symbol server 取 `DeepSeek Harness.exe` 对应 build 的 PDB（版本 44.7.0 / Electron 44.7.0）。
5. **下一份 dump 若仍出现 `int3;ud2` 且线程名是 `CrRendererMain`**，应优先怀疑渲染进程而非 node 侧——与 `buildCoverage` 完全是两条线。

---

## 九、本次未能确证的（不要当结论用）

1. **#1 / #5 是谁请求了 dump**：#6 有 V8 fatal 清楚地在前面，但 #1 / #5 没有任何 V8 错误却同样被哨兵终止。触发点可能在关闭收尾、另一线程 abort、或 IPC 断开清理里，**未能定死**。
2. **B 类的具体函数**：minidump `FunctionTable` 流布局未完全解对（header=24/desc=32/nativeDesc=136/entry=12，descriptors 81 但 computed 14608 ≠ stream 15252），本机无 symbol server → **无符号级归因**。唯一线索是 `Rbx=main+0x2c5d8a0`（合法函数序言）与两个含 `jmp rcx` 的候选函数（`main+0x2ef5c00`、`main+0x259e730`）。
3. ~~**`crashpad_handler.exe` 的缺失是打包遗漏还是有意剥离**~~ —— **已解决**：Electron 官方 9 个版本全都不含该文件，44 版用 exe 自身充当 handler。这不是缺陷，原疑问作废。
8. ~~**`crashpad_handler.exe` 该从哪取**~~ —— **已解决**：不需要取。正确修法是不碰 handler，改调 `crashReporter.start()`（见七节第 1 条，已 A/B 验证）。
4. **`--disable-breakpad` / `--enable-crashpad` 在真实 GUI 主进程下能否绕开哨兵**：在 `ELECTRON_RUN_AS_NODE` 下这些开关被 node 参数解析器拒绝（`bad option`，`rc=9`）。**注意 `rc=9` 是 bad-option 码，不是抑制成功** —— 我却一度按 `rc=9` + `not connected` 消失误判为「抑制生效」，实际是进程根本没跑到崩溃点。GUI 主进程下未测，但**已无意义**：正确修法是 `start()`（已验证），不是找开关。
11. **`process._linkedBinding('electron_browser_crash_reporter')` 在 node 模式的能力边界**：8 个位置参数（`productName, companyName, submitURL, uploadToServer, ignoreSystemCrashHandler, rateLimit, globalExtra, compress`）可调用、不报错，但 `getParameters()` 恒 `{}`、不派生 handler、不建 `Crashpad` 目录。**为何 browser 层实现依赖 GUI `app` 上下文，未深入**（源码不在本机）。
12. **上游 #13707 的「缺 `chrome_crashpad_handler.exe`」结论**：与本报告第 1 条（官方包 9 版全无该文件）矛盾。它同样没调 `start()`，因此观察到的是同一个真因的旁证。**该 discussion 有 0 条回复，未被官方确认**，不宜当作定论引用。
4. **`--disable-breakpad` / `--enable-crashpad` 在真实 GUI 主进程下能否绕开哨兵**：已实测这两个开关在 Node 模式下被当成位置参数（`exit=9`），**但 GUI 主进程下未测**（需要可控的 dump 触发点）。所以我在处置方案里把它们列为"别试"，而不是"有效"。
5. **#1 / #5 的 dump 请求来自哪里**：host 自身 JS 里 `crash`/`dump`/`writeHeapSnapshot` 全 0 命中，两处 `process.exit` 都不碰 crashpad；哨兵的调用者 `rva 0x7087760` 在整个镜像里**没有任何 8 字节绝对指针引用**，只有一处 `lea` 注册跳板 `0x33a3140`。指向"上游 CRT/编译器静态注册（at_quick_exit）"，但**未能定死具体注册点**。
6. **22:24:59 那次执行的具体任务**：会话文件是多帧自定义容器，裸 zstd 解不开，未取到当时 turn 正文。
7. `marvis\cloud-pace.json` 的 `lastSentAt=1796324480977`（= 12-04 03:01:20）是**当前活着在发**，与 22:24 崩溃无关；上一版"距崩溃 1 分钟"的推断作废。
8. **`crashpad_handler.exe` 该从哪取**：本机没有第二份 Electron 44.7.0 可对照，`raw.githubusercontent.com` / `cdn.jsdelivr.net` TLS 不通，**未实际取到并验证补入后是否生效**。
9. **那 3 次 `0xFFFF7003` 的触发源**：哨兵前一行是连续成功的 `model listing ... loaded 2 model(s)`（三份日志分别 14 / 24 / 14 行，`failed` 计数全为 0），末尾紧接 `[MCP-DrawIO] Shutting down: stdin ended`。也就是说**退出发生在正常关闭流程里**，但触发 dump 的那次调用点仍未定位（见第 5 条）。本插件的保活**不能**覆盖这 3 次。
10. **插件在真实宿主里的生效验证**：v1.1.0 已装入 profile（`link:` 生效、`version: 1.1.0`），但**当前宿主进程 pid 15048 是 02:13 启动的、加载的仍是 v1.0.0**（`crash-guard.log` 只有一行 `guard1.0.0 armed`）。**需要重启 DSH 才会加载新版本**，届时日志应出现 `detached builtin unhandledRejection listener` 一行才算真正生效。

---

## 附：本次使用的取证脚本（`.tmp\dsh-crash\`）

| 脚本 | 作用 |
|---|---|
| `verify_registry_fix.py` | 按 registry.json 真实拉起 MCP 并完成 `initialize` 握手，A/B 验证 pyghidra 修复 |
| `decode7003.py` / `resolve_iat.py` / `decode_sequence.py` | 在 246 MB exe 中二分定位 `0xFFFF7003` 立即数、手写 IAT 解析、线性反汇编出 `GetCurrentProcess→TerminateProcess` 序列 |
| `find_caller2.py` / `disasm_terminate.py` | `.pdata` 465,747 条 `RUNTIME_FUNCTION` 归属查询、全镜像扫调用点（唯一 1 处）、capstone 反汇编 wrapper 与 envelope |
| `identify_fatal.py` / `crashpad_probe.py` | 读出该路径的两个字符串字面量（`crashpad_client_win.cc` + `not connected`）与 `.rdata` 字符串簇 |
| `ctxverify.py` / `final_mech.py` / `hunt_jmp.py` / `find_jmp_rcx.py` | minidump：Exception/MemoryList/CONTEXT 解析、cage 判定、栈 qword 归属、`jmp rcx` 候选定位 |
| `stackscan2.py` / `modnode.py` / `addon_imports.py` / `addon_delay.py` | 30 线程 RIP、91 模块清单（3 个 `.node`）、三个 addon 的静态导入与 delay-load 威胁分类 |
| `asar_reader.py` / `asar_index.json` / `host_spawn*.py` | asar 索引（21,722 文件）、`lib/main.js` 抽取（828,725 chars）、`slice(-65536)` 与 `String(code)` 定位 |
| `switches.py` / `handler_str.py` / `wide_check.py` | exe 内 crashpad 开关与环境变量清点；handler 名的 ASCII/UTF-16LE 双编码比对（ASCII 0 命中、UTF-16LE @0xd6679a0）、Chrome/152.0.7977.130 + Electron/44.7.0 版本串提取 |
| `scan_crashreporter.py` | asar 内 `crashReporter` / `crashpad` / `enable-crashpad` / `breakpad` 全 0 命中 |
| `pick_handler.py` / `find_electron.py` / `ver_match.py` | 全盘 20 个 `crashpad_handler.exe` 的宿主应用识别、本机 Electron 版本清点（命中 0）、FileVersion 读取 |
| ~~`hkcu.ps1`~~ | ~~HKCU LocalDumps 全 dump 配置（无管理员，已生效）~~ **已作废：HKCU 路径 WER 不读，实测无效，键已删除** |

### 2026-12-06 新增的对照实验（决定性）

| 脚本 / 探针 | 作用 |
|---|---|
| `zip_probe.py` | HTTP Range 读 ZIP 中央目录，判断某 Electron 版本是否带 `crashpad_handler.exe`。9 个版本横扫，**全部 NO** |
| `node_vs_electron.py` | 同一段 `process.crash()` 在普通 `node.exe` v24.18.0（`rc=1`）与 Electron node 模式（`rc=0xFFFF7003`）上的对照 |
| `exception_stream.py` | 读 minidump ExceptionStream（**header 的 `NumberOfStreams` 在 +8、`StreamDirectoryRva` 在 +12；ThreadContext 在 +160**） |
| `context_fixed.py` | 正确 AMD64 CONTEXT 偏移（`Rip`=0xF8、`Rsp`=0x98、`Rax`=0x78、`Rbx`=0x90、`R14`=0xE8）取全部寄存器 |
| `frame_module.py` | dump 的 ModuleList（**stream 4**，模块 `name_rva` 在 +20）求 RIP 归属 |
| `site_strings.py` / `two_sites.py` | 解两个 `TerminateProcess` 站点引用的字符串；`.pdata` 二分 + capstone 反汇编 |
| `termination_codes.py` | 枚举 exe 全部 `0xFFFF70xx` 立即数 → **仅 2 处**（`0x07530b61`=0xffff7001、`0x0753111e`=0xffff7003） |
| `pin_site.py` / `capstone_frames.py` / `pin_terminate.py` / `who_terminates.py` | 帧归属、真实 call 站点、函数内间接转移、IAT 反查 |
| `dump_modules.py` / `dump_matrix.py` | dump 内模块矩阵（beacon / qimei / cliext / koffi / office） |

### 探针工程（`C:\Users\20484\AppData\Local\Temp\dsh-cp\`）

| 目录 | 内容 |
|---|---|
| `x\` | Electron 44.7.0 完整解压（`electron.exe --version` = `v44.7.0`），可独立做 GUI / node 双模式实验 |
| `probe\` | GUI 模式最小 app（验证 `start()` 派生 handler） |
| `fixc\` | **决定性 A/B**：主进程不调 / 调 `start()` 再 spawn node 子进程，对比退出码与 dump 数 |
| `wtest\`、`n\`、`f\`、`s\`、`q\`、`node\`、`v8\` | WER 取证、binding 探测、单次自杀复现、抑制尝试、Bugly 加载时序、真实 AV / OOM / abort 分类 |

> **实验纪律（重要）**：这台机器上跑任何崩溃实验前**必须先抑制 WER UI**，否则会弹出 `electron has stopped working` / `Error launching CrashSender.exe` 打断用户（本会话已发生一次）。实验结束后必须按**可执行文件路径**核对并清理残留进程（`Get-CimInstance Win32_Process` + `ExecutablePath.StartsWith`），**绝不能按进程名 `crashpad_handler` 批量杀** —— 那 3 个是 MuMu 模拟器的（父进程 `MuMuRemoteService` / `MuMuRemoteBackend` / `MumuRemoteHealthd`）。

### 插件侧（`plugins\dsh-host-crash-guard\`）

| 文件 | 作用 |
|---|---|
| `index.js` | 插件实现：精准摘除上游 fail-loud 监听 + 保活 + 独立落盘 + exit 记账 |
| `build-real-failloud.mjs` | 从 `@deepseek-ai/dsh-app-boot/lib/index.js` 按大括号配平**逐字切出**真正的 `installFailLoud`（含其依赖的 `assembledActivationRejections` / `retain` / `release`）到 `.real-failloud.mjs` |
| `verify-real-failloud.mjs` | 用上面切出的**上游真代码**做对照：只有上游 → `exit 1`；加上插件 → 存活且 cleanup 后原样装回 |
| `smoke.mjs` | 25 项：接管 / cleanup / exit 码记录 |
| `smoke-neutralize.mjs` | 摘与不摘的 A/B（语义复刻版） |
| `smoke-foreign.mjs` | 回归保护：外来监听必须保留、假冒上游必须摘掉 |
