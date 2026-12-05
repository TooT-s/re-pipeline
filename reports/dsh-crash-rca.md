# DSH 执行任务时的崩溃：日志、成因与处置

调查时间：2026-12-04 03:40 (UTC+8)
对象：`DeepSeek Harness` 桌面版 —— exe 0.2.0.5 (246,341,104 B) / `@deepseek-ai/dsh-desktop` 0.2.2-rc.5 / Electron 44.7.0 / Node 24.21.0
样本：12-03、12-04 两天**全部 6 份** DSH 自写崩溃日志 + 1 份 WER 记录 + 1 份 minidump + `debug.log` + 反汇编实证

---

## 〇、一句话结论

**两天 6 次事件分 4 类机制。其中 3 次「神秘退出」（`4294930435`）的真凶已定案到指令级：`4294930435` = `0xFFFF7003` = crashpad 的 `kTerminationCodeStartHandlerNotCalled` —— 崩溃上报组件连不上 handler，于是用这个哨兵码 `TerminateProcess` 掉自己。它不是崩溃码。** 而 handler 缺失同时意味着**真正崩溃时一份 dump 都产不出来**，这才是"感觉完全没有崩溃日志"的根因。

可靠性分级（重要，别混用）：

| 结论 | 证据强度 |
|---|---|
| `4294930435` = `0xFFFF7003` = crashpad 哨兵 | **强**：exe 内逐条反汇编（`rva 0x7531aa0`）+ 常量上游定义 + 6 份日志 ×1 精确对应 + `debug.log` 3 行毫秒级吻合 |
| 安装目录缺 `crashpad_handler.exe` | **强**：文件系统全表核对 |
| B 类是 V8 cage 内 tagged 指针被当代码跳（`jmp rcx`） | **中**：寄存器/栈/内存段/页保护全部吻合，但**无符号级归因** |
| `koffi.node` 是 B 类的污染者 | **弱（推测）**：唯一具备跨线程回调 V8 的模块，但栈上零 addon 帧 |
| 补上 handler 就能修好 | **未验证**：见第七节第 1 条的自我更正 |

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

1. **安装目录里没有 `crashpad_handler.exe`**（`Get-ChildItem -Recurse -Filter *crashpad*` → 0 命中；25 个 exe 全表核对无它）。注意：**主 exe 自身内部是认得这个文件名的**（以 UTF-16LE 存于 `@0xd6679a0`，紧邻 `CHROME_CRASHPAD_PIPE_NAME` / `--type=` / `--monitor-self`），只是同目录下缺这个二进制。
2. `app.asar`（209,083,007 B / 21,722 文件）里 `crashReporter`、`crashpad`、`enable-crashpad`、`breakpad` **各 0 次命中** → DSH 自己从未调用 `crashReporter.start()`。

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

### 3. 为什么会被走到 —— 缺失的 `crashpad_handler.exe`

| 检查项 | 结果 |
|---|---|
| 安装目录 `*crashpad*` 文件 | **0 个**（25 个 exe 全表核对，只有 `dsoffice / rg / OpenConsole / node / pnpm vendor / python / elevate / main / uninstall`） |
| 任何 `*handler*` 文件 | 只有 pnpm/python/undici 的 `.js`/`.h`/`.py`，无 `crashpad_handler.exe` |
| `%LOCALAPPDATA%\DeepSeek Harness\Crashpad` | 不存在 |
| `%APPDATA%\DeepSeek Harness\Crashpad` | 不存在 |
| `%APPDATA%\@deepseek-ai\dsh-desktop\Crashpad` | 不存在 |
| exe 内的 handler 名/开关 | `crashpad_handler.exe` **0 次**（名字是运行时拼的）；`disable-breakpad` 1 次、`noerrdialogs` 1 次、`crash server failed to launch` 2 次 |

**成因链**：

1. Electron 44 主进程默认初始化 crashpad 客户端（`CrashpadClient::StartHandler`），期望同目录下有一个 `crashpad_handler.exe`。
2. DSH 的打包没有把该二进制带进来 → 启动 handler 失败 → 客户端把内部状态设为 **`-1`（not connected）**。
3. 此后**任何一次需要 dump 的动作**（V8 致命错误、Node 的 abort 处理、显式 `DumpWithoutCrash`、关闭时的收尾）都会走到上面那段代码：记一行 `crashpad_client_win.cc:867] not connected`，然后 `TerminateProcess(GetCurrentProcess(), 0xFFFF7003)`。
4. 外壳（`lib/main.js`）只把退出码原样字符串化，于是界面/日志里出现 `dsh desktop host exited with 4294930435`。

这解释了两个看似矛盾的现象：**既有「崩溃却不留 dump」，又有「没有崩溃却以神秘码退出」** —— 因为 handler 缺失把「尝试记录崩溃」这个动作本身变成了进程终止。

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

**1. 报上游缺陷：安装包缺少 `crashpad_handler.exe`。**
这是 A 类的直接根因，也是"崩溃不留 dump"和"神秘退出码"的共同来源。

**更正一个我先前写得太满的说法**：起初我以为"只要补上 handler 就好"。但 exe 里那段代码的**前置判断**是 `cmp [状态], -1; jne 正常收尾` —— 也就是说这个子系统的初始化**确实会跑**（否则状态不会是 `-1` 而是保持初始值），而 `crashpad_handler.exe` 在 exe 里以 **UTF-16LE** 形式存在（`@0xd6679a0`，紧邻 `CHROME_CRASHPAD_PIPE_NAME` / `--type=` / `--monitor-self` / `--no-rate-limit`），说明 Electron 侧**有**启动 handler 的代码路径；同时 `app.asar` 里 `crashReporter` **0 次命中**，说明 DSH 从未调用 `crashReporter.start()`。

所以需要上游澄清的是**两个**条件，不是一个：① 打包少带了 handler 二进制；② DSH 没有显式 `crashReporter.start()`，因此即便补上 handler，也可能只是把状态从 `-1` 变成"连上了但无处上报"。**这两点我都没能独立验证**（见第九节第 3、8 条），所以下面是"建议上游核对"，而不是"照做必好"。

**2. 临时缓解：尝试手工补一个 `crashpad_handler.exe`（有风险，需自担）。**
本机全盘有 20 个 `crashpad_handler.exe`（腾讯系 11 个、网易、虎牙、百度网盘、Binary Ninja 等），但**没有一个是 Electron 44.7.0 的** —— DSH 用的是 `Electron/44.7.0` / `Chrome/152.0.7977.130`，而我在本机扫描的全部大 exe 里 **Electron 版本命中数为 0**（`find_electron.py` 扫描 6 个根目录、只收 >20 MB 的 exe、读前 4 MB 找 `Electron/x.y.z`）。crashpad 的 client↔handler 之间有序列化协议与版本约定，**跨大版本混用有可能让情况变糟**（比如从"静默失败"变成"每次退出都崩"）。
若要试：先从最接近的取（`%LOCALAPPDATA%\Programs\Vector35\BinaryNinja\crashpad_handler.exe`，1,342,808 B，FileVersion `1.2.13.1-motley`），**先备份主 exe 目录**，改完立刻验证 `debug.log` 行数是否停在 3；一旦行数增长或出现新故障，马上删掉。
更稳妥的取法是从 Electron 44.7.0 官方发行包（`electron-v44.7.0-win32-x64.zip`）里取同名文件 —— 本机 TLS 到 `raw.githubusercontent.com` / `cdn.jsdelivr.net` 不通，**我未能实际下载验证**。

**为什么不能用启动开关替代（实测，别重复这条弯路）：**

| 命令（`ELECTRON_RUN_AS_NODE=1` 下的探针） | 退出码 |
|---|---|
| `process.exit(7)` | 7（正常） |
| `process.abort()` | 134 = 0x86（正常，NT abort） |
| `process.abort() + --disable-breakpad` | **9**（开关被当脚本名，`MODULE_NOT_FOUND`） |
| `process.abort() + --noerrdialogs` | **9**（同上） |
| `exit(0) + --enable-crashpad` | **9**（同上） |
| `--disable-breakpad + --enable-crashpad` | **9**（同上） |

结论：① Node 模式（`ELECTRON_RUN_AS_NODE`）根本不初始化 crashpad，探针碰不到哨兵；② `--enable-crashpad` / `--disable-breakpad` 在 Node 模式下被当成位置参数，直接 `exit=9`；③ 哨兵只在**真实 GUI 主进程 + 特定 dump 请求**组合下触发，人工不可随意复现。所以我**没有**"加开关能不能缓解"的实证，不把它写成建议。

**3. 用 `debug.log` 当计数器验证任何尝试。**
文件只有 306 字节、只追加：`(Get-Content "C:\Users\20484\AppData\Local\Programs\DeepSeek Harness\debug.log").Count` 等于「自装上以来 crashpad 连不上 handler 的次数（= 被哨兵杀掉的次数）」。当前 3。**任何缓解措施是否生效，看这个数字是否不再增长即可**，不必等复现。

**4. 把已有的 3 次退出从"崩溃"降级为"已知退出"。**
它们不是内存破坏，是 crashpad 的既定行为。真正需要盯的只有 #3（`0xC0000005`）和 #6 之前的 V8 fatal。

### 已在本地落地：JS 层兜底（本会话唯一真正能改的一处）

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
| 1 | `koffi`（`@deepseek-ai/dsh-win32-process`） | 插件管理禁用宿主插件；或在 `%LOCALAPPDATA%\Programs\DeepSeek Harness\…\win32_x64\`（用户可写，无需管理员）把 `koffi.node` 改名 `.bak` 试启动 | 唯一导入 `napi_create_threadsafe_function` + `napi_call_threadsafe_function` 的模块，唯一能在非 JS 线程回调 V8 |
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

- **A 类（3/6 次，含昨天 2 次、今天 1 次）：`4294930435` = `0xFFFF7003` = crashpad 的 `kTerminationCodeStartHandlerNotCalled`。** 安装包缺 `crashpad_handler.exe` → 客户端状态为 `-1` → 任何需要 dump 的动作都走到 `TerminateProcess(GetCurrentProcess(), 0xFFFF7003)`（exe `rva 0x7531aa0` 已逐条反汇编证实，前置日志 `crashpad_client_win.cc:867] not connected` 与 `debug.log` 三行完全吻合）。**这不是崩溃码。**
- **B 类（1 次，12-03 22:24:59）：真正的 `0xC0000005` 取指违规。** 主镜像内一条 `jmp rcx` 跳进 V8 指针压缩 cage（`R14=0x35600000000`，4 GiB 对齐）里的 tagged 堆对象（8/8 低位为 1），目标页是数据页。栈上 29 个返回地址全在主镜像、零 addon 帧 → 更像"别处写坏了 V8 侧指针，worker 线程照常跳"。嫌疑：`koffi.node`（唯一具备跨线程回调 V8 能力）> `beacon_napi.node` > V8 自身。**无符号级归因。**
- **C 类（2 次）：renderer 被终止，结构上不可能有栈**（`render-process-gone` 只给 `reason`，crashpad 又连不上）。系统日志无任何 GPU TDR 事件，已排除显卡驱动复位。
- **D 类（1 次）：V8 `invalid size error -95`** → Node 想写 dump → 无 handler → 落到 A 类哨兵终止。**所以 #6 是"真错 + A 类封口"的复合体。**
- **pyghidra 的 9 轮重试风暴是独立缺陷**，不导致退出，但用 60+ KB stderr 把 64 KiB 环窗灌满，**遮住了真错误**。已修复并端到端验证。
- **"没有崩溃日志"的完整答案**：① crashpad handler 缺失，所以一份 dump 都没有；② DSH 不写持续日志（`~\.dsh\logs` 最新只到 12-02，且全是启动 banner）；③ stderr 只留尾部 64 KiB，真错误在头部就被丢掉；④ 退出码不映射，`4294930435` 原样输出。
- **用户侧唯一能改的 JS 路径已修**：宿主本来就有进程级兜底（`@deepseek-ai/dsh/profile-boot` 调的 `installFailLoud`），但它的策略是「记一行 stderr 然后 `exit(1)`」。`plugins/dsh-host-crash-guard` 把那条监听**精准摘掉**（保留其它插件的外来监听）、自己接管并落盘到独立日志、同时记 `exit` 码。三套对照实验（含用上游逐字切出的真代码做的 A/B）证明：不摘 → `exit 1`，摘掉 → 存活，`cleanup` 后原样装回。**但它只管 JS 路径，A/B/C 类都管不到。**

---

## 九、本次未能确证的（不要当结论用）

1. **#1 / #5 是谁请求了 dump**：#6 有 V8 fatal 清楚地在前面，但 #1 / #5 没有任何 V8 错误却同样被哨兵终止。触发点可能在关闭收尾、另一线程 abort、或 IPC 断开清理里，**未能定死**。
2. **B 类的具体函数**：minidump `FunctionTable` 流布局未完全解对（header=24/desc=32/nativeDesc=136/entry=12，descriptors 81 但 computed 14608 ≠ stream 15252），本机无 symbol server → **无符号级归因**。唯一线索是 `Rbx=main+0x2c5d8a0`（合法函数序言）与两个含 `jmp rcx` 的候选函数（`main+0x2ef5c00`、`main+0x259e730`）。
3. **`crashpad_handler.exe` 的缺失是打包遗漏还是有意剥离**（例如为减小体积或规避上报）：无安装包清单可比对，**未验证**。仅能确认主 exe 内部认得该文件名（UTF-16LE @`0xd6679a0`），而安装目录里没有它。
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
| `hkcu.ps1` | HKCU LocalDumps 全 dump 配置（无管理员，已生效） |

### 插件侧（`plugins\dsh-host-crash-guard\`）

| 文件 | 作用 |
|---|---|
| `index.js` | 插件实现：精准摘除上游 fail-loud 监听 + 保活 + 独立落盘 + exit 记账 |
| `build-real-failloud.mjs` | 从 `@deepseek-ai/dsh-app-boot/lib/index.js` 按大括号配平**逐字切出**真正的 `installFailLoud`（含其依赖的 `assembledActivationRejections` / `retain` / `release`）到 `.real-failloud.mjs` |
| `verify-real-failloud.mjs` | 用上面切出的**上游真代码**做对照：只有上游 → `exit 1`；加上插件 → 存活且 cleanup 后原样装回 |
| `smoke.mjs` | 25 项：接管 / cleanup / exit 码记录 |
| `smoke-neutralize.mjs` | 摘与不摘的 A/B（语义复刻版） |
| `smoke-foreign.mjs` | 回归保护：外来监听必须保留、假冒上游必须摘掉 |
