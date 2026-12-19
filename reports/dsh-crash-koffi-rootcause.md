# DSH 崩溃：koffi 空指针缺陷的指令级定位与升级依据

调查时间：2026-12-09 18:49–19:35 (UTC+8)
对象：`koffi.node` = `@koromix/koffi-win32-x64@3.1.1`（DSH 内置）
方法：minidump 指令级比对 + 上游 3.1.1/3.4.1 源码对照 + 自建 Win32 调试器跑 A/B 矩阵
配套：`reports/dsh-crash-multisession-rca.md`（日志与进程拓扑）、`reports/dsh-crash-rootcause.md`（根因总账）

---

## 〇、结论（六句话）

1. **崩溃点已经在指令级坐实**：`koffi.node+0x14bb0` = `mov rax, [rax+0x28]`，紧跟一条**返回值被丢弃的
   `napi_unwrap()`**。dump 里 `READ @0x28` 三要素（读 / 0x28 / 该 RVA）与该指令**逐一吻合，无推断跳跃**。
   这是 koffi 自己的缺陷：没有检查 N-API 返回值就解引用。
2. **但「哪次 JS 调用走到了那里」仍未复现**（§4 把 9 条伪造通道全测掉，全被正确拒绝）。
   所以这是**强相关、未闭环**：崩溃点确定，触发路径未确定。
3. **同版本窗口里确实存在原生崩溃**：`3.1.1` 上复现出两条 100% 的 `0xC0000005`，
   在 `3.4.1` 上**全部消失**（整树 A/B）。**但它们都是能力证明、不是本机因果** ——
   对应调用方式（`register` 前不 `load`、`reset` 后用旧 func）**在 DSH 里都走不到**
   （两处 `koffi.register` 之前都有 `koffi.load`；`koffi.reset` 在 asar 里 0 命中）。见 §6.5。
4. **可立即执行的缓解**：把 DSH 内置的 koffi 从 `3.1.1` 换成 `3.4.1`。
   理由是「3.1.1→3.4.1 之间存在多个已修复的原生崩溃类别」+「3.4.1 删掉 `EXTERNAL_TYPES`
   分支、`TypeObject::Finalize` 多了一句 `mut->defn = nullptr`，收窄了 `0x14bb0` 唯一已知的触发通道」。
   **但必须说清楚：这不是修好**（§5.1.1 逐字对比：`type.cc:233` 仍未检查 `napi_unwrap`，
   只是把断言条件放宽到 `napi_cannot_run_js`）—— 升级是**减少暴露窗口**，
   `0x14bb0` 这个缺陷在 3.4.1 里仍然活着，值得单独向上游提 issue。
5. **必须换整个目录树，不能只换 `.node`** —— JS 包装层有 `native.version != version2` 硬校验，
   只换二进制会让 `require("koffi")` 直接抛 `Mismatched native Koffi modules`，DSH 起不来。
   整树替换后实测：DSH 用到的 15 项 koffi API 面 **两版本都 15/15**，ESM/CJS 入口 2/2。
6. **暴露面比想象的大**（2026-12-09 新增）：koffi 不只在 office 路径上 ——
   `dsh-subprocess-local` 每次普通 spawn 前都调 `probeWindowsJob()` →
   `loadWin32ProcessBindings()`（`lib/index.js:1611`、`:713-718`，无环境变量开关）。
   所以任何一次工具调用（bash / 读文件）都可能走进 koffi。

---

## 1. 指令级定位：0x14bb0 到底在做什么

反汇编（`0x180014b60` 起，`sub_1800149A0` 内）：

```asm
0x180014b69  lea  r8, [0x180095050]      ; r8 = &TypeObjectMarker（type tag）
0x180014b70  lea  r9, [rsp+0x70]         ; r9 = &match
0x180014b7b  call 0x180094440            ; napi_check_object_type_tag(env, value, tag, &match)
0x180014b80  cmp  byte [rsp+0x70], 1
0x180014b85  jne  0x180014bb9            ; tag 不匹配 → 正常报错路径（有异常保护）
0x180014b87  mov  qword [rsp+0x70], 0    ; defn = nullptr
0x180014b9b  call 0x180094450            ; napi_unwrap(env, value, &defn)   ← 返回值被丢弃
0x180014ba0  test rbx, rbx
0x180014ba3  je   0x180014bab
0x180014ba5  mov  dword [rbx], 1         ; *out_directions = 1
0x180014bab  mov  rax, qword [rsp+0x70]  ; rax = defn
0x180014bb0  mov  rax, qword [rax+0x28]  ; ← 崩溃指令：defn==NULL 时读 0x28
```

`0x180095050` 处 16 字节实测为 `7443 295b 6749 c41c 17b0 dc97 0ea5 13bb`，
即 `TypeObjectMarker = { 0x1cc449675b294374, 0xbb13a50e97dcb017 }`，与源码常量**逐字节一致**。

对应源码（`koffi-3.1.1/src/koffi/src/type.cc:166-173`）：

```cpp
} else if (kind == napi_object && CheckValueTag(env, value, &TypeObjectMarker)) {
    TypeObject *defn = nullptr;
    NAPI_OK(napi_unwrap(env, value, (void **)&defn));   // ← NAPI_OK 在 release 编译里被整个删掉

    if (out_directions) { *out_directions = 1; }
    return defn->GetType();                             // ← defn == nullptr 则解引用 NULL
}
```

`NAPI_OK` 的定义（`ffi.hh:37`）：

```cpp
#define NAPI_OK(Call) do { napi_status _status = (Call); K_ASSERT(_status == napi_ok); } while (false)
```

而 `K_ASSERT` 在非 `K_DEBUG` 下**整个展开成 `(void)sizeof(Cond)`**（`lib/native/base/base.hh:240-244`）。
官方预编译二进制是 release 构建 ⇒ **这条 unwrap 的返回值在任何情况下都没人看**。

### 1.1 与 dump 的对照

| 来源 | 崩溃模块+偏移 | 访问类型 | 目标地址 |
|---|---|---|---|
| dump `7758b250` | `koffi.node+0x14bb0` | READ | `0x28` |
| 指令 `0x180014bb0` | `mov rax,[rax+0x28]`，rax=NULL | READ | `0x28` |

三要素完全一致。**这条链上没有任何一步是推测。**

### 1.2 编译器自己证明了「没有空值检查」（2026-12-09 20:43 新增）

上一版说 `NAPI_OK` 被编掉、于是 `defn` 保持 NULL —— 这是对的，但当时是
**从源码语义推的**。反汇编这 21 条指令可以直接把「编译器到底生成了什么」读出来，
而且结论比原来更硬：

```asm
0x14b87  mov   qword [rsp+0x70], 0      ; defn = nullptr        ← 出参槽清零
0x14b90  lea   r8, [rsp+0x70]           ; &defn 就是这个槽
0x14b9b  call  0x94450                  ; napi_unwrap(env,value,&defn)  (= delay-import 槽 0xdf220)
0x14ba0  test  rbx, rbx                 ; ← 检查的是 rbx
0x14ba3  je    0x14bab
0x14ba5  mov   dword [rbx], 1           ; *out_directions = 1
0x14bab  mov   rax, qword [rsp+0x70]    ; rax = defn (仍是 0)
0x14bb0  mov   rax, qword [rax+0x28]    ; ← 崩溃
```

三个要点：

1. **`0x14ba0` 那条 `test rbx,rbx` 不是对 `defn` 的检查**，它对应源码里的
   `if (out_directions)` —— 证据是紧接着的 `mov dword [rbx],1` 正好写入
   `*out_directions = 1`。**编译器保留了 `out_directions` 分支，却一个字节都没为
   `defn` 生成检查**。这比「宏被编掉」更直接：优化器在完整看过 `napi_unwrap`
   的返回值之后，仍然认为 `defn` 非空。
2. **`napi_unwrap` 的调用点身份是导入表实证的**，不是按源码顺序猜的：
   `koffi.node` 静态导入只有 `KERNEL32`+`ADVAPI32`，98 个 `napi_*` 全走
   delay-load `NODE.EXE`；`0x94450` 是个 `jmp qword [rip+disp]` thunk，落到
   `0xdf220`，该槽在 delay-import 名表里就是 `napi_unwrap`。
   （同一个表里 `0x94430`→`0xdf210`=`napi_typeof`、`0x94440`→`0xdef80`=
   `napi_check_object_type_tag`。）
3. `0x28` 是 `TypeObject::type` 成员偏移，对应源码 `return defn->GetType()` 而
   `GetType()` 就是 `return type;`（`type.hh`，内联 ⇒ 直接读成员）。

⇒ **崩溃点的因果链现在是：tag 命中 → `defn=0` → 未检查 → 读 `[0+0x28]`**，
每一环都有指令/导入表/dump 三方对账。

---

## 2. 自建 Win32 调试器：把复现从「看 dump」变成「自己触发」

`WerSvc` 在本机是 **Stopped** 且非管理员无法启动，据此**无法**靠 WER 抓本地 dump
（`LocalDumps` 注册表写了也不出文件，已实测并回滚）。改用 `DEBUG_ONLY_THIS_PROCESS`
写了一个 60 行的调试器 `tmp/dbg_launch.py`，直接从 `EXCEPTION_DEBUG_EVENT` 里取
`ExceptionAddress` + `ExceptionInformation`，再按模块基址算 RVA。

用法：

```powershell
python tmp/dbg_launch.py node <脚本> [参数...]
# 输出：EXCEPTION code=0xC0000005 addr=... module=koffi.node rva=0x3A3B0
#        access=0 (READ) target=0x10
```

这个工具是本次所有 A/B 结论的**唯一判据来源**——注意它和 dump 解析器不同：
**帧地址是调试事件给的，不是从栈里扫出来的**，所以不存在「扫到假帧」的可能。

### 2.1 A/B 矩阵（**整树**：wrapper + native 一起换）

> 早期版本这张表用的是「裸 `.node`」直接 `require`，那样绕过了 JS 包装层。
> 5.1 里说明过：DSH 走的入口是 `koffi/index.cjs`，包装层有版本校验，
> 所以只有**整树替换**才是真实场景。下表是整树重跑的结果（`tmp/ab_full.py` + `tmp/koffi_ab.cjs`）。

| 场景 | koffi 3.1.1 整树（DSH 内置） | koffi 3.4.1 整树（npm 最新） | DSH 会走到吗 |
|---|---|---|---|
| `normal_paths`（pointer/array/嵌套 struct/sizeof/register） | 通过 | 通过 | 是（阴性对照） |
| `desktop_host_signal`（复刻 `installWindowsCliSignals()`） | 通过 | 通过 | 是（阴性对照） |
| `register_before_load`（未 load 任何库就 `koffi.register`） | **崩 `0xC0000005`** `koffi.node+0x3A3B0` READ@0x10 | 通过 | **否**（§6.5） |
| `reset_then_ffi`（`koffi.reset()` 后用旧 func 调用） | **崩 `0xC0000005`** `koffi.node+0xD881` READ@0x8 | 通过（1 个 JS 级 ERR，非崩溃） | **否**（`koffi.reset` asar 0 命中） |
| `register_then_reset` | 通过 | 通过 | 否 |
| `reset_then_type`（`koffi.reset()` 后用旧 type 对象） | **崩**（unmapped，非 koffi 内） | **同样崩** | 否 |

- 前两行是**阴性对照**：正常路径与 DSH 真实调用两个版本都健康，证明上面的崩溃不是「脚本写错」。
- 中两行是 **`3.1.1` 独有、`3.4.1` 已消失**的真实缺陷 —— 但它们**在 DSH 的代码路径上走不到**，
  所以是「版本确实有差异」的能力证明，**不是**「本机这次崩在哪」的因果证明。
- 最后一行说明 **`koffi.reset()` 误用两个版本都救不了**。
- **判定门槛**：`tmp/ab_full.py` 要求输出里出现 `loaded version=` 才算有效结果，
  否则判 `NO_LOAD`。这个门槛是必需的 —— 第一版没门槛时 10 个格子全 `ok`，
  实际是 10 个 `LOAD_ERR`（koffi 压根没加载）。

### 2.1b DSH 实际用到的 API：两个版本都 15/15

`tmp/koffi_dsh_surface.cjs` 按 asar 里扫出的真实调用面构造（不是猜的），结果：

| 项目 | 3.1.1 | 3.4.1 |
|---|---|---|
| `load` / `func` / 调用 | PASS | PASS |
| `struct` / `pointer` / `array` / `sizeof` | PASS | PASS |
| `alloc` / `free` / `encode` / `decode` / `address` | PASS | PASS |
| `out` 修饰符 / `errno` / `config` | PASS | PASS |
| `proto` + `register` + `unregister`（含 `SetConsoleCtrlHandler` 真实注册） | PASS | PASS |
| **合计** | **15/15** | **15/15** |

ESM（`await import("koffi")`，`dsh-fs-local` 用）与 CJS（`createLazyRequire`，`dsh-win32-process` 用）
两条入口在两个版本上都是 2/2 通过（`tmp/koffi_esm_test.mjs`）。

### 2.2 上游版本时间线（`@koromix/koffi` CHANGELOG）

| 版本 | 日期 | 与本次相关的条目 | 本机能否走到 |
|---|---|---|---|
| **3.1.1** | 2026-07-10 | ← **DSH 当前内置** | — |
| **3.1.2** | 2026-07-20 | **Fix crash when trying to run async callback during shutdown**（= 上游 issue #271） | **是**（`installWindowsCliSignals` 注册后永不注销），但本地 3 种收尾方式**均未复现成崩溃**（§7 第 4 条） |
| 3.1.6 | 2026-08-20 | **Fix crash when calling `koffi.register()` before loading any library**（= 本表 §2.1 第 1 行） | **否**（两处 `register` 前都有 `load`，§6.5） |
| 3.2.0 | 2026-09-02 | Switch to shared bytecode for callbacks；**Remove unnecessary map of registered trampoline pointers** | — |
| 3.3.6 | 2026-10-31 | **Fix crash (JS abort) when the maximum number of callbacks is reached**；Allow GC of non-referenced array types | **否**（DSH 同时最多 2 个回调） |
| 3.4.1 | 2026-12-06 | 修 variadic per-function 泄漏（3.4.0 回归） | **否**（DSH 不用 variadic） |

**这张表的用途是避免过度承诺**：只有 3.1.2 那条与本机真实代码路径相关，而它恰好是唯一
没有拿到本机阳性对照的一条。其余「已修崩溃」都在 DSH 走不到的路径上。

`3.1.1` 卡在 `3.1.2` 修复线之前是事实，但**它解释了「为什么这个版本有风险」，
不解释「本机这次崩在哪」**。

---

## 3. 第二条机制：跨线程回调在 shutdown 期被 `napi_throw`

上游 [Koromix/koffi#271](https://github.com/Koromix/koffi/issues/271) 的形态：
非 JS 线程仍在调用 `koffi.register()` 注册的回调 → 进程进入 `Environment::RunCleanup()`
→ 最后一次 relay 试图 `napi_throw` → `FATAL ERROR: Error::ThrowAsJavaScriptException napi_throw`
→ `abort()`（SIGABRT / exit 134，Windows 上表现为 `0x80000003` BREAKPOINT）。

本机 dump `498e2077`（12-09 04:48:56Z）就是 `0x80000003` + `koffi.node` 同时在场。
**这条路径在 DSH 里有一个天然入口**：

`@deepseek-ai/dsh-desktop-host/lib/cli.js` 的 `installWindowsCliSignals()`
（原文，从 asar 里按 `lib/cli.js` 偏移取出，已逐字核对）：

```js
async function installWindowsCliSignals() {
    const { default: koffi } = await import("koffi");
    const kernel = koffi.load("kernel32.dll");
    const type = koffi.proto("int __stdcall DshCliConsoleHandler(uint32_t event)");
    const handler = koffi.register((event) => {
        if (event === 0) return Number(process.emit("SIGINT"));
        if (event === 1) return Number(process.emit("SIGBREAK"));
        return 0;
    }, koffi.pointer(type));
    if (!kernel.func("int __stdcall SetConsoleCtrlHandler(DshCliConsoleHandler *handler, int add)")(handler, 1)) {
        koffi.unregister(handler);          // ← 只有失败分支才注销
        throw new Error("desktop CLI: cannot register the Windows console handler");
    }
}
```

这正是 **"The registration lasts until process exit"**（该函数自己的 JSDoc 原文）：
`SetConsoleCtrlHandler` 的回调由 **Windows 在独立线程上调用**，
注册成功后**永远不会 `unregister`**。

### 3.1 但我在本地没能把它复现成崩溃（重要）

用 `tmp/koffi_shutdown_cb.cjs` 完全照上述用法（`register` → `SetConsoleCtrlHandler(handler,1)`
→ 永不注销 → 退出）在 **3.1.1 与 3.4.1 上各跑三种收尾方式**：

| 收尾方式 | 3.1.1 | 3.4.1 |
|---|---|---|
| `process.exit(0)`（直接退） | 无异常 | 无异常 |
| 真发 `CTRL_BREAK_EVENT` 触发 console 线程 | `0x40010008` @ `KernelBase.dll+0xC65C4` | **同一个** `0x40010008` @ 同址 |
| 定时器制造 pending 后退出 | 无异常 | 无异常 |

- `CTRL_BREAK_EVENT` 那一行的 `0x40010008` 两版本**完全同址**，来自
  `GenerateConsoleCtrlEvent` 自身的 SEH，**不是 koffi**，也不构成版本差异。
- 踩坑记录：第一版用的是 `CTRL_C_EVENT + group 0`，它会把**整个控制台进程组**
  （含我的调试器进程）一起打死，`exit code 130`。改成 `CREATE_NEW_PROCESS_GROUP` +
  `CTRL_BREAK_EVENT + 自身 pid` 才对。

**所以 3.1.2 那条修复目前只是「上游声明 + 机制合理」，没有本机阳性对照。**
§2.2 表里标「是」的那一行，指的是**代码路径可达**，不是**已复现**。

---

## 4. 触发窗口有多窄：9 种「tag 命中但 unwrap 失败」的构造全部被正确拒绝

要走到 `0x14bb0`，必须同时满足：`napi_typeof == napi_object` ∧ `check_object_type_tag == 1`
∧ `napi_unwrap` 失败。最后一环是真正稀缺的。用 `tmp/koffi_wrap_mismatch.cjs` 逐个测过
（每个 case 都跑在 `tmp/dbg_launch.py` 下，崩溃会被调试事件抓到）：

| 构造方式 | 意图 | koffi 行为 | 进入危险分支 |
|---|---|---|---|
| `workerData` 跨 isolate 传 type 对象 | 让包装对象留在另一个 isolate | `TypeError: Unexpected Object value as type specifier` | 否（tag 检查未过） |
| CJS `require` 与 ESM `import` 两个实例互相消费 | 让 tag 常量来自另一个实例 | 全部 `OK`（tag 是编译期常量 UUID，跨实例相同） | 否 |
| 两个**独立加载**的 `koffi.node` | 同上，真双加载 | `pointer/array/struct` 全部 `OK` | 否 |
| `new Proxy(type, {})` | 转发 `[[GetPrivate]]` | `TypeError` | 否 |
| `Object.create(type)` | tag 在原型链上 | `TypeError` | 否 |
| `Object.create(Object.create(type))` | 两层原型 | `TypeError` | 否 |
| `{ ...type }` | 只抄可枚举属性 | `TypeError` | 否 |
| `structuredClone(type)` | 结构化克隆 | `TypeError` | 否 |
| `class Sub {}; Sub.prototype = type; new Sub()` | 伪装成实例 | `TypeError` | 否 |

**决定性发现**：`napi_check_object_type_tag` **只看对象自身的 internal field，不查原型链**。
所以「拿一个真 tag 对象派生出一个没有 wrap 的对象」这条路**结构上被封死**了 ——
不是我的构造不够巧，是 N-API 本身不给这个空间。这解释了为什么这条崩溃窗口极窄。

**诚实的边界：我没能自己触发 `0x14bb0` 这条**。我复现出的是另外两条 koffi 崩溃
（`0x3A3B0` / `0xD881`），而它们在 DSH 的调用路径上走不到（§6.5）。
所以「`0x14bb0` 的证据强度」是：
**崩溃点已定位到指令、缺陷已定位到源码行、dump 三要素吻合**，
但**「哪一次 JS 调用走到了那里」仍未复现**。

按工作区纪律（AGENTS.md §0.4）这属于**强相关但未闭环**，不能写成「已证实因果」。
唯一还没测的通道是 `type->defn` 引用被删后复用（§7 第 1 条），它需要特定 GC 顺序，
本轮未做出；而 3.4.1 的 `TypeObject::Finalize` 里新增的 `mut->defn = nullptr`
（3.1.1 没有这一句）恰好把这个窗口收窄 —— 这是「升级仍有意义」在这条缺陷上的唯一直接理由。

---

## 5. 解法

### 5.1 直接修：换**整个 koffi 目录树**，不能只换 `.node`

> **⚠ 本节已重写（2026-12-09 19:33）。** 原版写「复制 3.4.1 的 `koffi.node` 覆盖即可」——
> **这是错的，会导致 DSH 直接起不来**。实测：JS 包装层有硬版本校验
> `if (native.version != version2) throw new Error("Mismatched native Koffi modules")`
> （`koffi/src/koffi/index.cjs`，`wrapNative()`），只换二进制 → `native.version` 是 `"3.4.1"`、
> 包装层声明 `"3.1.1"` → **require 阶段直接抛错**。我用 `tmp/koffi_swap_guard.cjs` 证过：
> `guard would throw = true`。

**正确做法：替换两个目录的完整内容（wrapper + native 一起换）。**

DSH 里 koffi 由两个包组成，`koffi`（纯 JS 包装层）与 `@koromix/koffi-win32-x64`（二进制）：

```powershell
$R = "C:\Users\20484\AppData\Local\Programs\DeepSeek Harness\resources\app.asar.unpacked\dsh\node_modules"

# 0) 先停掉所有 DeepSeek Harness 进程，否则 koffi.node 被占用无法覆盖
Get-Process -Name 'DeepSeek Harness' -ErrorAction SilentlyContinue | Stop-Process -Force

# 1) 备份（两个目录都要备）
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Copy-Item "$R\koffi" "$R\koffi.3.1.1.$stamp.bak" -Recurse
Copy-Item "$R\@koromix\koffi-win32-x64" "$R\@koromix\koffi-win32-x64.3.1.1.$stamp.bak" -Recurse

# 2) 准备 3.4.1 两件套（npm pack koffi@3.4.1 与 @koromix/koffi-win32-x64@3.4.1 解包）
#    koffi 包内结构就是整套，直接覆盖；@koromix 包补上 index.js（DSH 版有、npm 版无）
Remove-Item "$R\koffi" -Recurse -Force
Copy-Item "<koffi-3.4.1>\package" "$R\koffi" -Recurse
Copy-Item "<koffi-win32-x64-3.4.1>\package\win32_x64\koffi.node" "$R\@koromix\koffi-win32-x64\win32_x64\koffi.node"
Copy-Item "<koffi-win32-x64-3.4.1>\package\package.json"          "$R\@koromix\koffi-win32-x64\package.json"
```

`@koromix/koffi-win32-x64` 的 `index.js` 是 DSH 自己加的（npm 包里没有），**必须保留原文件**，
只覆盖 `koffi.node` 与 `package.json`。它的内容就是 `require("./win32_x64/koffi.node")` 后导出。

**完整替换后已实测（`tmp/koffi_dsh_surface.cjs`，15 项 DSH 实际用到的 API）**：

| 版本 | `load`/`func`/`struct`/`pointer`/`array`/`sizeof`/`alloc`/`encode`/`decode`/`address`/`out`/`errno`/`config`/`free`/`proto+register+unregister` |
|---|---|
| 3.1.1（现状） | **15/15 PASS** |
| 3.4.1（整树） | **15/15 PASS** |

ESM 与 CJS 两条入口也都通（`tmp/koffi_esm_test.mjs`，2/2 两个版本）——
`dsh-fs-local` 走 `await import("koffi")`，`dsh-win32-process` 走 `createLazyRequire`。

**崩溃 A/B 用整树重跑（`tmp/koffi_ab.cjs` + `tmp/dbg_launch.py`）**：

| 场景 | 3.1.1 整树 | 3.4.1 整树 |
|---|---|---|
| `normal_paths` | ok | ok |
| `register_before_load` | **CRASH `0xC0000005`** | ok |
| `reset_then_ffi` | **CRASH `0xC0000005`** | ok（有 1 个 ERR，非崩溃） |
| `desktop_host_signal`（复刻 `installWindowsCliSignals()`） | ok | ok |

**升级能确定修掉的**：`reset_then_ffi`（0xD881）、`register_before_load`（0x3A3B0）、
shutdown 期跨线程回调 `napi_throw`（#271，3.1.2）。
**升级改不掉的**：`0x14bb0` 那条未检查 `napi_unwrap` —— 源码在 `3.4.1/type.cc:231-235`
**一模一样，仍未加检查**。所以升级是「减少一个已证实会崩的版本窗口」，
不是「保证不再崩」。

#### 5.1.1 3.4.1 到底改了什么（2026-12-09 20:32 逐字对比，**修正了上一版的乐观**）

把两个版本的 `ResolveType(napi_value)` 整段 diff，结论既不是「修了」也不是「没动」，
而是**换了编译期开关，同时泄露了一个新状态**：

| 项目 | 3.1.1 | 3.4.1 |
|---|---|---|
| `EXTERNAL_TYPES` 宏 | `ffi.hh:13` 注释掉 ⇒ 走 `napi_object` + `napi_unwrap` 分支 | **整个宏被删**（两版本全仓 grep：3.1.1 有 16 处，3.4.1 **0 处**） |
| `type.cc` 中该分支 | 第 156–174 行，`#if defined(EXTERNAL_TYPES)` / `#else` 二选一 | 第 231 行起，**只剩一条路** |
| `NAPI_OK` 断言条件 | `K_ASSERT(_status == napi_ok)` | `K_ASSERT(_status == napi_ok \|\| _status == **napi_cannot_run_js**)` |
| 崩溃点 | `type.cc:168` `NAPI_OK(napi_unwrap(...))` → `:173` `return defn->GetType()` | `type.cc:233` 同一句 → `:235` `defn->GetType()`，**仍无空值检查** |

两件事同时发生，方向相反：

- **变好**：删掉 `EXTERNAL_TYPES` 分支后，`napi_object` 这条路成了**唯一**实现，
  不会再出现「编译期选了哪条」的不确定性；`3.4.1` 的 `TypeObject::Finalize`
  多了 `mut->defn = nullptr`（3.1.1 的 `Finalize` 只有
  `node_api_delete_reference(env,*this)`），把「引用已删但 `TypeInfo::defn` 仍指着
  旧引用」这个窗口**收窄**了。
- **变坏 / 没变**：`napi_unwrap` 的返回值依然被 `K_ASSERT` 吃掉
  （`K_DEBUG` 未定义时展开成 `(void)sizeof(...)`，`base.hh:240-245`），
  `defn` 依然不检查就解引用。**`0x14bb0` 这个缺陷本身在最新版里活着。**

新增的 `napi_cannot_run_js` 容错尤其值得注意：它只让断言**少炸一次**，
并不给 `defn` 赋任何值 —— 也就是说当环境已进入 teardown、
`napi_unwrap` 返回 `napi_cannot_run_js` 时，3.4.1 **同样**会带着 `defn=nullptr`
走到解引用。这条通道是 3.1.1 没有的**新**状态（该枚举值在
`vendor/node-api-headers/include/js_native_api_types.h` 里是 `napi_status` 最后一项，
`NAPI_VERSION >= 10` 才出现），所以「升到 3.4.1 就一定安全」没有依据。

⇒ **对上游的价值**：这是一个**仍然活着**的缺陷，可以直接带着本文件的指令级证据提
issue（`type.cc:233` 缺 `if (!defn) throw TypeError`），而不是「已经修好了」。

注意事项：
- 该目录是 Electron 的 `app.asar.unpacked`，**应用升级会覆盖回去**，需要在每次 DSH 升级后重做，
  或直接向 DSH 提 issue 让他们换 koffi 版本。
- `koffi.node` 3.4.1 是 1,298,944 B（3.1.1 是 1,053,680 B），N-API v9，ABI 兼容。
- 3.4.x 的 API 面与 3.1.1 **对 DSH 使用的 15 个成员完全兼容**（上表），
  但上游 3.0 起 `koffi.introspect` 改名 `koffi.type` —— DSH 不用这两个，不影响。

### 5.2 立即降暴露面（零风险）

- **不要给 `tool-office` 加 `disabled: true` 就以为修好了**（这条推翻了
  `reports/dsh-crash-multisession-rca.md` §5.1 的原建议）。对 app.asar 全量扫描
  （`tmp/asar_koffi_real.py`，**大小写不敏感**——这一点很重要，早前一版区分大小写的脚本
  只搜到 6 个包，漏掉 `Koffi` 这个导入写法后实际是 **11 个包 / 42 个文件**）：

  | 包 | 角色 | 触发时机 |
  |---|---|---|
  | `dsh-win32-process` | `src/ffi.ts` 52 处、`src/process.ts` 11 处 | 进程表 / 信号 / 句柄 |
  | `dsh-sandbox-windows-acl` | `src/ffi.ts` 23 处、`lib/types-*.js` 21 处 | 沙箱 ACL / token |
  | `dsh-subprocess-local` | `src/windows-inspector.ts` 52 处、`lib/runner-launch-*.js` 45 处 | 每次 spawn 子进程 |
  | `dsh-fs-local` | `src/win32.ts` 5 处（ESM `await import`） | 本地文件原子替换 |
  | `dsh-session-persistence-jsonl` | `src/win32.ts` 4 处 | 会话落盘 |
  | `dsh-host-directory-picker-native` | `src/win32-dialog-bindings.ts` 44 处 | 打开目录选择框 |
  | `dsh-desktop-host` | `lib/cli.js` 8 处 | **启动即注册** `SetConsoleCtrlHandler` |
  | `libreoffice-kit` | `lib/{index,cli,editor}.js` 各 11 处 | Office 管道 |
  | （`dsh/docs/dependency-catalog.json`、`dsh-experimental-client-ui-cot-translation`、`libreoffice-kit-win32-x64/sources/scripts/platform-matrix.mjs` 是文档/误命中，不是运行时消费者） | | |

  全部是懒加载，**只要 Normal 级自动化跑起来就会加载**。
  `dsh-desktop-host` 那条尤其关键：进程一起来就装，`SetConsoleCtrlHandler` 的回调由
  Windows 在独立线程调用、注册成功后**永不注销**。
- 因此真正有效的降面是**减少 koffi 使用频率**：少并行长任务、少让会话反复 spawn 子进程，
  崩溃半径 = 整个 Host（所有会话同一 V8 isolate，见 multisession 报告 §2）。
  更精确的一条（2026-12-09 补）：`dsh-subprocess-local/lib/index.js:1611` 在
  `kind === "ordinary" && platform === "win32"` 时**每次 spawn 都调 `probeWindowsJob()`**，
  而后者每次都 `loadWin32ProcessBindings()`（`:713-718`）—— 这条路径**没有环境变量开关**。
  所以「每次 bash / 每次读文件」都在给 koffi 一次调用机会，降面的唯一手段是**少 spawn**。
- 崩溃后先看退出码：`0xC0000005` / `0x80000003` = 原生层；`1` = JS 层。
  **但注意 dump 采集率只有 14%（按事件）/ 30%（按可匹配数）**（§6.6）
  —— 没有 dump 不等于不是原生崩溃。

### 5.3 诊断链（下一次崩溃能直接闭环）

`WerSvc` 停着 ⇒ 别指望 WER 本地 dump；用 `tmp/dbg_launch.py`：

```powershell
# 复现某个可疑脚本并拿到 RVA + 访问类型
python tmp/dbg_launch.py node <可疑脚本>

# 已有 Crashpad dump 批量出模块/RVA/访问类型/栈
python tmp/dmpstack.py
```

两者的差别要记住：`dbg_launch.py` 的地址来自 `EXCEPTION_DEBUG_EVENT`（权威），
`dmpstack.py` 的「栈」是从线程栈里扫指针猜的（只能当线索）。

---

## 6. 复现与验证命令清单

```powershell
# —— 崩溃 A/B（整树，才是 DSH 的真实路径）——
# 需要先备好两份树：
#   3.1.1 = DSH 的 node_modules\koffi + @koromix\koffi-win32-x64
#   3.4.1 = npm pack koffi@3.4.1 + @koromix/koffi-win32-x64@3.4.1（并补回 DSH 的 index.js）
python tmp/ab_full.py               # 5 场景 × 2 版本，带 "loaded version=" 硬门槛

# 单个场景手动跑（带调试器，能拿到 RVA 与访问类型）
python tmp/dbg_launch.py node tmp/koffi_ab.cjs tree <树>\node_modules\koffi register_before_load

# —— DSH 实际用到的 15 个 API 在两版本上是否都通 ——
node tmp/koffi_dsh_surface.cjs <树>\node_modules\koffi     # 期望 RESULT pass=15 fail=0

# —— ESM / CJS 两条入口 ——
node tmp/koffi_esm_test.mjs <树>\node_modules\koffi        # 期望 pass=2/2

# —— 只换 .node 会被版本守卫挡住（这是反例，别照做）——
node tmp/koffi_swap_guard.cjs        # 期望输出 guard would throw = true

# —— shutdown 期跨线程回调（3.1.2 号称修的那条）——
# ctrl 模式必须配 CREATE_NEW_PROCESS_GROUP，否则 CTRL_C 会打死调试器自身
$env:DBG_NEW_PROCESS_GROUP='1'
python tmp/dbg_launch.py node tmp/koffi_shutdown_cb.cjs <树>\node_modules\koffi ctrl

# —— asar 侧事实 ——
python tmp/asar_koffi_real.py        # 11 个包 / 42 个文件的 koffi 引用清单
python tmp/asar_koffi_precise.py     # 每个消费者实际用到哪些 koffi API（按绑定来源精确匹配）
python tmp/asar_integrity.py         # 确认 koffi.node 是 unpacked 且带 integrity 记录

# 缺陷源码位置
#   DSH 内置 3.1.1: ...\koffi\src\koffi\src\type.cc:166-173
#   上游   3.4.1: %TEMP%\koffi_src\s3.4.1\package\src\koffi\src\type.cc:231-236

# dump 三要素
python tmp/dmpstack.py     # 7758b250: koffi.node+0x14bb0, READ @0x28
```

---

## 6.5 本轮的自我纠错（三条，都会改变结论的强度）

调查过程中有三处我一开始写错、后来被自己的实验推翻，写在正文里而不是悄悄改掉：

1. **A/B 矩阵曾经全是假阳性。** `tmp/ab_full.py` 第一版把 `node_modules` 目录而不是
   `node_modules/koffi` 传给 `require()`，于是每个场景都打印 `ok`，实际输出的是
   `LOAD_ERR: Cannot find module ...\node_modules` —— **koffi 根本没被加载**。
   修正后加了硬门槛（输出里必须有 `loaded version=`，否则判 `NO_LOAD` 而不是 `ok`），
   才得到 §2.1 那张表。**教训：阴性对照必须验证「被测物真的入场了」**，否则
   「没崩」和「没跑」在证据上完全等价（这正是 AGENTS.md §0.4 第 1 条）。
2. **`koffi.register()` 在 DSH 里只有两处调用点，且两处都先 `load()`。**
   `tmp/asar_koffi_precise.py` 逐文件检查「`koffi.register(` 之前是否出现过 `koffi.load`」，
   结果：`dsh-desktop-host/lib/cli.js:29`（YES）、
   `dsh-host-directory-picker-native/lib/index.js:44`（YES）。
   所以 3.1.6 修的那条 `register_before_load` 崩溃，**在 DSH 的现有代码路径上走不到** ——
   它是一个真实的 koffi 缺陷，但**不是本机崩溃的解释**。§2.1 那两行阳性对照只能证明
   「版本确实有差异」，不能证明「DSH 会撞上」。
3. **`reset_then_ffi` 同样走不到。** `koffi.reset` 在 209,931,914 B 的 asar 里 0 命中
   （§2.1 注释已提）。所以 §2.1 的两条 CRASH 都是**能力证明**，不是**因果证明**。

**收紧后的结论**：升级 3.1.1 → 3.4.1 的证据基础是
「3.1.1 与 3.4.1 之间存在已修复的原生崩溃类别」+「`0x14bb0` 指令级定位」，
**而不是**「已经复现了本机那一次崩溃」。第 3 节（shutdown 期跨线程回调）是目前
**唯一在 DSH 真实代码路径上**（`installWindowsCliSignals`，注册后永不注销）成立的机制。

---

## 6.6 崩溃日志总账：10 次事件 / 4 份 dump（2026-12-09 21:07 全量清点）

之前的报告各自只看了自己那一批样本。这次把本机**全部**两处证据源一次点清，
得到一个此前没人写下来的关键不对称：

**DSH 自写日志**（`%APPDATA%\@deepseek-ai\dsh-desktop\logs\`，10 份 12-08 起）：

| 时间 (UTC) | 对象 | 退出码 | phase |
|---|---|---|---|
| 12-08 15:06:47 | host | `0xC0000005` | running |
| 12-08 15:12:35 | host | `0xC0000005` | running |
| 12-08 15:12:50 | host | `0xC0000005` | **startup** |
| 12-08 15:40:31 | host | `0xC0000005` | running |
| 12-08 15:49:58 | host | `0xC0000005` | running |
| 12-08 16:14:21 | host | `0xC0000005` | running |
| 12-09 01:06:27 | **renderer** | `crashed`（无码） | running |
| 12-09 04:46:58 | host | `0xC0000005` | running |
| 12-09 04:48:56 | host | **`0x80000003`** | running |
| 12-09 05:03:48 | **renderer** | `crashed`（无码） | running |

**Crashpad dump**（`%APPDATA%\@deepseek-ai\dsh-desktop\Crashpad\reports\`，只有 4 份）。
下面是 `tmp/dmpstack.py` 直接读 MINIDUMP_STREAM 得到的**实际异常记录**，
不是按文件名猜的：

| dump | 大小 | 落盘 (UTC) | 异常 | 崩溃位置 | 该进程加载的 `.node` |
|---|---|---|---|---|---|
| `ce726146` | 36.8 MB | 12-08 15:49:58 | `0xC0000005` READ @`0x15` | `DeepSeek Harness.exe+0x2c5e1b8` | `win32-x64-msvc-napi-v9.node`, `koffi.node` |
| `7758b250` | 48.6 MB | 12-09 01:01:03 | `0xC0000005` READ @**`0x28`** | **`koffi.node+0x14bb0`** | `koffi.node` |
| `498e2077` | 40.8 MB | 12-09 04:48:56 | `0x80000003` BREAKPOINT | `DeepSeek Harness.exe+0x2bb2ccb` | `win32-x64-msvc-napi-v9.node`, `koffi.node` |
| `d0549d81` | 1.2 MB | 12-09 05:03:48 | `0xC0000005` READ @`0x106241a68` | `DeepSeek Harness.exe+0x1edbd6c` | **（空）** |

**结论（这条比崩溃本身更有用）**：

1. **7 次 `0xC0000005` host 崩溃只留下 1 份可对应 dump**（`ce726146`）——
   **按事件算是 1/7 ≈ 14%**；全部 10 次事件里能配上 dump 的只有 3 次（30%），
   另有 1 份 dump（`7758b250`）**根本没有对应日志**。
   原因已在 [dsh-crash-rca.md](dsh-crash-rca.md) 定案：DSH 从未调用
   `crashReporter.start()`，dump 只在**凑巧**有 handler 的进程里落地。
   所以「没有 dump」**不能**当作「没有崩溃」，更**不能**当作「不是原生崩溃」。
2. **`d0549d81` 这个进程里一个 `.node` 都没加载** —— renderer 崩溃**不可能**是 koffi。
   它的 target `0x106241a68` = `0x106241A40 + 0x28`，是 V8 指针压缩 cage 内的地址
   （与 [dsh-crash-rca.md](dsh-crash-rca.md) 里 B 类的形态一致：cage 内 tagged 指针）。
   把 renderer 崩溃算进 koffi 账上是**错的**，两件事要分开记。
3. **反过来也成立，而且这一条最要紧**：`7758b250`（就是**本报告的主角**、
   崩溃在 `koffi.node+0x14bb0`、READ @`0x28` 的那份 dump）**在 DSH 日志里没有对应记录** ——
   最近的日志是 5 分 24 秒之后的 renderer 崩溃（01:06:27Z）。
   两种解释都无法排除：(a) 那次崩溃的进程瞬间死亡、监控它的 shell 也没来得及写日志；
   (b) 01:01:03 的 host 崩溃导致 01:06:27 的 renderer 二次退出，两者是同一起事故的两段。
   **无论哪种，结论相同**：koffi 那次崩溃**唯一的一手证据就是这份 dump**；
   只翻 `logs\` 会得出「没有这次崩溃」的错误结论。两处证据源必须都看。
4. **`0x80000003`（`STATUS_BREAKPOINT`）是另一类**，不是访问违例 ——
   那次对应 `498e2077`（`DeepSeek Harness.exe+0x2bb2ccb`），
   是 12-08/12-09 之间**唯一**一次非 `0xC0000005` 的 host 退出。
   `0x80000003` 通常是 `__debugbreak` / 断言 / `Assertion failed`，
   与本报告的 `mov rax,[rax+0x28]` **不是同一个缺陷**，不要混进 koffi 账上。
5. **renderer 崩溃没有退出码**（Electron 只报 `exited: crashed`，`main.js:21521`），
   但它们**有 dump**。所以查 renderer 崩溃要**直接看 dump**，
   日志里什么都查不到（两份 renderer 日志的 `error-level renderer console` 都是
   `(no error-level renderer console output was captured)`）。
6. **`phase: startup` 那次**（12-08 15:12:50）值得单独注意：崩溃发生在启动阶段，
   那时几乎还没有会话/工具在跑 —— 这削弱「只有长任务才崩」的直觉，
   与「koffi 在普通 spawn 路径上」是一致的（见 [dsh-crash-multisession-rca.md](dsh-crash-multisession-rca.md)）。

> 复现这两张表的脚本：`tmp/crash_ledger.py`（日志×dump 对齐）与 `tmp/dmpstack.py`
> （直接解 MINIDUMP 的 ModuleList / Exception / ThreadList）。
> `dmpstack.py` 原来在第 4 份 dump 上抛 `struct.error`（1.2 MB 的 dump 线程表被截断），
> 已加 `toff + 40 > len(d)` 守卫 —— **一个没守住的越界会让「后面所有 dump 都不打印」**，
> 那正是最容易把「没查到」误读成「没发生」的地方。

> 复现这张表的脚本：`tmp/crash_ledger.py`（读两处目录，按 mtime→UTC 对齐，输出上表）。
> **注意 mtime 是本地时区（UTC+8）**，直接和日志里的 Z 时间比会错 8 小时；
> 表里已换算。

---

## 7. 还没回答的问题


1. **哪一次 JS 调用走到了 `0x14bb0`** —— 需要构造「tag 命中 + unwrap 失败」的对象。
   §4 已把 9 种通道全部测掉并**全部被正确拒绝**（跨 isolate、双实例、Proxy、
   原型链 `Object.create`、两层原型、`{...t}`、`structuredClone`、class 伪装、GC 高压），
   说明 `napi_check_object_type_tag` **只看对象自身、不查原型链**，
   所以「伪造一个带 tag 的对象」这条路基本封死。

   **2026-12-09 20:41 补做了一次独立复现，把 Proxy 这条也正式否掉了。**
   `tmp/koffi_crash_repro.mjs` + `tmp/koffi_probe_all.py` 在 DSH 自己那份
   3.1.1 运行时上，用 5 个候选值（`new Proxy(t,{})`、带 `get` 陷阱的 Proxy、
   `Object.create(t)`、`{...t}`、`structuredClone(t)`）分别 fork 子进程调用
   `koffi.pointer(candidate)`：

   | 候选 | 结果 |
   |---|---|
   | `baseline`（真 type 对象） | `GetLastError()=0`，通过 |
   | `proxy` / `proxy_get` / `create_proto` / `spread` / `structured` | **全部 exit 1 + JS `TypeError: Unexpected Object value as type specifier`** |

   五个都**没有**走到 `0x14bb0`，而是走了 `0x14bb9` 那条「tag 不匹配」的正常报错路径。
   注意这也顺带证明：本机的 `koffi.pointer()` 会**先**做 tag 检查，
   所以「拿一个看起来像 type 的对象」不足以进入解引用分支 ——
   `napi_check_object_type_tag` 查的是**对象自身 internal field 里的 type tag**，
   Proxy 转发属性却不转发这个 tag。**Proxy 假设关闭。**

   剩下唯一已知通道：`type->defn` 引用被 `TypeObject::Finalize`
   （3.1.1 `type.cc:37-41`，`node_api_delete_reference(env, *this)`）删掉后，
   同一 `TypeInfo` 再次 `WrapType()` → `napi_get_reference_value` 同样走被编掉的 `NAPI_OK`。
   3.4.1 的 `Finalize` 多了 `mut->defn = nullptr`（`type.cc`），反而把这个窗口收窄了 ——
   这也解释了为什么「升级」在这个缺陷上仍有意义，尽管 `ResolveType` 的解引用本身没修。
2. `ce726146`（`DeepSeek Harness.exe+0x2c5e1b8`，READ@0x15）是否也是 koffi 写坏内存的下游 ——
   需要 koffi 卸载后的对照样本。**注意**：koffi 卸载本身会让 DSH 大面积失效（11 个包），
   所以这个对照只能在一个专门的最小复现里做，不能在生产会话里做。
3. DSH 是否愿意把 koffi 换到 `3.4.1`：上游 `3.4.1/type.cc:231-236` 仍未修 `0x14bb0`，
   值得直接向上游提 issue（附本文件的指令级证据）。
4. **shutdown 期回调没能在本地复现成崩溃**（§3 的补充实验）：用 DSH 的真实用法
   （`register` → `SetConsoleCtrlHandler(handler,1)` → 永不注销 → 退出）在 3.1.1 上跑了
   `exit` / `ctrl` / `heartbeat` 三种收尾方式，**两版本都没有 `0xC0000005`**；
   `ctrl` 模式两版本都停在同一个 `0x40010008`（`KernelBase.dll+0xC65C4`，来自
   `GenerateConsoleCtrlEvent` 本身的 SEH），不是 koffi。所以 3.1.2 那条修复
   **仍然只是「上游声明 + 机制合理」，没有本机阳性对照**。
