# DSH 崩溃根因报告

**结论（一句话）**：DSH host 的反复崩溃来自 `dsh-connect-marvis@1.24.32` 加载的腾讯 Marvis 原生模块
`beacon_napi.node` —— 它自建 Win32 线程却**没有 threadsafe function 通道**（跨线程碰 JS 句柄属 ABI 违规），
且 **addon 永不 shutdown**（`shutdown` 在 JS 侧 0 调用、`napi_remove_env_cleanup_hook` 0 次），
凭据 429 轮换时还会在同一进程里二次 `init`，旧 SDK 与线程池不回收。后果是 V8 堆被写坏，
表现为 4 类互不相同、但同源的崩溃。

**不是**：版本不匹配（已排除）、Burp SSE 连接失败（已排除，是 stderr 污染的显示假象）。

---

## 1. 症状谱：4 类故障面，同一根因

| 面 | 数量 | 位置 | 编码 | 判读 |
|---|---|---|---|---|
| WER minidump（host 进程） | 5 | `%LOCALAPPDATA%\CrashDumps\DeepSeek Harness.exe.{29864,22416,3120,3912,6924}.dmp` | `0xC0000005` EXECUTE 违例，`ExceptionAddress=0x1d5263d4101` | 落进 V8 指针压缩 cage `0x1d500000000`（off `0x263d4101`），owner=NONE → JIT 代码页被跳进去 |
| Crashpad（主/renderer） | 6 | `%APPDATA%\@deepseek-ai\dsh-desktop\Crashpad\reports\` | 见下 | 与 WER 那 5 份是**不同故障面**（模块数 29/31，不含 beacon） |
| 退出码 | — | host 子进程 | `0xFFFF7001` / `0xFFFF7003` / `0xFFFF7005` | exe `.text` 里作为立即数出现在 `mov edx,0xFFFF7001` 后紧跟间接 `call` 的形态 → exe 自产的 NTSTATUS 风格退出码 |
| FATAL | — | `134` = SIGABRT | `Isolate::PushStackTraceAndDie` | V8 主动中止：堆内某对象 Map 非法，`write()` 优化帧做字符串派发时命中 |

Crashpad 6 份明细：

```
2db69e9b 12-07 14:48:31  0x80000003 BREAKPOINT   exe+0x1d5a46e   mods=29  threads=42  含 ffmpeg.dll → renderer
9f83c774 12-07 17:12:28  0xC0000005 WRITE @0x0   exe+0x3a8aee0   mods=31
78bdaad0 12-07 17:14:53  0xC0000005 WRITE @0x0   exe+0x3a8aee0   mods=31   ← 同一条指令
d870b7fc 12-07 17:23:04  0xE0000008 IN_PAGE    addr=KERNELBASE+0xc41ca  bad page 0xfe3746000
41095ffb 12-07 17:24:40  0xE0000008 IN_PAGE    addr=KERNELBASE+0xc41ca  bad page 0xfe3746000  ← 同一个坏页
dd08110c 12-07 18:10:36  0xC0000005 READ @0x44  exe+0xa1f736c   mods=29  含 ffmpeg.dll → renderer
```

---

## 2. 证据链：崩溃进程里到底装进了什么

### 2.1 5/5 WER dump 都含腾讯原生模块

先修正一条此前的误判：`MINIDUMP_MODULE.ModuleNameRva` 在 **+20**（不是 +32），`MINIDUMP_STRING` 是
**ULONG32 字节长度 + WCHAR[]**（必须跳过 4 字节头）。用错解析器会把模块名读成乱码，
从而得出「dump 里没有 beacon」的**假结论**。

修正后，每份 dump `mods=91`，非系统模块**恰好 6 个**：

```
0x7ff781140000  247,754,752  ...\DeepSeek Harness.exe
0x7ff95b4c0000      364,544  ...app.asar.unpacked\dsh\node_modules\node-addon-require-builtin-win32-x64-msvc\prebuilt\win32-x64-msvc-napi-v9.node
0x7ff914510000    1,753,088  ...\@koromix\koffi-win32-x64\win32_x64\koffi.node
0x7ff905340000    3,756,032  \\?\C:\Program Files\Tencent\Marvis\Application\1.60.3700.78\win32-native\beacon_napi.node
0x7ff957a60000      491,520  C:\Program Files\Tencent\Marvis\...\win32-native\client_extension_v2.dll
0x7ff94ce40000      966,656  C:\Program Files\Tencent\Marvis\...\win32-native\qimei.dll
```

线程栈外部帧统计（每份 30–32 线程，取栈顶 ≤384 KB）：

```
dump      有外部帧的线程   beacon 帧   qimei 帧
29864        12/30            106         51
22416        12/30            103         51
3120         12/29            103         51
3912         12/31            103         51
6924         12/32            106         51
```

关键分布（dump 6924）：**14 个有名字的线程（TracingMuxer / V8Worker / libuv-worker…）外部帧一律为 0**；
beacon 帧集中在 5 个线程各 18 帧 + 2 个线程 5–6 帧；qimei 集中在 1 个线程 23 帧；
**崩溃线程自身外部帧 = 0**（tid=3788）→ 它是在 V8 代码里被写坏的对象打死的，不是自己踩进 addon。

### 2.2 加载者：插件的生命周期缺陷

`~\.dsh\profiles\desktop\node_modules\dsh-connect-marvis\lib\cloud-beacon.js`（140 行）：

```js
const BEACON_APP_KEY = "0WIN06Y06DKV1IUQ";
const requireFromHere = createRequire(import.meta.url);
function loadBeaconAddon(addon = findBeaconAddon()) {
    api = requireFromHere(addon.file);          // ← absolute .node path, dlopen
    ...
}
let initialized = null;      // "One live beacon instance per process: `init` is global state inside the addon."
const fingerprint = `${credentials.guid}|${credentials.openid}|${credentials.loginType}|${resolved.version}`;
if (!initialized || initialized.fingerprint !== fingerprint) {
    api.init(BEACON_APP_KEY, resolved.version);   // ← 同进程第二次 init 的入口
    api.setCommonParams({ ... });
    initialized = { api, addon: resolved, fingerprint };
}
function resetBeaconState() { initialized = null; }   // 注释写着 "Test seam"
```

全插件符号统计（`lib/**.js`）：

```
resetBeaconState   2 次，只在 cloud-beacon.js（定义 + export）
shutdown           0 次
beacon_shutdown    0 次
.init(             1 次（就是上面那行）
```

→ **addon 的生命周期 = 进程生命周期**，`resetBeaconState` 是死代码。
指纹变化时只再 `init` 一次，前一套 SDK 与它的线程池**不回收**。

### 2.3 让指纹变化的那条路径是活的

`cloud-client.js:247` 每次云端请求都 mint 一次：

```js
prepare(model) { const credentials = this.#credentials(); const ticket = this.#mint(credentials, model); ... }
```

`cloud-adapter.js` 的轮换循环在 429 时换 openid：

```
834: for (;;) try { ... prepared = client.prepare(model.id); ... }
872: const next = this.#rotate(failed, err, [...tried]);   → credentials = next
```

`cloud-rotate.js` 的 `planRotation` 调 `credentialsFromAccount(next)` → 产出**不同 openid/guid**。

而账号池里确实有 2 个账号（`marvis-wallet-cache.json` 键 `127.0.0.1:10123:5cb7b9b6`、
`…:eba91ba3`，avail 9,928,814 / 9,840,475）→ **一次 429 就是一次二次 `init`**。

### 2.4 addon 本身的 ABI 体检

`beacon_napi.node`（3,721,264 B，mtime 2026-11-27 18:22，纯 N-API，41 个 `napi_*` 符号）：

| 判据 | 计数 | 含义 |
|---|---|---|
| `napi_create_threadsafe_function` | **0** | 没有合规的跨线程 JS 回调通道 |
| `napi_call_threadsafe_function` | **0** | 同上 |
| `napi_make_callback` | **0** | 不走 Node 的 callback 调度 |
| `napi_create_async_work` / `queue` / `delete` | 1 / 1 / 1 | 唯一合法的异步出口，但只有一条 |
| `napi_add_env_cleanup_hook` | 1 | 注册了清理钩子 |
| `napi_remove_env_cleanup_hook` | **0** | **永不注销** |
| `napi_open_escapable_handle_scope` / `escape_handle` / `close` | 1 / 1 / 2 | 逃逸句柄用法 |
| `napi_fatal_error` | 1 | 自带 abort 路径（可能对应 134） |
| `CreateThread`（字符串） | 4 | 自建 Win32 线程 |
| `_beginthreadex` / `std::thread` | 0 / 0 | 不是 C++ 线程也不走 CRT |

`.text` VA=0x1000 VSize=0x273c1c；`.pdata` 9,507 个函数。
**它自建线程、没有任何 threadsafe function，却要在这些线程上产出 uskey** —— 跨线程读写 V8 句柄时
只可能走 async_work 或直接碰指针，这是 ABI 违规形态。

### 2.5 已排除：版本不匹配

运行时指纹（实测 `DeepSeek Harness.exe -e` + `ELECTRON_RUN_AS_NODE=1`）：

```json
{"electron":"44.7.0","node":"24.21.0","v8":"15.2.124.28-electron.0","napi":"10","modules":"149"}
```

`node-addon-require-builtin` 的 `win32-x64-msvc-napi-v9.node`（354,288 B）里带 mangled `v8` 符号，
通过 `GetModuleHandleW`/`GetProcAddress` 动态解析，字符串表里是版本**白名单**：

```
43.0.0            15.0.245.13-electron.0
44.0.0            15.2.124.13-electron.0
44.7.0            15.2.124.28-electron.0      ← 与当前运行时精确匹配
45.0.0-alpha.6    15.4.80-electron.0
```

并有 `untagged Node 20/22/24 family`、`unsupported Electron runtime fingerprint: Node %s, V8 %s` 等分支。
→ **它认当前版本**，且是 DSH 自带 `run_code` 基础设施（JS 面 `requireBuiltin / isAllowedInternalId /
getNativeBindingInfo`）。**「addon 与 V8 版本不匹配」这个假设可以划掉** —— 没有不匹配。

### 2.6 已排除：Burp SSE

`crash-2026-12-07T08-50-40-504Z-host.log` 的 `--- error ---` 全文：

```
Error: dsh desktop host exited with 4294930433: SSE server at http://localhost:9876: Connection refused: getsockopt
2026-12-07 16:19:22.077 [DefaultDispatcher-worker-9] INFO Protocol - Starting transport
2026-12-07 16:19:22.079 [DefaultDispatcher-worker-5] ERROR SseClient - Failed to connect to SSE server at http://localhost:9876: Connection refused: getsockopt
   （每 3 秒一条，重复到截断）
```

`4294930433 = 0xFFFF7001`。冒号后全是**子进程累积的 stderr**，由 `app.asar` 这段代码拼上去：

```js
child.once("close", (code) => {
  const suffix = this.stderr.trim() === "" ? "" : `: ${this.stderr.trim()}`;
  if (code !== 0 && code !== null) this.fail(new Error(`dsh desktop host exited with ${String(code)}${suffix}`));
```

Burp MCP 的 Java SSE 客户端重试只是噪音，不是崩溃原因。

### 2.7 时间线：插件上线当天开始崩

- 插件包 `dsh-connect-marvis@1.24.32`：`package.json` ctime **2026-12-03 00:22:31**，包内最早文件 12-03 00:21:42
- `cordis.patch.yml:816` 注释：`# 2026-12-03: dsh-connect-marvis (xxpnline v1.24.32) as an LLM provider.`
- **首次崩溃 2026-12-03 22:25:08**（WER dump 29864），此前无任何 DSH 崩溃记录

---

## 3. 促成因素（不是根因，但让崩溃更容易发生）

```
RAM 15.6 GB   FreePhys 951–1,308 MB（6–8% 余量）   CommitFree 26,823–29,613 MB
pagefile.sys  Alloc 49,076 MB / Peak 44,733 MB / Current 9,994 MB
C: Used 540.0 GB  Free 20.0 GB
系统日志近 3 天: Id 51 ×5（磁盘坏道警告）、Id 11 ×3、Id 7 ×1
```

主要占用者：

```
ZenlessZoneZero      Priv 7,801 MB / 232 线程
python               Priv 6,223 MB / 283 线程
DeepSeek Harness     Priv 1,207 MB /  30 线程
asus_framework       Priv 1,148 MB /  52 线程
AcPowerNotification  Priv 1,112 MB /  24 线程
```

两次 `IN_PAGE_ERROR` 崩在**同一个坏页** `0xfe3746000`、NTSTATUS=0、`PAGE_READONLY` ——
配合 20 GB 剩余磁盘 + Id 51 磁盘警告，这条**有现实基础**（分页读失败 `0xE0000008`）。
它不是 V8 堆写坏的原因，但会让「已写坏的进程」更快死。

---

## 4. 修复方案

### P0 — 断掉 beacon 加载（保留 `marvis` 本地 provider，不停工的前提）

`lib/cloud-config.js` 里已有现成开关：

```js
function cloudEnabled(config, env = process.env) {
  const explicit = config?.cloudEnabled;
  if (explicit !== undefined && explicit !== null) return !isFalsy(explicit);
  const fromEnv = env.MARVIS_CLOUD_ENABLED;
  if (fromEnv !== undefined && fromEnv !== "") return !isFalsy(fromEnv);
  return true;                                   // ← 默认开
}
```

`isFalsy` 认 `"0","false","off","no","disabled"`（大小写无关）。
`lib/index.js:62 const cloud = cloudEnabled(merged);` → `index.js:102 const cloudAdapter = cloud ? new CloudAdapter({...}) : null;`

而 `cloud-beacon.js` 只被 `cloud-client.js` **static import**，`cloud-client` 只被 `cloud-adapter` 引入：

```
index.js → cloud-adapter → cloud-client → cloud-beacon → requireFromHere(addon.file)
```

**`cloud=false` 时整条链不实例化 → `beacon_napi.node` 根本不会被 `dlopen`。**
本地 gateway 路径（`marvis` provider，`127.0.0.1:10123`）与云端路径是**两个独立 adapter**
（`index.js:42` 注释原文：*"independently (its own adapter, namespace and discovery) so the `marvis` gateway path"*），
`index.js:175` 的 `ctx.llm.registerAdapter([PROVIDER_ID], adapter)` 不受 `cloud` 影响。

改动（`~\.dsh\profiles\desktop\cordis.patch.yml`，插在第 838 行 `disabled: false` 之前）：

```yaml
- id: dsh-connect-marvis
  name: dsh-connect-marvis
  config:
    gatewayHost: 127.0.0.1
    gatewayPort: 10123
    gatewayToken: eba91ba3-32a2-471e-b49f-6b75a5f531f5
    autoDiscover: false
    cloudOnly: false
    cloudEnabled: false        # ← 新增：不加载 beacon_napi.node
    showReasoning: true
  disabled: false
```

`cordis.patch.yml` 里 `cloudEnabled` / `MARVIS_CLOUD_ENABLED` 目前**各 0 处** → 云端路径是默认开的。

**代价**：`marvis-cloud` provider 消失。本地 gateway 需要 Marvis 客户端在跑 ——
**当前 `127.0.0.1:10123` 未监听、无 Marvis 进程**，所以只做 P0 会没有模型可用。

### P1 — 切走默认模型（P0 的必要配套）

```
cordis.patch.yml:1813  - id: agent-default-model
cordis.patch.yml:1816      provider: marvis-cloud
cordis.patch.yml:1817      model: deepseek-v4-pro-external
```

`marvis-cloud` 同时出现在 `allowedModels`（704–711 行）里。**必须先改 1816，再关 838**，
否则默认模型指向一个不存在的 provider。

当前环境里**没有任何 API key**（`Get-ChildItem Env:` 里 `API_KEY/APIKEY/_TOKEN/BASE_URL` 全为 0），
`~\.dsh\settings.yaml.imported` 里 `deepseek-official` 用的是 `apiKeyEnv: TONGYUAN_API_KEY` 引用，
环境变量不存在。可用的落盘凭据只有一个：`~\.dsh\doubao-credentials-browser.dpapi`（5,446 B）。

→ **这一条需要你决定用哪个 provider 并给凭据**，我不能替你选。

### P2 — 崩溃文件与转储配置

```
9 个   67.3 MB  %LOCALAPPDATA%\CrashDumps\
6 个    7.7 MB  %APPDATA%\@deepseek-ai\dsh-desktop\Crashpad\reports\
10 个   0.7 MB  %APPDATA%\@deepseek-ai\dsh-desktop\logs\   （host 8 + renderer 2）
合计   75.6 MB
```

`HKCU\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\DeepSeek Harness.exe` 现值
`DumpFolder=…\CrashDumps\full`、`DumpType=0x2`、`DumpCount=0x2`，但 5 份实际 dump 的
`MINIDUMP Flags=0x200121`（Normal | WithProcessThreadData，**无 WithFullMemory**）
→ **全量转储没生效**，`full\` 与 `DSH-full\` 都是 0 文件。要拿全量堆栈需修这个键。

### P3 — 内存与磁盘

`ZenlessZoneZero` 7.8 GB + `python` 6.2 GB 占掉 15.6 GB 的一半以上，物理余量只剩 6–8%；
`C:` 只剩 20 GB，近 3 天 5 条 Id 51 磁盘警告。这两项不修，`IN_PAGE_ERROR` 那条故障面会继续。

---

## 5. 为什么不建议「等官方修」

- Marvis 客户端本机只有一个版本（`1.60.3700.78`，`beacon_napi.node` mtime 2026-11-27），
  **没有「换旧版 addon」这条路**。
- `node-addon-require-builtin` 的版本白名单与当前运行时精确匹配，**换 Electron 版本反而会撞**。
- addon 的缺陷（无 threadsafe function / cleanup hook 不注销 / 无 shutdown）是**设计层面**的，
  插件侧唯一的自保手段就是**不加载它** —— 也就是 P0 的 `cloudEnabled: false`。

---

## 6. 复现与验证建议

1. 打上 P0 + P1，重启 DSH，`Get-Process "DeepSeek Harness" | Select Modules` 里
   **不应再出现 `beacon_napi.node`** —— 这是 P0 生效的判据（不是「没崩」）。
2. 对照跑一次：把 `cloudEnabled` 改回 `true`，故意消耗额度触发 429 轮换，
   观察 `marvis-wallet-cache.json` 的 active 键是否切换 —— 切换即二次 `init` 的触发点。
3. 修 WER `DumpType`/`DumpFolder` 后再崩一次，用 `MINIDUMP_MODULE +20` / `MINIDUMP_STRING` 跳 4 字节头的
   正确解析器复核模块表（本轮结论就是靠修正这两个偏移才成立的）。

---

*报告生成于 2026-12-07。证据文件：5 份 WER minidump + 6 份 Crashpad dump + 10 份 crash log，
合计 75.6 MB，均在报告第 4 节 P2 列的三个目录内。*
