# 留在云端 v4pro 而不崩溃：把 beacon 原生模块隔离到子进程

**结论先行**：不需要关掉云端、不需要开客户端。用一个 **JS shim 冒充 `beacon_napi.node`**，
让真正的原生 addon 在**短命子进程**里每次拉起、产完 `uskey` 立即自杀——主进程永不 dlopen 它，
崩溃面就消失了。**已完成端到端验证：云端 HTTP 200，流式 38 帧，内容正确。**

- 落地位置 `C:\Users\20484\.dsh\marvis-beacon-shim\`
- 接线方式：用户级环境变量 `MARVIS_BEACON_ADDON` 指向 shim
- 实测成本：**每次 mint 约 145 ms**（p50），50 次连续零失败
- 唯一代价：见 §5「你必须知道的三件事」，其中一条是**模型槽位的既定行为，与本方案无关**

---

## 1. 为什么云端会崩，而本地不会

`dsh-connect-marvis` 有两条独立路径，只有云端那条加载原生模块：

```
lib/index.js:102   const cloudAdapter = cloud ? new CloudAdapter({...}) : null;
lib/index.js:175   track(ctx.llm.registerAdapter([PROVIDER_ID], adapter));   // 本地 gateway，独立

云端链：index.js → cloud-adapter.js → cloud-client.js → cloud-beacon.js
                                            └→ requireFromHere(addon.file)   ← 崩溃点
```

`cloud-beacon.js:67` 就是那一行：

```js
api = requireFromHere(addon.file);
```

`beacon_napi.node`（3,756,032 B）的 ABI 体检结果解释了为什么它会毒化宿主：

| 指标 | 值 | 含义 |
|---|---|---|
| `napi_create_threadsafe_function` | **0** | 不建 threadsafe-function 通道 |
| `napi_call_threadsafe_function` | **0** | 同上 |
| `napi_make_callback` | **0** | 从不在主线程外回调进 JS |
| `CreateThread` | 4 | 直接起 Win32 线程 |
| `napi_add_env_cleanup_hook` | 1 | 注册了清理钩子 |
| `napi_remove_env_cleanup_hook` | **0** | **从不注销** |

即：它自己起线程、自己持状态，却既不走 N-API 的线程安全通道，也不在 env 销毁时摘钩子。
这类 addon 一旦被反复 teardown / 重载（DSH 的 host 每次会话都要重建 LLM provider），
就在 V8 堆和 Node 环境上留下悬空引用——表现正是我们看到的四类故障：
`0xC0000005`（读/写未知地址）、`0xE0000008`（页内错误）、`0x80000003`（断点/CHECK 失败）、
`0xFFFF700x`（Node 主动 `process.abort()`）。

排除项（已核实，别再怀疑）：
- **不是版本不匹配**：运行时 `{"electron":"44.7.0","node":"24.21.0","v8":"15.2.124.28-electron.0","napi":"10","modules":"149"}`，
  与 `node-addon-require-builtin` 白名单精确对齐。
- **不是 Burp / 子进程 stderr**：`4294930433` 是 `0xFFFF7001`，冒号后那串全是子进程累积 stderr 被
  `const suffix = this.stderr.trim() === "" ? "" : ": " + this.stderr.trim()` 拼上去的，是噪音。
- **不是内存不足**：崩溃时 FreePhys 还有 951–1,308 MB，pagefile 才用了 49 GB 里的零头。

---

## 2. 方案：shim 冒充 addon

### 2.1 为什么可行（两条源码事实）

`lib/cloud-credentials.js` 的 `scanBeaconAddon()`：

```js
const override = beaconAddonOverride(env);
if (override) try {
  if (statSync(override).isFile()) return {
    file: override,                    // ← 原样使用，不做 join、不校验扩展名
    version: versionOfPath(override),
    nativeDir: dirname(override)
  };
} catch {}
```

`lib/cloud-beacon.js:67` 加载它用的是：

```js
const requireFromHere = createRequire(import.meta.url);
api = requireFromHere(addon.file);      // ← 普通 require，.cjs 一样能加载
```

**它只检查"是不是文件"，从不检查"是不是 .node"。** 所以一个 `.cjs` 可以顶上去。

唯一约束：路径里必须有一段匹配 `^\d+\.\d+` 的目录名，因为 `versionOfPath()` 拿它当
`clientVersion` 请求头（`cloud-client.js:67` 的 `clientVersionOf`）。所以目录名用 `1.60.3700.78`，
与真实 Marvis 版本一致。

### 2.2 shim 干了什么

```
DSH host 进程
  └─ require("…/1.60.3700.78/beacon_napi.cjs")     ← 纯 JS，零原生代码
       └─ getUskey(scene, busInfo)
            └─ execFileSync(node, [mint-worker.cjs], {input: job})
                 ├─ require(真 beacon_napi.node)    ← 原生模块只活在这里
                 ├─ init + setCommonParams + getUskey
                 ├─ writeSync(1, JSON)              ← 先落盘 stdout
                 └─ process.kill(self, "SIGKILL")   ← 跳过慢速拆卸
```

关键点：**worker 用 `SIGKILL` 自杀，而不是自然退出。**
实测自然退出的进程存活 824 ms，其中 addon 自己的拆卸占 ~675 ms；`SIGKILL` 把它压到 **147 ms**。
`execFileSync` 此时会抛异常，但 stdout 已经完整——shim 从 `e.stdout` 里取结果，那是成功路径而非失败路径。

### 2.3 三个必须处理的坑

| 坑 | 症状 | shim 里的处理 |
|---|---|---|
| `process.execPath` 在 host 里是 **Electron GUI exe** | 直接 spawn 会弹出第二个 DSH 窗口 | `nodeCommand()`：优先 `%ProgramFiles%\nodejs\node.exe`，回落 `process.execPath` + `ELECTRON_RUN_AS_NODE=1` |
| `SIGKILL` 让 `execFileSync` 抛异常 | 误判为失败 | `if (e.stdout.trim() !== "") raw = e.stdout` |
| addon 卸载慢但**加载快** | 每次 800 ms 就不能用了 | 强制绕过拆卸钩子 → 145 ms |

---

## 3. 验证记录（全部实测）

### 3.1 端到端：插件自身代码路径

用 `dsh-connect-marvis` 自己的 `CloudClient` + `mintTicket` + `readSse`，唯一变量是
`MARVIS_BEACON_ADDON` 指向 shim：

```json
{
  "prepMs": 156,
  "status": 200,
  "frames": 38,
  "finish": "stop",
  "reasoningChars": 160,
  "finalText": "收到，云端一切正常。",
  "marvisExtUskeyLen": 504,
  "totalMs": 2538
}
```

### 3.2 uskey 云端认可

`Ual-Access-MarvisExt` 里缺 uskey 会返回 **403 / code 4100404**。实测 200，说明 shim 产的票有效。

### 3.3 压力：50 次连续 mint

```json
{"n":50,"bad":0,"uskeyLens":[504],
 "ms":{"min":125,"p50":146,"p95":276,"max":305},"mainRssMB":87}
```

0 失败、长度恒 504、主进程 RSS 稳定在 87 MB（无泄漏）。

### 3.4 与 host 运行时对齐

在 `ELECTRON_RUN_AS_NODE=1` + Electron 44.7.0 下跑（= host 进程的真实模式）：

```
runtime: {"electron":"44.7.0","node":"24.21.0","execPath":"DeepSeek Harness.exe"}
nodeCommand: {"file":"C:\\Program Files\\nodejs\\node.exe","env":{}}
```

`execPath` 确实是 GUI exe，`nodeCommand()` 正确回落到了 `node.exe`。

---

## 4. 安装

```powershell
powershell -NoProfile -File "C:\Users\20484\.dsh\marvis-beacon-shim\install.ps1"
```

脚本做两件事：写用户级 `MARVIS_BEACON_ADDON`、广播 `WM_SETTINGCHANGE`。然后：

1. **完全退出 DSH**（托盘图标也要退，否则 env 不刷新）。
2. 重新启动。
3. 验证 host 里不再有原生模块：

```powershell
Get-Process "DeepSeek Harness" | ForEach-Object {
  $_.Modules | Where-Object ModuleName -like '*beacon*'
}
# 期望：没有任何输出
```

> 注：当前 PID 45824 仍加载着 `beacon_napi.node` + `qimei.dll`——那是**重启前的老进程**，
> 属于预期。重启后才会消失。

**卸载**：`install.ps1 -Remove`，重启即恢复原状（崩溃也会回来）。

---

## 5. 你必须知道的三件事

### 5.1 `deepseek-v4-pro-external` 本来就路由到 flash

这不是 shim 造成的。插件自带文档 `lib/cloud-models.js:34-40` 原文：

```js
{
  id: "deepseek-v4-pro-external",
  name: "DeepSeek V4 Pro",
  description: "实测路由到 deepseek-v4-1-flash-261017；推理与长文本较强。",
  contextWindow: 1e6,
  routedTo: "deepseek-v4-1-flash-261017"
}
```

我实测请求它，返回的 `model` 字段确实是 `deepseek-v4-1-flash-261017`。
Marvis 云端没有 `/v1/models` 端点（直连 GET 返回 404），槽位名与上游模型名是两层映射，
**你能选的只有槽位名，改不了它背后的上游模型**。想要真 v4pro 得另找 provider。

顺带：把上游 id 当槽位名发过去会被拒（HTTP 400 / code 4130001），
`REJECTED_UPSTREAM_IDS` 里列了四个，`resolveCloudModel()` 会提前拦截并给出该用哪个槽位。

### 5.2 每次 mint 多花 ~145 ms

一个 turn 通常 mint 1 次（`prepare()` 在 `cloud-client.js:247`，每次请求调一次）。
多轮对话里这点开销被 2 秒级的网络往返淹没。如果你觉得碍事，可以在 shim 里加一层
「uskey 缓存 + 过期时间」——但那会让票据在云端侧变旧，**我不建议**，因为
`busInfo` 里含每次请求新生成的 `conversationId` / `responseId` / `nonce`，
缓存后这些字段就对不上了。

### 5.3 Marvis 客户端升级会改变版本号

shim 目录名 `1.60.3700.78` 只是为了让 `versionOfPath()` 有东西可解析。
真 addon 的路径由 `findRealAddon()` 在运行时扫 `%ProgramFiles%\Tencent\Marvis\Application\*\win32-native\beacon_napi.node` 得到，
**所以客户端升级后 shim 不需要改**。只有当 Marvis 改了 addon 的文件名或目录结构时才需要重装。

---

## 6. 如果你想更彻底

shim 只是把崩溃面移出主进程。要连子进程都不启动，还有两条：

- **关云端**：`cordis.patch.yml` 里 `cloudEnabled: false`。但你已经说了要留在云端，所以不适用。
- **换 provider**：`deepseek-official` 那条的 `apiKeyEnv: TONGYUAN_API_KEY` 在本机不存在，
  且 `127.0.0.1:10123`（Marvis 本地 gateway）当前 TimeoutError——**没有任何可用备选**。
  这也是为什么 shim 是当前唯一能同时满足「云端 + 不崩溃」的办法。

---

## 附：文件清单

| 文件 | 作用 |
|---|---|
| `1.60.3700.78/beacon_napi.cjs` | 冒充 addon 的 JS shim（5,887 B） |
| `1.60.3700.78/mint-worker.cjs` | 真正加载 `.node` 的短命 worker（1,381 B） |
| `install.ps1` | 写环境变量 + 广播刷新 + 卸载开关 |
| `selftest.cjs` | shim 直测（不发网络请求） |
| `prod-e2e.cjs` | 手搓 HTTP 全链路 |
| `adapter-e2e.cjs` | **走插件自身 CloudClient 的完整流式对话** |
| `test-plugin-path.cjs` | 走插件 `mintTicket` + `buildHeaders` |
| `envcheck.cjs` | 验证环境变量在干净环境下能 require 成功 |
