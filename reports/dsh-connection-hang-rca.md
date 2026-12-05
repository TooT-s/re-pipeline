# DSH「运行一段时间后卡在正在连接中」根因分析

- 分析对象：`C:\Users\20484\AppData\Local\Programs\DeepSeek Harness\resources\app.asar`（209,083,008 B，mtime 2026-11-18 19:34:12）
- 版本事实（取自 `crash-*-host.log`）：`@deepseek-ai/dsh-desktop 0.2.2-rc.1`、`electron 44.7.0`、`node 24.21.0`
- 源码来源：asar 提取到 `%TEMP%\dsh-extract\dsh\node_modules\@deepseek-ai\`（8865 个文件 / 86.6 MB）
- 复现材料：`%TEMP%\dsh-conn\`（见文末第 9 节）

> 提取脚本把每个文件**整体右移 3 字节**（首 3 字符挪到末尾）。内容顺序不变，但直接 `import` 会 `SyntaxError`；复现前需 `t.slice(3) + t.slice(0,3)` 还原。文中行号对还原前后一致（3 字节内无换行）。

---

## 0. 结论

**根因不在网络、不在 LLM、不在会话存储，而在客户端的重连状态机：`ConnectionController.loop()` 用一次无超时、无 catch 的 `await failed` 等待"本轮 generation 收尾"。**

一旦某轮 generation 的 `source` 在 abort 之后不 settle，这行 `await` 就永久挂起。此时：

- `loop()` 静默死亡，但 `this.running` 仍是 `true`；
- 状态机停在 `connecting`，且 `emitState` 有去重 —— 再也不会发出新状态；
- `start()` 因为 `if (this.running) return` 直接早退，无法重启；
- `reconnect()` 只会 abort 已经 abort 过的 `this.current`，并置 `immediateRetry=true`，而该标志只在**循环下一次迭代顶部**被读取 —— 循环已经不动了，所以读不到。

于是"重连"通道本身死掉了。**唯一恢复途径是 `stop()` + `start()`，即释放 owner / 重载渲染进程**，这与用户观察到的"只能重启"完全吻合。

三个症状由同一根因连锁产生：

| 用户症状 | 直接原因 |
|---|---|
| 账户一直显示「正在连接中」 | `lastState` 冻结在 `connecting`，`emitState` 去重后再无新状态 |
| 所有历史会话读不出 | 没有 published generation → 所有 RPC 无载体 → `sessionQuery.listSessions()` 永不返回 |
| 当前任务卡死 | 在途 turn 的结果回包永远等不到；且客户端不再重连 |

---

## 1. 根因代码：`await failed` 是无界的

文件：`@deepseek-ai/dsh-client-connection/lib/client.node.js`

`loop()` 从 **:128** 开始。关键段（原样引用，`:175-213`）：

```js
const failed = new Promise((resolve) => {
    const settle = () => {
        if (gen === this.generation && !ac.signal.aborted) ac.abort();
        resolve();                       // ← 只有 source 的 then/catch 回调才会走到这里
    };
    Promise.resolve().then(() => this.source(ac.signal, reportReady)).then(() => {
        const error = new Error("connection generation ended");
        if (!sourceReady) rejectReady(error);
        rejectSourceLost(error);
        settle();
    }, (error) => {
        const failure = error instanceof Error ? error : new Error("connection generation failed", { cause: error });
        if (!sourceReady) rejectReady(failure);
        rejectSourceLost(failure);
        settle();
    });
});
try {
    const host = await Promise.race([waitForReady(ready, this.config, ac.signal), sourceLost]);
    if (ac.signal.aborted) throw new Error("generation aborted during readiness handshake");
    this.attempt = 0;
    this.emitState("connected");
    if (this.isGenerationActive(ac)) this.callSink(() => { this.sinks.onConnected?.(host); });
} catch (error) {
    if (!ac.signal.aborted) ac.abort(error);
}
await failed;                            // :212  ← 无超时、无 Promise.race、无 catch
if (!this.isRunning()) return;
if (manualAttempt) this.attempt = 0;
retry = true;
```

三个致命点：

1. **`:212 await failed;`** —— 只等 `source(...)` 的 then/catch。`source` 不 settle，这里就永不返回。整个循环体没有第二道超时。
2. **`await failed` 不在 `try` 里** —— `:128 async loop()` 的返回 promise 在 `:73 this.loop();` 处被丢弃，**没有 `.catch()`**。任何逃逸的 rejection 都会让 `loop()` 当场死亡而 `running` 仍为 `true`。
3. **`:85 reconnect()` 无法穿透**：

```js
reconnect() {
    if (!this.running) return;
    this.attempt = 0;
    this.immediateRetry = true;          // 只在循环下一轮顶部被读取
    this.emitState("connecting");        // lastState 已是 connecting → 被去重，无任何 UI 变化
    if (!this.isRunning()) return;
    this.current?.abort(MANUAL_RECONNECT);  // 该 signal 早已 aborted
    this.retryDelay?.abort(MANUAL_RECONNECT); // 该时机早已过去
}
```

`immediateRetry` 的唯一消费点在 `loop()` 顶部（`:165-167`）配合 `isRetryInterrupted()`（`:41`）。循环卡在 `:212`，标志永远读不到 —— **手动重连 100% 无效**。

`start()`（`:72`）的 `if (this.running) return` 同理，是这个 bug 无法自愈的最后一道锁。

---

## 2. 复现：用真实的 `ConnectionController`

脚本：`%TEMP%\dsh-conn\repro.mjs`
（`client.node.mjs` 是从 asar 还原并导出的真实类；`schemastery-shim.mjs` 只替身 `z.object/natural/number` 这三个 schema 调用）

假 source：第 1 次正常 connect 后断开（模拟一次掉线），第 2 次起**永不 settle 且忽略 abort**。

```
=== A. generation source ignores abort (the defect) ===
states: [ '12ms:connected', '12ms:onConnected', '75ms:connecting', '109ms:onReconnectRequested' ]
callsAfterHang: 2        // source 只被调用过 2 次
attemptAfterHang: 1
callsAfterReconnect: 2   // 调 reconnect() 后毫无变化
runningAfterReconnect: true
callsAfterRestartCall: 2 // 调 start() 也毫无变化
callsAtEnd: 2
verdict: STUCK — 时钟停在 109 ms，此后永不前进

=== B. control: generation source settles on abort ===
callsAtEnd: 7
states: [... '60ms:connecting', '76ms:onReconnectRequested', '435ms:onReconnectRequested',
         '793ms:onReconnectRequested', '901ms:onReconnectRequested', ... ]
verdict: RECOVERS — 持续无限重试
```

stderr 对照同样清楚：

- A：只打印一次 `[connection] connection lost, retry #1`、`generation is still not ready after 100ms`、`not ready within 300ms; cancelling generation`，**之后彻底安静**。
- B：每轮都重复打印这三行。

**结论：`source` 是否在 abort 后 settle，决定系统是"正常无限重试"还是"永久死锁"。没有中间态。**

---

## 3. 上游：generation 为什么不 settle

`source` 就是 `ClientRemoteEvents.runGeneration` → `pumpEvents`。

文件：`@deepseek-ai/dsh-api-gateway/lib/types/client/remote-events.js`（**可读源码**，:58 起）

```js
async pumpEvents(signal, ready) {
    ...
    const source = this.openStream(REMOTE_EVENT_STREAM_ENDPOINT, REMOTE_EVENT_STREAM_PAYLOAD, generationSignal);  // :64
    try {
        for await (const value of source) {
            if (clientId === undefined) {
                const opening = parseRemoteEventReady(value);
                clientId = opening.clientId;
                ready(opening.host);                       // :72 ← 不执行就永远 connecting
                continue;
            }
            ...
            const task = this.answer(frame, clientId, deliverySignal)
                .catch((error) => { if (!deliverySignal.aborted) failed.abort(error); })
                .finally(() => { active.delete(frame.eventId); tasks.delete(task); });
            tasks.add(task);                               // :87
        }
    }
    catch (error) { streamFailed = true; streamError = error; }
    finally {                                              // :103
        for (const controller of active.values()) {
            controller.abort(new Error('client api: Remote event generation ended'));
        }
        await Promise.allSettled(tasks);                   // :107 ← 又一个无界等待
    }
    ...
}
```

**`:107 await Promise.allSettled(tasks)` 没有超时。** 只要有一个 `answer()` 任务不可中断，`pumpEvents` 就永远不 settle → `runGeneration` 不 settle → `ConnectionController.loop()` 卡在 `:212 await failed` → 死锁成立。

`answer()`（:110）里能卡住的点：

```js
outcome = await this.dispatchWaterfall(target, frame, signal);   // ← Cordis waterfall，顺序 await 每个 listener
if (signal.aborted) return;
const response = await this.connection.rpc.call('/api', REMOTE_EVENT_RESULT_ENDPOINT, { args: result }, signal);
```

- `rpc.call` 是安全的：`createWebConnectionRpc.call()` 把 `signal` 直接交给 `fetch`（`dsh-client-connection/lib/client.node.js`），abort 会 reject。
- **`dispatchWaterfall` 不安全**：它把 `signal` 塞进 `request.signal` 交给 Cordis waterfall，然后 `await` listener 的返回值。**listener 不看 `request.signal` 就完全无法被打断。**

实测统计（`%TEMP%\dsh-conn\survey-listeners.cjs`，扫描全部 338 个包）：

```
total files with $on: 25; total $on sites: 63; without any signal mention: 57
```

**63 个 `$on(...)` 注册点里，57 个完全不看 signal。** 其中两个交互式 listener 实现是正确的（会随 abort settle）：

- `dsh-client-ui-approval/lib/client.js` 的 `answerApproval` —— `PendingApproval` 里 `request.signal.addEventListener('abort', onAbort, {once:true})`；
- `dsh-client-ui-user-questions/lib/client.js` 的 `answerQuestion` —— `createWaterfallRequest(deadline, claimSignal, ...)` 同样挂 abort。

其余 55 个目前多为同步 handler（`handleSessionAdded` / `handleSessionStatus` 之类），所以**当前不是每次都会踩中**；只要其中任何一个将来变成 `async` + awaits 且不理会 `request.signal`，就会立刻把这一轮 generation 钉死。这正是"跑一段时间才出现、且不可预测"的气味。

### 上游半边也复现了

脚本：`%TEMP%\dsh-conn\pump-repro.mjs`（`pumpEvents` 结构逐行照抄 `remote-events.js:58-133`，只替换四个 import 的 helper）

```
=== A. a waterfall listener ignores request.signal ===
settled: false
log: [ 'openStream($events)',
       'stream loop exited after abort',          ← 载波已正确关闭
       'finally: aborting 1 active, awaiting 1 task(s)' ]   ← 卡死在这里
verdict: NEVER SETTLED — pumpEvents hangs after abort

=== B. control: listener rejects on abort ===
settled: true
log: [ ..., 'finally: allSettled(tasks) returned' ]
verdict: settled (resolved)
```

注意 A 的日志：`stream loop exited after abort` —— **`$events` 载波本身是可中断的**，缺口纯粹在任务收尾。

载波侧已核验（`dsh-api-gateway/lib/client.node.js` 的 `open(endpoint, payload, signal, uplink)`）：

- `:205 signal.throwIfAborted();`（入口即拒绝已 abort 的 signal，没有"先 addEventListener 再漏掉已 abort"的经典竞态）
- `:216 const abort = () => { inbox.fail(signal.reason); }` + `signal.addEventListener("abort", abort, { once: true })`
- `:251 finally` 里 `await stream.pump.done` 只在有 uplink 时触发；`$events` 无 uplink，不走这条。

所以**不是**"WebSocket 没断"或"inbox.next() 永远 park"，这一点可以排除。

---

## 4. 触发条件

必要条件：**一次 generation 收尾时，至少有一个 `answer()` 任务不可中断。**

进入收尾的常见入口（都会走到 `finally :103` 的 `:107`）：

1. 连接掉线 / 主机重启 → socket close → `$events` 流失败 → `for await` 抛错 → `finally`；
2. **`generationReadyTimeoutMs`（默认 15000 ms）超时** → `ac.abort()` → 流 abort → `finally`；
3. 宿主侧 `cancel` 帧 / `active` controller abort；
4. 客户端 `$stream` 拆除、插件 dispose。

其中第 2 条最阴险：**它是"这一轮没能在 15 s 内 ready"的**惩罚**，而这个惩罚本身会进入一个无界等待。** 主机变慢（大会话加载、CPU 抢占、宿主 GC）时，超时概率上升；超时后又恰好有在途任务，就永久焊死。

结合现场证据，这条路径与用户经历高度一致：

- 会话规模极大：`~/.dsh\sessions` 单项目下 **339 个 canonical 日志 / 185.3 MB**，最大单文件 7.13 MB（805 帧 / 32.3 MB 明文）；
- 实测这些冷读本身**不是**瓶颈（最大单次 87 ms 解码、事件循环最长阻塞 58 ms、339 个日志头部遍历合计 21 ms）—— 所以不是"读会话把事件循环饿死"，但大负载会拉长 ready 时间，提高 15 s 超时的命中率；
- `MAX_MISSED_HEARTBEATS = 2` × `websocketHeartbeatIntervalMs = 2000` —— 服务端 4 s 内没有 pong/message 就会 `socket.terminate()`（`dsh-api-gateway/lib/index.js:301/375-391/717/763`）。事件循环一卡超过 4 s，连接就必被服务端掐断 → 又回到第 1 条入口。

**这是一个自增强回路：负载高 → ready 慢 → 15 s 超时或心跳被踢 → 收尾 → 若撞上不可中断任务 → 永死。**

---

## 5. 为什么"只有重启能救"

| 尝试手段 | 为什么无效 |
|---|---|
| 等自动重试 | `backoff` 逻辑只在 `loop()` 顶部跑；循环卡在 `:212` |
| 点 UI 的重连 | `reconnect()` 只 abort 已 abort 的 signal；`immediateRetry` 无人读取；`emitState("connecting")` 被 `lastState` 去重 |
| 再次 `start()` | `if (this.running) return`（`running` 仍为 `true`） |
| 切换会话 / 打开历史 | 所有 RPC 都需要 published generation；没有 → `sessionQuery.listSessions()` 永不返回，UI 表现为"读不出来"（不是报错） |
| **刷新页面 / 重启桌面端** | ✅ 有效 —— 重新 `installConnection().start()`，全新 controller |

---

## 6. 现场如何判断"是它"还是"host 真挂了"

host 的 HTTP 端点需要鉴权，裸探活一律 401，但**响应耗时**足以区分：

```powershell
curl.exe -m 3 -s -o NUL -w "%{http_code} %{time_total}s`n" http://127.0.0.1:5265/
```

- 返回 `401 0.0xx s` → **host 活着、事件循环是通的** → 卡在客户端状态机，就是本文这个 bug。
- 超时 / `000` → host 侧挂起（另一个问题，需查 `dsh-host-webserver` 与会话读路径）。

本次会话期间实测：`/`、`/api/sessions`、`/api/state`、`/api/version` 全部 401，耗时 0–135 ms —— 说明采样时 host 健康、故障未复现。

---

## 7. 修复建议

### 7.1 必做：给 generation 收尾加超时（核心）

`dsh-client-connection/lib/client.node.js:212`

```js
// before
await failed;

// after
const teardownGraceMs = this.config.teardownGraceMs ?? 5000;
const settled = await Promise.race([
    failed.then(() => true),
    new Promise((resolve) => { setTimeout(() => resolve(false), teardownGraceMs).unref?.(); }),
]);
if (!settled) {
    console.error(`[connection] generation teardown exceeded ${teardownGraceMs}ms; abandoning generation`);
    if (this.current === ac) this.current = null;
}
if (!this.isRunning()) return;
```

配套：在 `ConnectionRecoveryConfigSchema` 增加 `teardownGraceMs`（natural, min 1, default 5000），与已有的 `generationReadyTimeoutMs` 对称 —— **现在的超时只保护"变 ready"，不保护"收尾"，这是设计上的不对称。**

### 7.2 必做：让 `loop()` 不会静默死亡

`:73 this.loop();` → 

```js
this.loop().catch((error) => {
    console.error('[connection] loop crashed:', error);
}).finally(() => {
    // 若 loop 已退出但 running 还是 true，解锁 start()
    if (this.running && !this._loopAlive) this.running = false;
});
```

或在 `loop()` 外层包 `try { ... } finally { if (!this.isRunning()) return; this.running = false; }`。

**当前 `this.loop()` 返回的 promise 被完全丢弃，任何逃逸的 rejection 都会让状态机变成僵尸 —— 这是这个 bug 之所以"永不自愈"的放大器。**

### 7.3 必做：`pumpEvents` 的 `tasks` 收尾加超时

`dsh-api-gateway/lib/types/client/remote-events.js:107`

```js
// before
await Promise.allSettled(tasks);

// after
const drained = await Promise.race([
    Promise.allSettled(tasks).then(() => true),
    new Promise((resolve) => { setTimeout(() => resolve(false), TASK_DRAIN_MS).unref?.(); }),
]);
if (!drained) {
    console.error(`client api: ${tasks.size} Remote event task(s) did not drain after ${TASK_DRAIN_MS}ms`);
}
```

### 7.4 推荐：让 `dispatchWaterfall` 对所有 listener 强制可中断

一处改动关掉整类问题，不必逐个修 57 个 listener：

```js
const value = await Promise.race([
    privateEvents(target).waterfall(target, this.eventKey(frame.event), request, () => Promise.resolve(REMOTE_EVENT_NEXT)),
    new Promise((_resolve, reject) => {
        if (signal.aborted) return reject(signal.reason);
        signal.addEventListener('abort', () => reject(signal.reason), { once: true });
    }),
]);
```

### 7.5 推荐：`reconnect()` 增加"僵尸检测"

```js
reconnect() {
    if (!this.running) return;
    // 循环已卡在收尾阶段：只有 stop()+start() 能救
    if (this.current?.signal.aborted && Date.now() - this.generationStartedAt > (this.config.teardownGraceMs ?? 5000)) {
        this.stop();
        this.start();
        return;
    }
    ... 原有逻辑
}
```

这样 UI 上的"重连"按钮在僵尸态下也能真的生效，用户不必重启。

---

## 8. 归纳：一句话的 bug 描述

> `ConnectionController.loop()` 用无超时的 `await failed` 等待 generation 收尾，而 `pumpEvents` 的 `finally` 又用无超时的 `await Promise.allSettled(tasks)` 等待所有 forwarded-event 任务。两处无界等待串联后，只要有一个不尊重 `request.signal` 的 Cordis listener 尚未返回，整个重连状态机就会永久停摆：`running` 保持为 `true`，`start()` 早退、`reconnect()` 空转、`emitState` 去重，UI 永远停在"正在连接中"，所有依赖 published generation 的 RPC（含历史会话列表）静默挂起。

---

## 9. 复现材料清单（`%TEMP%\dsh-conn\`）

| 文件 | 作用 |
|---|---|
| `client.node.mjs` | `dsh-client-connection/lib/client.node.js` 的还原副本（`slice(3)+slice(0,3)`），额外导出 `ConnectionController`、`resolveConnectionConfig` |
| `schemastery-shim.mjs` | 最小 schema 替身，只为让真实类能加载 |
| `repro.mjs` | **§2 的复现**：用真实 `ConnectionController` 演示永久 `connecting` + `reconnect()`/`start()` 失效，对照组正常重试 |
| `pump-repro.mjs` | **§3 的复现**：`pumpEvents` 结构逐行照抄，演示 abort 后 `allSettled(tasks)` 永挂、载波本身正常退出 |
| `survey-listeners.cjs` | 统计 338 个包里 `$on(...)` 注册点是否处理 `request.signal`（63 中 57 个不处理） |
| `answer-probe.cjs` | 核验审批/提问两个交互式 listener 已正确实现 abort |
| `mux-open-probe.cjs` | 核验 `$events` 载波 `open()` 的 abort 接线（入口 `throwIfAborted` + `inbox.fail`），排除"流不可中断"假设 |

另有一份已排除的假设，附测量数据备查：`%TEMP%\dsh-sessprobe.mjs` —— 证明 185.3 MB / 339 个会话日志的冷读不是事件循环瓶颈（最大 87 ms 解码、最长阻塞 58 ms、339 个头部遍历 21 ms），`ZSTD_DECODE_YIELD_INTERVAL_MS=500` 与 `COLD_LOG_MEMO_MAX_ENTRIES=2` 在真实语料规模下不构成问题。

---

## 附：本次未闭环的两点（如实记录）

1. **未抓到线上实例的栈**。本次会话期间故障未复现（host 全程健康），上述结论建立在真实代码 + 真实类复现之上，而非线上现场。建议按 7.2 加一条 watchdog 日志，让下次复现能直接落证据。
2. **未定位到具体是哪一个 listener 卡住**。已证明机制成立（`pumpEvents` 复现），并统计出 57/63 个注册点不看 signal，但没能在线上确认是哪一次具体事件。这一点不影响根因判定 —— 7.4 的修复对整个类别一次性生效。
