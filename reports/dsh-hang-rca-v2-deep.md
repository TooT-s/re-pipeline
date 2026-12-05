# DSH 卡死根因（深度版）— 一次瞬时故障如何变成“只能重启”

> 审计对象：`@deepseek-ai/dsh-desktop 0.2.2-rc.1`（Electron 44.7.0 / Node 24.21）从
> `app.asar` 提取的只读源码快照 `C:\Users\20484\AppData\Local\Temp\dsh-src\dsh\dsh`
> （20,056 文件 / 194 MB / 336 个 `@deepseek-ai/*` 包，偏移自校验 shift=3，667/667
> `package.json` 合法）。
> 运行：`RUN-20261120T194500Z-a7b3c9`，5 个冷审计切片 + 本机静态验证。
> **本文所有行号以随包发布的 `lib/*.js` 为准**（那是真正执行的代码）；只有 `dsh-client-connection`
> 与 `dsh-api-gateway` 会同时标注 `src/*.ts` 以便定位。

---

## 0. 一句话结论

不是“某个 await 忘了加超时”，而是**七个“无重置路径的缓存/闩”**：任何一次瞬时 I/O 失败
（`EPERM`/`EBUSY`/`EMFILE`）、任何一次 WS 断连时正好有事件在途、任何一次事件循环卡顿超过
4 秒，都会把一个 **rejected promise、一个卡住的 generation、一个永不清空的 single-flight
闩** 永久固化在进程里；而所有自愈入口（UI 的“立即重连”、重连后的 `onConnected`）恰好都
挂在同一条已经死掉的链上 —— 所以只有重启能恢复。

---

## 1. 完整因果链（九个环节，全部有代码位点）

```
① 事件循环忙 / 网络闪断
      ↓
② 服务端心跳 4 s 收不到 pong → socket.terminate()
      │   api-gateway/lib/index.js:301 (MAX_MISSED_HEARTBEATS=2)
      │   api-gateway/lib/index.js:717 (interval 2000 ms)
      │   api-gateway/lib/index.js:375-391 (startHeartbeat)
      ↓
③ 此刻正在途中的 Remote Event（工具调用 / LLM 回答 / 审批）失去唯一应答者
      ↓
④ removeRemoteEventClient() 只删投递、**不 settle 该事件**
      │   api-gateway/lib/index.js:1161-1166   ← 本章 keystone
      ↓
⑤ Host 侧那次 dispatch 的 Promise 永不 resolve；pendingRemoteEvents 无上限累积
      │   api-gateway/lib/index.js:775
      ↓
⑥ 客户端 pumpEvents 的收尾 await Promise.allSettled(tasks) 永不返回
      │   api-gateway/lib/types/client/remote-events.js:107
      ↓
⑦ ConnectionController.loop() 停在无期限 await failed → 循环静默死亡
      │   client-connection/lib/client.node.js:212
      │   running 仍为 true → start() 早退 (:70-74)，reconnect() 是空操作 (:84-92)
      ↓
⑧ UI 永远显示“重新连接中”；onConnected 再也不触发
      │   dsh-client-ui-settings-general/lib/client.js (i18n connection.connecting)
      ↓
⑨ 所有依赖 onConnected 自愈的东西一起永久失效
      │   会话列表闩死：api-session-controller/.../sessions/manager.js:390 / 655
      │   会话持久化：session-persistence-jsonl/lib/index.js:3536（rejected 固化）
      ↓
     只有重启（新进程）能清除以上全部状态
```

**关键点：第 ④ 步是整条链的枢纽。** 它不需要任何外部异常输入 —— 只要“断连时正好有事件在途”
就会发生，而第 ② 步保证断连一定会发生（事件循环一忙就触发）。

---

## 2. 缺陷清单

### D1 — Host 侧：客户端断连不结算在途事件（keystone）
**位置**：`dsh-api-gateway/lib/index.js:1161-1166`（源码 `src/index.ts:734-738`）
```js
removeRemoteEventClient(client) {
    this.remoteEventClients.delete(client.id);
    for (const pending of [...client.deliveries.values()]) this.removeRemoteEventDelivery(pending, client);
    client.queue.end();
}                       // ← 没有任何 pending.source.resolve/reject
```
- 唯一调用点是客户端事件流的 `finally`（`:1054`），即**每次断连都会走这里**。
- 对比 `settleRemoteEvent` (:740/1140) 与 `cancelRemoteEvent` (:745/1148)：只有“收到结果”或
  “显式取消”才结算；**断连两者都不是**。
- `pendingRemoteEvents`（`:775`）无 TTL、无上限、无过期扫描（`:871` 只是列举）。
- **后果**：Host 侧等待客户端应答的 Promise 永不 settle → 一个 turn 从此永久挂起，且每次断连
  泄漏一条 pending 记录。
- **可信度**：confirmed（代码路径唯一、无兜底分支）。

### D2 — 客户端：状态机死在无期限 await，且无法从外部重启
**位置**：`dsh-client-connection/lib/client.node.js:212` `await failed;`
- `failed` 只在 `this.source(ac.signal, reportReady)` settle 时 resolve；上游被 D1 卡住则永不 settle。
- `:209-211` 的 `catch` 只 `ac.abort(error)`，**不覆盖 :212**。
- `start()` `:70-74` 是 `if (this.running) return` —— 循环死后 `running` 仍为 `true`，**start 无法复活**。
- `reconnect()` `:84-92` 只做 `attempt=0 / immediateRetry=true / abort(已 abort 的 controller)`；
  `immediateRetry` 只在**下一轮迭代顶部**被读取，而迭代永远不会来。
- **后果**：UI 上的“连接异常，点击立即重连”是**空操作**；状态机停在 `connecting` 且
  `emitState` 去重（`:219-223`）保证 UI 连一次状态变更都收不到。
- **可信度**：confirmed（已用真实 `ConnectionController` 复现，见 §4）。

### D3 — 客户端上游：收尾等待无上限
**位置**：`dsh-api-gateway/lib/types/client/remote-events.js:107` `await Promise.allSettled(tasks)`
- `tasks` 靠每个 task 自己的 `.finally` 自清（`:87` 附近），任一 `answer()` 不 settle 即永挂。
- `answer()`（`:110`）内部 `await this.connection.rpc.call(...)` 与 `dispatchWaterfall` 都不带超时。
- **后果**：把 D1 的 Host 侧悬挂精确地传导成 D2 的循环死亡。
- **可信度**：confirmed（已用照抄结构的 `pump-repro` 复现：`settled:false`）。

### D4 — 持久化：rejected promise 被永久缓存（**无任何重置路径**）
**位置**：`dsh-session-persistence-jsonl/lib/index.js:3536-3537`（`src/index.ts:1696`）
```js
ensureRootEncoding() {
    this.rootEncodingCheck ??= this.checkRootEncoding();
    return this.rootEncodingCheck;
}
```
- `??=` 缓存的是 **promise 本身**；若它 reject，之后每次调用都拿到同一个 rejected promise。
- 全文件对 `rootEncodingCheck` 只有三处引用（`:2416` 声明、`:3536` 写入、`:3537` 读取）——
  **没有任何 `= void 0` / 重试 / finally 清理**。
- 而 `listArtifacts` 的**第一行**就是 `await this.ensureRootEncoding()`（`:3112`）。
- **后果**：一次 `EPERM`/`EBUSY`/`EMFILE`（杀软、索引器、正在被替换的目录）发生在错误时刻，
  即可让**整个会话持久化层在本进程内永久不可用**；客户端重连不会重置它（它是 Host 实例字段），
  只有重启。
- **可信度**：confirmed（代码上无重置路径）。这条独立于连接层，单独就能造成“历史会话全读不出”。

### D5 — 持久化：列表“全或无”，且豁免名单漏了四条
**位置**：`dsh-session-persistence-jsonl/lib/index.js:3133`、`:2364`、`:3077`
```js
for (const outcome of headers) {
    if (outcome.status === "rejected") throw outcome.reason;   // :3133
```
- `:3123` 只豁免 `SessionFormatUnsupportedError` 与 `SessionPersistenceCorruptionError`（**损坏日志是被
  安全跳过的**，这点我第一轮猜错了，已纠正）。
- 四类 `Error` 逃过豁免：retired header 字段、版本不一致、重复 id、身份不符 → 整张列表 500。
- 任意 errno（`EACCES/EPERM/EBUSY/EIO/EMFILE`）同样直达 `:3133`。
- **可信度**：confirmed（代码直读）。

### D6 — 查询：打开单个会话前先做全量列举
**位置**：`dsh-session-query/lib/index.js:138`
```js
const listed = (await listPersisted(persistence, signal)).find((snapshot) => snapshot.header.id === sessionId);
```
- 打开**一个**冷会话详情，必须先 `persistence.list()` 遍历全部 339 个产物（每个 open+read+stat）。
- 配合 D5：一个坏产物 ⇒ **列表和所有详情一起不可读**（症状 ② 的完整闭环）。
- 成本：本机实测全量列举 21 ms（并发 3，339 文件），不致命，但每次点击都付一次。
- **可信度**：confirmed（运行时 `lib` 与审计的 `src/corpus.ts:108` 同构）。

### D7 — 持久化：写路径的 fsync 与 drain 闩无期限
**位置**：`dsh-session-persistence-jsonl/src/index.ts`（`draining ??=` 闩 + fsync 无 deadline，见
agent-8 报告 F-05/F-06）
- 一次卡住的 `fsync` 焊死 chain / flushAll / close，且闩只在 close 末尾释放。
- **后果**：会话进入“永久不可写”，表现为任务卡死但无报错。
- **可信度**：likely（未在 runtime 行级复核）。

### D8 — 持久化：迁移验证 Worker 无超时 + 进程级单例许可
**位置**：`dsh-session-persistence-jsonl/src/migration-verifier.ts:141`（agent-8 F-03）
- 2 个许可、进程级单例；一个既不退出也不报错的 worker 永久占许可。
- **后果**：旧格式历史会话**挂起不报错**（正好是“读不出来”的另一种形态）。
- **可信度**：likely（`lib/worker.cjs` 577 KB 未读，运行时行为未验证）。

### D9 — 客户端 UI：会话列表被 single-flight 闩死
**位置**：`dsh-api-session-controller/lib/types/client/sessions/manager.js:330-395`
```js
this.listInflight = (async () => {
    try { const result = await this.remote.session.list({});   // :332 —— 没有 signal
    ...
    finally { if (this.listMutations === mutations) { this.listInflight = null; } }   // :390
})();
```
- `listInflight` 只在 `finally` 清空，而 `finally` 只在内部 await 落定时才运行。
- `:332` 的 `session.list({})` **不传 signal** → 这个 RPC 一旦挂住就永远不可取消。
- 唯一解锁路径是 `handleConnected()`（`:651-656`：`listMutations=null; listInflight=null; refreshList()`），
  由 `onConnected` 驱动 —— 正是 D2 里死掉的那条链。
- **后果**：即使底层 RPC 之后能通，列表也不会再发一次请求。**这是“只有重启能救”的第二层原因。**
- **可信度**：confirmed（代码直读；`dispose()` `:130` 是唯一另一处重置，即整体拆除）。

### D10 — unary 通道端到端无期限 + 渲染进程 6 连接上限
**位置**：
- `dsh-client-connection/src/client/rpc.ts:49`：`await send(route, { method:'POST', ..., signal })` —— 无超时；`signal === undefined` 时**完全没有 abort**。
- `dsh-client-connection/src/http-bridge.ts:97`：`const response = await apiHandler.fetch(request, peer)` 之后才 `res.writeHead(...)` —— 响应头在 handler 返回前不写，客户端没有任何“已受理”信号。
- `dsh-client-connection/src/rpc-host.ts:342`：`await handler(endpoint, message.payload, request.signal, peer)` —— 只有**客户端断开**才会 abort。
- **后果**：客户端不超时 × 服务端不结束 = socket 永久占用。渲染进程是 Chromium，同源 HTTP/1.1
  每 host 6 条连接；占满后**所有新 RPC 在浏览器里静默排队**（不发、不报错、不超时）——
  这就是“任务卡死且没有任何错误提示”的最后一环。
- **可信度**：likely（机制已代码确认；“6 条用完”未实测）。

### D11 — 心跳自增强回路
**位置**：`dsh-api-gateway/lib/index.js:301 / 717 / 375-391`
- 2000 ms × 2 = 约 4–6 秒收不到 pong 就 `socket.terminate()`，而 pong 由**同一个事件循环**上的 JS 产生。
- 事件循环一忙（大 JSON 解析、GC、同步解压）→ 误判死链 → 踢人 → 客户端立刻重开并**重读整页** →
  更忙 → 再踢。符合“运行数小时后整体劣化”。
- **可信度**：likely（参数与代码确认；实际抖动幅度未测）。

---

## 3. 已排除的方向（附反证，避免重复劳动）

| 候选 | 结论 | 反证 |
|---|---|---|
| 内存慢泄漏 | **否** | 主机进程 90 s 采样 `1062→1133→1291→1319→825→711 MB`，GC 锯齿，非单调 |
| socket / handle 泄漏 | **否** | `1271 handles / 20 threads` 稳定；TCP 仅 1 Listen + 4 Established；全系统 `CloseWait=3` |
| 损坏日志炸掉整个列表 | **否** | `:3123` 把 `SessionPersistenceCorruptionError` 列为豁免并 `continue`（我第一轮的猜测错了） |
| 冷读解码饿死事件循环 | **否** | 最大 7.13 MB / 805 帧 decode 63 ms；全量 339 文件首帧检查 21 ms；单次最长阻塞 58 ms |
| `COLD_LOG_MEMO_MAX_ENTRIES=2` 缓存过小 | **否** | 同上，重读成本 40–87 ms，不构成症状 |
| `dsh-host-webserver` 内含独立根因 | **否** | 全包无定时器、无重试、无超时 API；仅放大（WS-F1：`:614/:281/:469` 无截止时间） |
| gzip 背压 / flushHeaders 帧错位 / upgrade socket 清理 | **否** | 清理路径完整；背压 await 有 close 兜底（agent-10 R-1~R-6） |
| 重连风暴 | **否** | 退避封顶 10 s，无风暴（agent-11 F-07） |

---

## 4. 我做的两个复现（真实代码，非伪代码）

**A. 真实 `ConnectionController`**（`%TEMP%\dsh-conn\repro.mjs`）
- 假 source：第 1 次正常（10 ms ready、60 ms resolve，模拟一次断链），第 2 次起永不 settle 且忽略 abort。
- 结果：`states = ['12ms:connected','12ms:onConnected','75ms:connecting','109ms:onReconnectRequested']`，
  之后**时钟停在 109 ms 永不前进**，`callsAtEnd=2`；调用 `reconnect()` 后 `calls` 仍为 2；
  再调 `start()` 仍为 2 → 状态机彻底死锁。
- 对照（abort 时 resolve）：`callsAtEnd=7`，9 次 `onReconnectRequested` → 正常无限重试。

**B. `pumpEvents` 结构复现**（`%TEMP%\dsh-conn\pump-repro.mjs`，逐行照抄 `remote-events.js:58-133`）
- 挂住的 listener：`settled:false`，日志 `['openStream($events)','stream loop exited after abort','finally: aborting 1 active, awaiting 1 task(s)']`
  → **载波已正确关闭，卡在 `allSettled`**（证明缺口在任务收尾，不在 WebSocket 载波）。
- 对照：`settled:true`，多一行 `finally: allSettled(tasks) returned`。

---

## 5. 线上如何判定：你现在遇到的是哪一层

按顺序做，每步都能把范围砍一半：

1. **`curl -m 3 -o NUL -w "%{http_code} %{time_total}" http://127.0.0.1:5265/`**
   - 快返回 401（<200 ms）→ Host 事件循环活着，问题在客户端状态机（D2/D3/D9）。
   - 超时（3 s 不返回）→ Host 侧卡住（D1/D7/D8）。
2. **任务管理器看 host 进程句柄/线程**（本次实测正常态：`~1270 handles / 20 threads`）。
   若句柄持续单调增长 → 走 D1 的 `pendingRemoteEvents` 累积。
3. **看 `.dsh\sessions` 是否还能被读**：若“列表空 + 详情也空”但 TCP 健康 → 优先怀疑 D4（rejected 固化）。
4. **点一次 UI 的“立即重连”**：状态毫无变化就是 D2（`reconnect()` 空操作）的铁证。

---

## 6. 修复优先级（按“能否消除永久性”排序）

| 优先级 | 位点 | 最小改动 | 消除什么 |
|---|---|---|---|
| **P0** | `api-gateway/lib/index.js:1161-1166` | 在 `removeRemoteEventClient` 末尾对 `client.deliveries` 里每个 pending 调 `settleRemoteEvent(pending, {kind:'next'})` 或 `cancelRemoteEvent(pending, ...)` | **整条链的枢纽**；同时止住 `pendingRemoteEvents` 无界增长 |
| **P0** | `session-persistence-jsonl/lib/index.js:3536` | `??=` 改成“成功后缓存、失败即丢弃”：`this.rootEncodingCheck ??= this.checkRootEncoding().catch(e => { this.rootEncodingCheck = void 0; throw e })` | 一次瞬时 `EPERM` 不再毒化整个进程 |
| **P1** | `client-connection/lib/client.node.js:212` | 加 `teardownGraceMs`（默认 5000）的 `Promise.race([failed, timeout])`，超时后 `ac.abort()` 并强制下一轮迭代 | 循环不再能静默死亡 |
| **P1** | 同上 `:70-74` | `this.loop().catch(err => { this.running = false })` | 任何未捕获 rejection 不再把 `running` 焊在 true |
| **P1** | `remote-events.js:107` | `Promise.allSettled` 加 drain 超时（如 10 s），超时只记日志不放行 | 收尾不再无限期 |
| **P1** | `manager.js:332` | `session.list({})` 传入 signal（与 `search()` 一致） | 挂住的列表 RPC 可被取消 |
| **P2** | `session-persistence-jsonl/lib/index.js:3133` | 逐产物 `try/catch`，失败降级为 `skipped`，列表返回 `partial:true` | 一个坏产物只损失一行 |
| **P2** | `session-query/lib/index.js:138` | 用 `persistence.stat(sessionId, {signal})` 替代全量 `listPersisted().find()` | 去掉 O(N) 前缀，D6 消解 |
| **P2** | `http-bridge.ts:97` | handler 开始前 `res.writeHead(200, {'content-type':'application/json'})` + `flushHeaders()`，或包一层 `Promise.race` 超时 | 客户端能区分“受理中”与“死掉”，连接池不再被静默占满 |
| **P3** | `api-gateway/lib/index.js:301/717` | 心跳阈值按事件循环延迟自适应（如 `max(2, ceil(loopLagMs/2000)+2)`） | 断掉 D11 的自增强回路 |

---

## 7. 材料与方法

- 源码：`C:\Users\20484\AppData\Local\Temp\dsh-src\dsh\dsh`（见同目录 `README.md` 说明偏移与 ESM 陷阱）。
- 冷审计报告（5 份，全部有 file:line）：
  `C:\Users\20484\.dsh\audit-runs\RUN-20261120T194500Z-a7b3c9\reports\`
  - `c4c017f6-…md` api-gateway（AGW-01/02/04/05）
  - `32d962f4-…md` session-persistence-jsonl（F-01/F-02/F-03/F-05/F-06）
  - `49a5c272-…md` session-query（F1–F7）
  - `b346bc97-…md` host-webserver（WS-F1…F5 + 6 条否证）
  - `f7fec341-…md` client-connection（F-01/F-03/F-04）
- 本机验证：`ConnectionController` 与 `pumpEvents` 两个可执行复现；进程 90 s 采样；TCP/句柄普查。
- 未闭环（诚实标注）：**没有抓到一个线上故障态的调用栈**；D10 的“6 连接用满”未实测；
  D7/D8 的运行时行为未验证（`lib/worker.cjs` 未读）。
