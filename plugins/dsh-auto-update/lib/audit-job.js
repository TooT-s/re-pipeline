/**
 * 审计作业单例 —— 让「正在检查」成为 **Host 的事实**，而不是面板的本地状态。
 *
 * ## 为什么需要它
 *
 * 一次全量审计实测 **254 秒**（342 行，逐行联网比对上游）。而原来「检查中」
 * 只是 `client.js` 里的一个 `useState`：
 *
 *   · 关掉面板再打开 → 组件重新挂载 → `busy` 归 null → 按钮变回「立即检查」，
 *     可审计还在跑。用户点它 → 又发起一次 254 秒的审计。
 *   · 切一个会话再切回来 → 同上。用户报的「随便切一个会话点全局，按钮就会恢复
 *     为立即检查」就是这个。
 *   · 点「全部升级」→ `actions.apply` 内部又跑一次 `doAudit`，与面板那次**并发**，
 *     两条 342 行的循环同时写同一份 last-audit.json，界面看起来就是「卡住」。
 *
 * 修法不是把状态塞进 localStorage —— 那只是把客户端的猜测搬到另一处存储。
 * 真正的判据在 Host：**谁在跑、跑到第几行**只有执行者自己知道。所以这里维护
 * 一个进程内单例，`/status` 把它交出去，面板用它决定按钮文案，重挂载也不会丢。
 *
 * ## 并发语义
 *
 * 同一时刻**只允许一个**审计在跑。第二个调用方不是排队重跑，而是**加入**正在
 * 跑的那一次并拿它的结果（`joined: true`）。理由：
 *
 *   · 排队重跑会让「检查中」在界面上停留双倍时间，而且第二次几乎必然得到
 *     与第一次相同的结果（中间没有安装动作）。
 *   · 加入则语义清晰：你看到的进度就是这次实际发生的进度。
 *
 * 真正需要「重新查」的调用方应当显式传 `force`，并且自己承担第二次的时长。
 *
 * @param {(opts: object, onProgress: Function) => Promise<object>} runFn
 *   真正的审计实现。签名为 `(opts, onProgress) => result`。
 * @returns {{run: Function, snapshot: Function}}
 */
export function createAuditJob(runFn) {
  /** 当前正在跑的 Promise；null 表示空闲。 */
  let inflight = null
  /**
   * 本轮的中止器。每次 run 新建一个，abort() 时触发。
   *
   * 协作式：`runFn` 拿到它的 `signal`，在每行之间检查一次。已经发出的那行
   * 会自然跑完（行内有 90 秒硬超时），所以 abort 之后最多再等一行的时间。
   */
  let controller = null
  /**
   * 世代号：每开一轮 +1。
   *
   * 用途只有一个 —— 让**被取代的旧轮次**在收尾时闭嘴。用户「停止 → 再检查」时，
   * 旧轮的 worker 还在收尾（已发出的行各有 90 秒硬超时），它的 `finally` 若照常
   * 执行 `state.running = false; inflight = null`，就会把**刚开的新一轮**抹掉。
   * 加了这个号之后，旧轮次发现 `myGen !== generation` 就什么都不写。
   */
  let generation = 0
  let state = {
    running: false,
    startedAt: null,
    finishedAt: null,
    done: 0,
    total: 0,
    force: false,
    type: 'all',
    error: null,
    joinedCount: 0,
    aborted: false,
  }

  /**
   * 只读快照。**必须便宜**：面板每 1.5 秒轮询一次。
   * @returns {object} 面板判断按钮状态所需的全部信息。
   */
  const snapshot = () => ({
    running: state.running,
    startedAt: state.startedAt,
    finishedAt: state.finishedAt,
    done: state.done,
    total: state.total,
    force: state.force,
    type: state.type,
    error: state.error,
    // 已经跑了几秒：面板可以用它区分「刚开始」与「已经很久了」，
    // 而不是只会写「检查中」三个字。
    //
    // ⚠ 跑完之后必须钉在 `finishedAt`，不能继续用 `Date.now()`。
    // 2026-12-18 实测：状态快照里报 `elapsedMs: 7033966`（117 分钟），
    // 而那一轮真实墙钟只有几分钟 —— 因为 job 结束很久之后每次轮询仍在
    // 用「现在减开始」重新算。面板拿它显示「已跑 117 分钟」，读起来像
    // 卡死了，而它早就结束了。这是「读快照时顺带改写了事实」的典型形态：
    // 已结束的耗时是**历史事实**，不该随查询时间增长。
    elapsedMs: state.startedAt
      ? Math.max(0, (state.running ? Date.now() : (state.finishedAt || Date.now())) - state.startedAt)
      : 0,
    joinedCount: state.joinedCount,
    // 面板据此决定「停止」按钮该不该出现、以及点了之后怎么措辞。
    aborted: state.aborted === true,
    cancellable: state.running === true && state.aborted !== true,
  })

  /**
   * 跑一次审计，或加入正在跑的那一次。
   *
   * @param {object} opts - 透传给 `runFn` 的选项（`force` / `type` 等）。
   * @returns {Promise<{result: object, joined: boolean, error?: string}>}
   *   `joined: true` 表示这次调用没有发起新审计，拿到的是别人那次的结果。
   */
  const run = async (opts = {}) => {
    // ★ 已被中止的那一轮**不能等**。
    //
    // 2026-12-18 真机：「点检查 → 点停止 → 再点检查」会卡住，然后才继续执行。
    // 根因是这里无条件 `await inflight`：中止只是**发了信号**，被中止的那轮
    // 还有已发出的行在收尾（那是设计，各带 90 秒硬超时），于是再点检查就变成
    // 「先等上一轮跑完」——面板上表现为卡住，卡完才轮到新的那轮。
    //
    // 语义上：用户已经叫停，那一轮的结果他**明确表示不要了**；再点检查就该
    // 立刻开新的一轮，而不是去等一份被作废的答案。
    //
    // 实现约束：旧的 inflight 仍在跑，不能直接覆盖它 —— 否则旧那轮的 `finally`
    // 会把**新** job 的 state 写成「已结束」（`running=false, inflight=null`），
    // 新一轮就此被抹掉。所以用**世代号**（generation）隔离：每次开新一轮就 +1，
    // 旧轮次的 finally 发现自己的世代已经过期，就什么都不碰。
    const supersedeAborted = inflight !== null && state.aborted === true

    if (inflight !== null && !supersedeAborted) {
      state.joinedCount += 1
      // ★ force 必须被如实交代。
      //
      // 2026-12-11 真机实测：用户点「强制」，而定时任务那次 force=false 正在跑，
      // 于是请求并入它、拿到**全部命中缓存**的结论（响应里
      // `joined:true, sourceLookupsThisRun:0`）—— 用户以为自己强制刷新了，
      // 实际看到的是几分钟前的答案。这和「把追不到伪装成不用升」是同一类错：
      // 界面没说谎，但它也什么都没说。
      //
      // 这里不排队重跑（那会让「检查中」停留双倍时间，且第二次几乎必然得到
      // 相同结果 —— 中间没有安装动作）——而是把「force 没被满足」这个事实
      // 交出去，由面板写明「本次是合并结果，想真的忽略缓存请等它跑完再点」。
      const honored = opts.force !== true || state.force === true
      const result = await inflight
      return {
        result,
        joined: true,
        // 只在**真**发生降级时为 true：请求了 force、并入的却是不 force 的那次。
        forceUnmet: !honored,
        joinedForce: state.force === true,
      }
    }

    state = {
      running: true,
      startedAt: Date.now(),
      finishedAt: null,
      done: 0,
      total: 0,
      force: opts.force === true,
      type: String(opts.type || 'all'),
      error: null,
      joinedCount: 0,
      aborted: false,
      // 这一轮是被「上一轮被中止」挤出来的：面板可以据此说明「上一轮作废了」。
      ...(supersedeAborted ? { supersededAbortedRound: true } : {}),
    }
    controller = typeof AbortController === 'function' ? new AbortController() : null
    // 世代号：旧轮次的 finally 只有在「自己还是当前世代」时才有权改写 state。
    // 没有它，被中止那轮收尾时会把新一轮写成 running=false / inflight=null。
    const myGen = ++generation
    // 这一轮自己的 controller，避免旧轮次 finally 把新一轮的置空。
    const myController = controller
    let lastResult = null

    const myInflight = (async () => {
      try {
        lastResult = await runFn(
          { ...opts, ...(myController ? { signal: myController.signal } : {}) },
          (done, total) => {
            // 进度只影响展示，绝不能因为回调本身出错而弄坏审计。
            // 过期轮次的进度同样不许写 —— 否则新的那轮会被旧数字覆盖。
            if (myGen !== generation) return
            try {
              state.done = Number(done) || 0
              state.total = Number(total) || 0
            } catch { /* 忽略 */ }
          },
        )
        return lastResult
      } catch (error) {
        if (myGen === generation) state.error = String(error?.message ?? error)
        throw error
      } finally {
        // ★ 只有当前世代才有权收尾。过期轮次（被新一代取代的）什么都不碰。
        if (myGen === generation) {
          state.running = false
          state.finishedAt = Date.now()
          inflight = null
          controller = null
        }
      }
    })()
    inflight = myInflight

    try {
      const result = await myInflight
      return { result, joined: false }
    } catch (error) {
      // 审计失败也要把 state.error 带回去，否则面板只能显示一个空洞的
      // 「检查中」变回「立即检查」，用户无从知道是失败了还是没跑。
      return {
        result: lastResult, joined: false,
        ...(myGen === generation ? {} : { superseded: true }),
        error: state.error || String(error?.message ?? error),
      }
    }
  }

  /**
   * 请求中止当前这一轮审计。
   *
   * 语义是**协作式**：置 `state.aborted` 并 abort 那个 controller，`runFn` 在
   * 下一行开始前看到它就停下。已发出的那几行会跑完（各带 90 秒硬超时），
   * 因此 `snapshot().running` 不会立刻变 false —— 调用方不该假装它停了。
   *
   * 返回值如实说明「有没有一轮在跑」：
   *   `{ok:true, aborted:true}`  真的发出了中止请求
   *   `{ok:false, ...}`          当前没有在跑的审计，什么都没做
   * 不返回「已停止」—— 那是假的，停没停要看 running 何时变 false。
   */
  const abort = () => {
    if (inflight === null || state.running !== true) {
      return { ok: false, aborted: false, reason: '当前没有正在跑的审计' }
    }
    if (state.aborted === true) {
      return { ok: true, aborted: true, already: true, reason: '中止请求已发出，等已发出的那几行收尾' }
    }
    state.aborted = true
    // 只 abort **当前世代**的 controller。
    //
    // `controller` 是模块级变量，新一轮会把它换掉；而某个旧轮次的收尾代码
    // 若还持有旧引用就不能再碰它。这里读的是当下的那一个，正好对应当前世代。
    try { controller?.abort() } catch { /* abort 失败不该让调用方崩 */ }
    return { ok: true, aborted: true, already: false, reason: '已请求中止：正在跑的那几行会收尾，其余不再开始' }
  }

  return { run, snapshot, abort }
}
