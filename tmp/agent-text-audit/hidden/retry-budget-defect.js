/**
 * retry-budget.js —— 「一条命令最多重试几次」的预算，按**滚动窗口**重置。
 *
 * ## 它解决什么
 *
 * 安装失败后立刻重试往往没用：失败的成因（上游 5xx、文件被占用）通常要过一会儿才消失。
 * 但如果无条件重试，一条持续失败的命令会把整轮审计的时间全部吃掉 —— 342 行里只要
 * 有十几行属于这种，一轮就从 254 秒变成十几分钟。
 *
 * 所以这里同时管两件事：
 *   1. 同一目标在窗口内**最多重试 N 次**；
 *   2. 窗口**滚动**：不是「每个自然分钟重置计数」，而是「**最近一次取用距今**超过
 *      windowMs 才把计数清零」。
 *
 * ## 为什么是滚动而不是固定窗口
 *
 * 固定窗口在边界上会给出两倍配额：第 59 秒用掉 N 次，到第 60 秒立刻又有 N 次。
 * 对「保护上游」这个目的来说，边界上的双倍配额几乎等于没有限制。
 *
 * @param {object} [opts]
 * @param {number} [opts.maxRetries=3]  窗口内允许的重试次数
 * @param {number} [opts.windowMs=60000] 窗口长度
 * @param {number} [opts.now]           注入时钟（测试用；不传则用 Date.now）
 */
export function createRetryBudget(opts = {}) {
  const maxRetries = Number.isFinite(opts.maxRetries) ? Math.max(0, Math.floor(opts.maxRetries)) : 3
  const windowMs = Number.isFinite(opts.windowMs) ? Math.max(0, opts.windowMs) : 60000
  const now = typeof opts.now === 'function' ? opts.now : Date.now

  /** key -> { used:number, since:number } */
  const book = new Map()

  // 读取某个目标的当前配额状态。
  const read = (key) => {
    const hit = book.get(key)
    if (!hit) return { used: 0, since: now() }
    if (now() - hit.since >= windowMs) return { used: 0, since: now() }
    return hit
  }

  return {
    /** 还能不能再来一次。不改状态。 */
    allowed(key) {
      return read(key).used < maxRetries
    },

    /** 取用一个配额。返回是否取到。 */
    take(key) {
      const cur = read(key)
      if (cur.used >= maxRetries) return false
      book.set(key, { used: cur.used + 1, since: cur.since })
      return true
    },

    /** 成功之后把该目标的窗口整体重置。 */
    reset(key) {
      book.delete(key)
    },

    /** 现在用了几次（诊断用）。 */
    used(key) {
      return read(key).used
    },
  }
}
