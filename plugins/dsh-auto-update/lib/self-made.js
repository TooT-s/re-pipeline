/**
 * 「能不能标成自研/本机自有」的判据 —— 单一实现。
 *
 * ── 为什么是独立模块，而不是 client.js 里的一个局部函数 ────────────────────
 *
 * 这条判据有两个调用点：行内的「标为自研」按钮，和批量工具栏的「标为自研 N」。
 * 两处各写一份必然漂移，而漂移的表现不是崩溃，是**只有一部分行能批量标**——
 * 这种缺陷在界面上看不出来，只有逐条比对才发现。
 *
 * 更关键的是：写错的代价不可逆。`record-source` 落盘后
 * `probeLocal` 的 `applyOverride` 会让这一行**再也不会去反查上游**，
 * 所以「有上游的行被标成自研」= 用一个假结论永久换掉一个真事实。
 * 这条判据必须有可注入的对照，不能只靠源码里那句话。
 *
 * client.js 被当脚本文本执行（`window.__ModuleLoader__.load`），没有模块解析，
 * 不能 `import`。所以真正的实现放在这里，client.js 里那份是它的**逐字副本**，
 * 由 `tmp/gate_auto_update.mjs` 断言两者行为一致 —— 副本漂移会立刻变红。
 */

/**
 * 把上游坐标归一成 `owner/repo`；不合形状返回 null。
 *
 * 归一化本身就是判据的一部分：`github:owner/repo`、`owner/repo.git`、
 * `owner/repo/` 都是同一个上游。只判「字符串非空」会把形状不对的垃圾值
 * （例如一句人话、半个 URL）当成有效坐标，于是那条本来该标的行永远标不了。
 */
export function bareRepo(v) {
  const t = String(v || '').trim()
  if (!t) return null
  const m = /^(?:github:)?([\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/.exec(t)
  return m ? m[1].toLowerCase() : null
}

/**
 * 这些 verdict 都表示「没有可追的上游」，可以让人工标成「自研」。
 *
 * `market` **不在其中**：它有商品页，标成自研会把已有的事实掩盖掉。
 * `found` 也不在：那是已经查到上游了。
 */
export const SELF_MADE_VERDICTS = ['local', 'no-match', 'unknown', 'ambiguous', 'unreachable', 'too-short']

/**
 * 这一行能不能标成「自研/本机自有」。
 *
 * 判据两条，缺一不可：
 *   ① verdict 属于 SELF_MADE_VERDICTS；
 *   ② **没有**归一到形状的 repo，也**没有** path。
 *
 * 为什么②不能用 `state` 代替：`unknown` 里相当一部分是「查了但没定下来（灰区）」，
 * 不是「确认没有上游」。如果这一行已经带着 repo+path（`diverged` 与部分
 * `unknown` 都是这样），标下去就把一个**待查状态**换成**假结论**。
 * 坐标是硬的，state 还会加 —— 所以判据看坐标，不看状态名。
 *
 * @param {{verdict?: string, repo?: string, upstream?: string, path?: string}|null} src
 *   来源结论。可以是 find-source 的返回值，也可以是审计行摊平后的形状。
 * @param {{repo?: string, upstream?: string, sourcePath?: string}|null} [row]
 *   审计行。作为 src 的补充：批量侧没有 `sources` 覆盖，只有行字段。
 * @returns {boolean}
 */
export function canMarkSelfMade(src, row) {
  if (!src || !SELF_MADE_VERDICTS.includes(src.verdict)) return false
  const hasRepo = Boolean(
    bareRepo(src.repo) || bareRepo(src.upstream) || bareRepo(row && (row.repo || row.upstream)),
  )
  const hasPath = Boolean(String((src && src.path) || (row && row.sourcePath) || '').trim())
  return !hasRepo && !hasPath
}
