/**
 * 面板动作层 —— bridge 的每一个 handler 在这里落到真实操作。
 *
 * ## 设计约束（来自官方 user-actions.md）
 *
 * 「一个操作，两处调用」：同一件事必须由一份实现服务 UI 和 agent 工具两个入口，
 * 不许各写一套。所以这里只写**一次**，然后：
 *   - bridge 路由直接调它（右侧栏面板的按钮）；
 *   - `index.js` 的 `auto_update_apply` 工具走既有 `doApply`，与这里共用同一批
 *     底层函数（`doAudit` / `doApply` / `pluginManagerOf`）。
 *
 * ## 为什么「认不出上游」不算失败
 *
 * 用户明确说过「有一小部分 skill 是自己的」。本机实测：278 个 skill 里 246 个
 * 只有 SKILL.md、4 个 workbuddy 的 `source.type` 是 `local` —— 它们**本来就没有
 * 上游**。把这类报成 `unknown`/`error` 会让面板上 90% 的行都是红的，人就不看了。
 * 所以 `local-only` 是一种**正常终态**，面板用灰色显示，不提供「更新」按钮。
 *
 * ## 为什么删除要二次确认
 *
 * 删除 skill 目录 / 卸载 bundle 都不可逆，且 skill 目录里可能有用户手改的内容
 * （`installSkillFromHub` 特意保留 `<dir>.bak-autoupdate` 就是这个原因）。
 * 所以 bridge 的 `remove` 路由强制 `confirm:true`，UI 侧先弹一次确认。
 */

import { existsSync, readdirSync, readFileSync as readFsSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { isAutoShaped } from './update.js'
import { setSkillDisabled, skillInvocationState } from './skillfront.js'

/**
 * 构造动作层。
 *
 * 所有宿主能力都通过 `deps` 注入，这样门禁可以塞人造实现、不启动真服务，
 * 也不必碰真文件系统。
 *
 * @param {object} deps - 依赖。
 * @param {object} deps.cfg - 插件配置（`apply` 收到的那个）。
 * @param {Function} deps.doAudit - 既有审计实现。
 * @param {Function} deps.doApply - 既有升级实现。
 * @param {Function} deps.summarise - 既有摘要实现。
 * @param {Function} deps.loadLastAudit - 读上次审计。
 * @param {Function} deps.pluginManagerOf - 取宿主 PluginManager。
 * @param {object} deps.ctx - 插件上下文。
 * @param {Function} [deps.findSkillSource] - 反查 skill 来源。
 * @param {Function} [deps.toggleMcp] - 启用/禁用 MCP。
 * @returns {object} bridge 需要的 handlers。
 */
/**
 * 把宿主抛出来的任意东西摊平成一句可读的话。
 *
 * 宿主 reject 的往往是**对象**而不是 Error（`{ code, message, name }`），
 * `String(obj)` 只会得到 `[object Object]` —— 2026-12-11 真机 `/toggle` 就是
 * 这样把「找不到这个插件」渲染成两个 `[object Object]`，用户无从判断原因。
 *
 * @param {unknown} e 捕获到的任意值。
 * @returns {string} 可读描述；**永远返回非空字符串**。
 */
function describeError(e) {
  if (e === null || e === undefined) return '未知错误'
  if (typeof e === 'string') return e
  if (e instanceof Error) return e.message || e.name || 'Error'
  const parts = []
  try {
    // code 常常是唯一能区分「名字拼错」与「权限不够」的字段，优先带上。
    if (e.code) parts.push(String(e.code))
    if (e.message) parts.push(String(e.message))
    if (parts.length === 0) {
      const j = JSON.stringify(e)
      // JSON.stringify 对函数/循环引用会返回 undefined
      parts.push(j && j !== '{}' ? j : String(e))
    }
  } catch {
    parts.push(String(e))
  }
  return parts.join(': ')
}

export function createActions(deps) {
  const {
    cfg, doAudit, doApply, summarise, loadLastAudit, pluginManagerOf, ctx,
  } = deps
  // 作业单例由 index.js 建好注入。缺省时退化成「每次现跑」——
  // 门禁与人造 deps 不必为了记录进度而构造这个对象。
  const auditJob = deps.auditJob || null

  /**
   * 升级作业状态 —— 与 auditJob 同源的第二个「Host 侧事实」。
   *
   * 为什么升级也要有它：用户报的第 4 条是「点完全局更新，再点立即检查，
   * 按钮就会恢复为立即检查」。升级本身也是几十秒到几分钟的操作（逐条跑
   * npm / uv / pluginManager），而 `busy === 'apply'` 只是 `client.js` 的
   * useState —— 重开面板、切会话都会重新挂载组件，本地状态一归零，
   * 面板就不知道升级还在跑，按钮全部变回可点。点下去就是并发第二次升级，
   * 同一个包被两个进程同时替换。
   *
   * 这里只维护「有没有在跑、跑到哪、结果是什么」，不重复实现升级逻辑：
   * 真正的执行仍在 doApply。
   */
  const upgrade = {
    state: { running: false, startedAt: null, finishedAt: null, names: null, error: null, applied: null },
    snapshot() {
      const s = upgrade.state
      return {
        running: s.running,
        startedAt: s.startedAt,
        finishedAt: s.finishedAt,
        // 升级是按条跑的，没有「第 N / 共 M」这种天然进度；给总条数与已用时间。
        names: s.names,
        count: Array.isArray(s.names) ? s.names.length : null,
        elapsedMs: s.startedAt ? Date.now() - s.startedAt : 0,
        error: s.error,
        // 结果只在本次进程里有效；盘上的真值仍以 last-audit.json 为准。
        applied: s.applied,
      }
    },
  }

  /**
   * 便宜的状态快照：不联网、不扫盘，只读上次落盘的审计。
   * 面板一打开就调它，所以必须快。
   * @returns {object} 面板首屏需要的最小信息。
   */
  const status = () => {
    const last = loadLastAudit()
    if (!last) {
      return {
        audited: false,
        hint: '还没有审计结果。点「立即检查」跑一次。',
        job: auditJob ? auditJob.snapshot() : null,
        upgrade: upgrade.snapshot(),
      }
    }
    return {
      audited: true,
      at: last.at,
      total: last.total,
      tally: last.tally,
      // 只给数目：整份 rows 太大（338 条），要明细时用 /audit。
      outdated: (last.rows || []).filter((r) => r.state === 'outdated').length,
      // 「有没有在跑」必须由 Host 说，不能让面板拿本地 useState 猜。
      // 一次审计约 254 秒，期间重开面板 / 切会话都会重新挂载组件，
      // 本地状态一归零按钮就变回「立即检查」—— 用户实际看到的就是这个。
      job: auditJob ? auditJob.snapshot() : null,
      // 升级同理：它也是几十秒起步的写操作，重挂载后不能让按钮看起来空闲。
      upgrade: upgrade.snapshot(),
    }
  }

  /**
   * 跑一次审计。
   *
   * 返回**被裁剪过**的行：面板要的是「哪一格要更新」，不需要 upstream/pushed
   * 这些诊断字段（它们让 338 行变成 400KB）。但凡是决定「能不能点」的字段
   * 一个都不能少：`state`（决定按钮）、`remedy.auto`（决定是代跑还是给命令）、
   * `local`/`latest`（决定显示什么版本）。
   *
   * @param {object} opts - `{ force, type }`。
   * @returns {Promise<object>} 给 UI 的审计结果。
   */
  const audit = async ({ force = false, type = 'all' } = {}) => {
    // ctx 必须转发：doAudit 靠它拿宿主的 pluginManager 来校正 enabled / entryId /
    // readOnlyReason。漏传时 agent 的 pluginManagerOf(null) 返回 null，整段校正
    // 静默跳过 —— 面板上每格都显示成「未知是否启用」，按钮状态随之全错。
    // 2026-12-11 真机发现：bridge 的 /audit 正是这样漏传，enabled 全为 null。
    // 走作业单例：并发调用会**加入**正在跑的那一次，而不是再起一条
    // 342 行的循环。原来 apply 内部的 doAudit 与面板的 doAudit 就是这样
    // 同时跑起来、一起写 last-audit.json 的（界面表现为「卡住」）。
    let result
    let joined = false
    let forceUnmet = false
    if (auditJob) {
      const outcome = await auditJob.run({ force, type })
      if (outcome.error) throw new Error(outcome.error)
      result = outcome.result
      joined = outcome.joined === true
      // 请求了 force 却并入了一次非 force 的运行 —— 结论来自缓存，
      // 必须让面板说清楚（见 audit-job.js 里那段注释）。
      forceUnmet = outcome.forceUnmet === true
    } else {
      result = await doAudit(cfg, { force, type, ctx: ctx ?? null })
    }
    return {
      at: result.at,
      total: result.total,
      tally: result.tally,
      githubCallsThisRun: result.githubCallsThisRun,
      // 预算耗尽是**正常**的：面板要能说「还有 N 条下次再看」，而不是让人以为漏了。
      deferredByBudget: (result.deferredByBudget || []).length,
      // 来源反查是**另一本账**：它不限流，但每轮也有上限。把已用/上限都交出去，
      // 面板才能区分「市场真的没有这条」与「这一轮还没轮到它」—— 前者是结论，
      // 后者是欠账。历史上这两者都显示成 unknown，用户读成「搜不到」。
      sourceLookupsThisRun: result.sourceLookupsThisRun ?? null,
      sourceLookupBudget: result.sourceLookupBudget ?? null,
      // 本次新记进 upstreams.json 的名字。用户的要求是「以后每新装一个 MCP 和
      // skill 都把上游更新来源记录到更新插件里」—— 记录发生在 lib/update.js，
      // 但面板要能看见「刚记了哪几条」，否则这件事在界面上完全不可证。
      // 2026-12-11 真机漏检：client.js 早已读 `r.upstreamsRecorded`，而这里
      // 从没交出去，于是那段提示永远不会出现（响应里字段为 undefined）。
      upstreamsRecorded: result.upstreamsRecorded ?? null,
      // 复用整轮结果时必须交出「这是旧的、它有多旧」。doAudit 的复用分支会返回
      // 这三个键（index.js 的 reuse 层），但这里若不透传，面板看到的 audil 对象
      // 与「刚刚真跑过一轮」完全同形 —— 「已是最新」会被读成「刚刚查过」。
      // 2026-12-17 真机：force:false 走复用 0.56 s，而响应里这三个键全 undefined。
      cachedResult: result.cachedResult === true,
      cacheAgeSeconds: result.cacheAgeSeconds ?? null,
      reuseWindowMinutes: result.reuseWindowMinutes ?? null,
      // force 被并进了一次非 force 的运行：结论来自缓存，但用户点了「强制检查」。
      forceUnmet,
      rows: (result.rows || []).map((r) => ({
        name: r.name,
        kind: r.kind,
        state: r.state,
        local: r.local ?? null,
        latest: r.latest ?? null,
        upstream: r.upstream ?? null,
        channel: r.channel ?? null,
        note: r.note ?? null,
        managed: r.managed ?? null,
        // `enabled` 是**活的**启用状态（doAudit 用宿主 listPlugins 校正过）。
        // 漏掉它面板就把每条都当成「在跑」：已停用的 MCP 不显示「已停用」角标，
        // 按钮也会写成「停用」而不是「启用」。null 表示读不到权威来源，是诚实降级。
        enabled: typeof r.enabled === 'boolean' ? r.enabled : null,
        // 四个「能不能动手」的判据，缺一个面板就会给出错误的按钮状态。
        // canAuto 是**唯一**判据：由 Host 用 isAutoShaped 算一次，面板直接读。
        // 旧写法让面板自己用 autoKind !== null 判断，而 auto='never' 不是 null ——
        // 于是面板给出可点的「更新」，Host 却把这一行静默丢弃。
        canAuto: r.state === 'outdated' && isAutoShaped(r.remedy?.auto),
        autoKind: r.remedy?.auto ?? null,
        command: r.remedy?.command ?? null,
        caveat: r.remedy?.caveat ?? null,
        blockedVersion: r.blockedVersion ?? null,
        // skill 专有：没有 sidecar 的条目要显示「本地自有」而不是空白。
        metaFile: r.metaFile ?? null,
        slug: r.slug ?? null,
        // **dir 必须透传到面板**：没有它，findSource / remove 只能靠
        // skillRoots() + join(root, name) 反查目录，同名的 skill 落在两个
        // 根下就会选错那个。仓库坐标同理 —— 面板要把「去哪看上游」显示出来，
        // 而不是只给一句「本地自有」。
        dir: r.dir ?? null,
        repo: r.source?.repo ?? null,
        // `sourcePath` 与 `repo` 成对透传：面板判「这条有没有上游坐标」用的是
        // 「repo 与 path 都在」，只透 repo 会让「repo 有、path 没有」的半坐标
        // 被当成完整坐标（钉不住、也给不出 diff 链接）。
        sourcePath: r.source?.path ?? null,
        sourceVerdict: r.source?.verdict ?? null,
        sourceUrl: r.source?.url ?? null,
        sourceReason: r.source?.reason ?? null,
        sourceSimilarity: r.source?.similarity ?? null,
        sourceLinkable: r.source?.linkable ?? null,
        version: r.local ?? null,
        // 面板把它原样回传给 /toggle。**这是 patch 行的 id（`mcp-xerj`），不是
        // loader entryId（`include:mcp-xerj`）** —— 两个 id 空间不同，Host 侧
        // toggleMcpServer 会拿它去宿主清单里换出真正的 entryId。带上它可以让
        // 面板在同一个会话里改过之后不必重新审计就能再改回来。
        entryId: r.entryId ?? null,
        installed: r.installed ?? null,
        exitCode: r.exitCode ?? null,
        // skill 专有：`{state, reason}`。`enabled:false` 只说「关着」，说不清
        // 是**主动关掉**还是**frontmatter 坏掉被宿主丢弃** —— 两者的按钮和
        // 说明完全不同（前者点「启用」，后者必须手改文件）。这一格是那个区别。
        invocationState: r.invocationState ?? null,
        // 面板「记为上游」时原样回传 —— 少了它，记录只能存相似度，
        // 下一轮仍停在灰区，按钮等于没生效。
        contentFingerprint: r.contentFingerprint ?? null,
        // ── 判定依据：漏了它，面板只能把两个不相干的度量并排画成箭头 ──
        //
        // 2026-12-16 真机缺陷：判定层（lib/update.js 的 out()）已经正确产出
        // basis='commit'，client.js:1311 也写了 `row.basis === 'commit'` 的分支，
        // 但**这条投影没有 basis** —— 于是中间那层把字段吃掉，面板永远读到
        // undefined，分支从不执行，界面照旧渲染成 `1.3.0 → 291034081160`
        // （版本号与 commit sha 并列）。三个文件各自都对，整条链是错的。
        //
        // 这正是 gate 的缺口所在：gate_version_readers 断言 update.js 里有 basis、
        // gate_auto_update_ui 断言 client.js 认 basis，**两头都验，中间没人验**。
        ...(r.basis ? { basis: r.basis } : {}),
        // 「本地版本号取自另一个程序」→ 判定层会短路成 unknown。面板也要知道，
        // 否则它会把 unknown 复述成「查不到」，而真实原因是「比了也没意义」。
        ...(r.localVersionUnreliable ? { localVersionUnreliable: true } : {}),
        // 「装了但用不了」：包在、版本读得出、上游也同版 → 判定层不给 current，
        // 走 broken。少了这一格，面板会把一条起不来的 MCP 显示成「已是最新」。
        ...(r.broken ? { broken: r.broken } : {}),
        ...(r.missingExe ? { missingExe: r.missingExe } : {}),
        // 人工归类（self-developed / vendor-*）：区分「本来就没有上游」
        // 与「有上游但没查到」。少了它两者在面板里都是空白。
        ...(r.classification ? { classification: r.classification } : {}),
        // ── 描述与分类：面板列表里「这条是干什么的」「它属于哪一类」的唯一来源 ──
        //
        // 2026-12-14 真机缺陷：`lib/update.js` 的 judge() 已经把 description 与
        // category* 四字段算好了（分类器要读 SKILL.md 全文，只有 Host 侧拿得到），
        // 但**这条投影漏了它们** —— 探针 `tmp/probe_proj.mjs` 实测 /audit 响应里
        // 五个字段全是 undefined。面板于是每行都显示「无描述」、分类筛选行整块不出现，
        // 而 Host 侧一切正常：读源码看不出问题（两边各自都「有」描述），必须跑一次
        // 投影函数本身才能发现。
        //
        // 这一类字段必须在**这里**逐个列名透传，不能用 `...r` 整行展开：投影的
        // 存在意义就是白名单（否则 commit / size_kb 这些诊断字段会一起漏到面板）。
        description: r.description ?? null,
        category: r.category ?? null,
        categoryLabel: r.categoryLabel ?? null,
        categoryWhy: r.categoryWhy ?? null,
        categoryBy: r.categoryBy ?? null,
      })),
      summary: summarise(result),
      // joined=true 说明这次没有新起审计，拿到的是别人那次的结论。
      // 面板据此写明「刚才那次还在跑，这是它的结果」，而不是假装刚查过。
      joined,
      forceUnmet,
      job: auditJob ? auditJob.snapshot() : null,
      upgrade: upgrade.snapshot(),
    }
  }

  /**
   * 执行升级。
   *
   * `names` 为 null 表示「全部 outdated」。这里**不**接受空数组当「全部」：
   * 那是最容易误伤的写法，空数组直接报错让人说清楚。
   *
   * @param {object} opts - `{ names, type, dryRun }`。
   * @param {boolean} [opts.dryRun] - 只算不动盘：返回同样的 applied 结构，
   *   但每条 `ok:true` 表示「会被升级」而不是「已升级」。
   * @returns {Promise<object>} 升级结果（含逐条 applied 与 manual）。
   */
  const apply = async ({ names = null, type = 'all', dryRun = false } = {}) => {
    // 并发守卫：已经有一次升级在跑时，第二个调用直接拒绝。
    // 不能像审计那样「加入」—— 升级是写操作，两次并发替换同一个包会把
    // node_modules 或 skill 目录写成半安装。拒绝并说清原因才是对的。
    if (upgrade.state.running) {
      const since = upgrade.state.startedAt ? Math.round((Date.now() - upgrade.state.startedAt) / 1000) : 0
      return {
        ok: false,
        error: `已经有一次升级在进行中（${since} 秒），本次未执行。`
          + '并发写同一个包会把目录写成半安装状态，等它结束后再点。',
        running: true,
        upgrade: upgrade.snapshot(),
      }
    }
    upgrade.state = {
      running: true,
      startedAt: Date.now(),
      finishedAt: null,
      names: names && names.length ? names.slice() : null,
      error: null,
      applied: null,
    }
    try {
      return await applyInner({ names, type, dryRun })
    } catch (error) {
      upgrade.state.error = describeError(error)
      throw error
    } finally {
      upgrade.state.running = false
      upgrade.state.finishedAt = Date.now()
    }
  }

  /** 真正的升级实现。外层的 apply 只负责作业状态与并发守卫。 */
  const applyInner = async ({ names = null, type = 'all', dryRun = false } = {}) => {
    // 先重跑一次审计拿最新的 remedy：盘上那份可能是几小时前的，
    // 而上游版本可能已经变了。force:false 会命中缓存，代价很小。
    // 同样要转发 ctx：升级后要对刚装上的东西做 enabled/entryId 校正，
    // 面板否则会立刻把刚升级的那格显示回「未知」。
    // 升级前的那次重跑也走作业单例：若面板的「立即检查」还在跑，这里
    // 加入它而不是并发起第二条 342 行的循环（并发会一起写 last-audit.json，
    // 界面表现为「点了全部升级就没反应了」）。
    let result
    if (auditJob) {
      const outcome = await auditJob.run({ force: false, type })
      if (outcome.error) return { ok: false, error: `升级前重跑审计失败：${outcome.error}` }
      result = outcome.result
    } else {
      result = await doAudit(cfg, { force: false, type, ctx: ctx ?? null })
    }
    const out = await doApply(result, cfg, {
      confirm: dryRun === true ? false : true,
      only: names && names.length ? names : null,
      dryRun: dryRun === true,
      // 手动点按钮时不按 kinds 过滤：有人看着，且安全边界由命令形态本身保证。
      kinds: null,
      // findSkillDir 必须一起传：`skill-raw` 要往哪个 SKILL.md 写，靠它定位。
      // 它来自 createActions 的 deps（闭包里持有 skillRoots()），本文件拿不到。
      // 漏传的表现不是崩溃，而是每一行都回「找不到 skill 目录：<name>」——
      // 2026-12-12 就是这样：index.js 里两个调用点都补了，唯独漏掉面板这条
      // （用户实际只点得到这一条），于是修完仍然「点了没反应」。
      host: { pluginManager: pluginManagerOf(ctx), findSkillDir },
    })
    // dry-run 走的是 doApply 的 `wouldRun` 分支，那里**没有** applied 字段；
    // 把 wouldRun 当成 applied 直接回给面板，面板就会把「会被升级」显示成
    // 「已升级」。两种语义必须分开：applied 只装真执行过的，wouldRun 单独回。
    if (dryRun === true) {
      // 试运行也算一次「作业跑了」——但记 null 而不是 []，因为 applied 是
      // 「真升级了什么」，试运行什么都没升。面板据此不显示「已升级 N 条」。
      upgrade.state.applied = null
      return {
        dryRun: true,
        applied: [],
        wouldRun: (out.wouldRun || []).map((w) => ({
          name: w.name, kind: w.kind, from: w.from, to: w.to,
          how: w.how ?? null, command: w.command ?? null, risk: w.risk ?? null,
        })),
        manual: out.manual || [],
        heldByBlocked: out.heldByBlocked || [],
        ...(out.heldByKind ? { heldByKind: out.heldByKind } : {}),
        // 第三种结局必须透传：`auto === 'never'` 且 `command === null`（本地 git
        // checkout / 裸二进制）既不能代跑、也没有命令可转，只进 needsManualStep。
        // 2026-12-12 真机：30 条全进了这个桶而这里没透传，dryRun 返回
        // `manual: []` + 一句「见 needsManualStep」—— 那个键根本不存在，
        // 面板于是显示「0 条可执行」，用户点更新什么都不会发生。
        ...(out.needsManualStep ? { needsManualStep: out.needsManualStep } : {}),
        ...(out.overflow ? { overflow: out.overflow } : {}),
        restartRequired: false,
        note: out.hint ?? out.skipped ?? null,
      }
    }
    const appliedRows = (out.applied || []).map((a) => {
      // **`verification` 必须原样传到面板，不能只留一个 `verified` 布尔。**
      //
      // 这里原来写 `verified: a.verified ?? null`，而 `doApply` 产出的是
      // `verification: {installed, expected, actual, via}` —— 字段名不一致，
      // 于是真实复验结果在归一化这一步**整段丢失**，2026-12-12 真机上身
      // 升级 semble 到 0.9.1，收据里写着 `via: dist-info:semble`，
      // 面板拿到的却是 `verified: null`，看起来像「没验证」。
      // 面板要能用一句话说明「装上了什么、怎么确认的」，就必须拿到 actual/via。
      const v = a.verification || null
      return {
        name: a.name, kind: a.kind, from: a.from, to: a.to,
        ok: a.ok === true,
        blockedBy: a.blockedBy ?? null,
        error: a.error ?? null,
        // 保留旧字段（有别的调用方按它判过），但值改成从 verification 推导，
        // 不再是「读取一个从没人写的 a.verified」。
        verified: v ? v.installed === true : (a.verified === true),
        verification: v ? {
          installed: v.installed === true,
          expected: v.expected ?? null,
          actual: v.actual ?? null,
          via: v.via ?? null,
          ...(v.reason ? { reason: v.reason } : {}),
        } : null,
        // 「执行前复检发现已是最新」这一档必须让面板看得出来：
        // 它与「真升了一次」在账面上都是 ok:true，但一个需要重启、一个不需要。
        ...(a.skippedBecause ? { skippedBecause: a.skippedBecause } : {}),
        ...(a.note ? { note: a.note } : {}),
        ...(a.how ? { how: a.how } : {}),
        ...(Number.isFinite(a.ms) ? { ms: a.ms } : {}),
      }
    })
    // 记一份进 Host 侧作业状态：面板重新挂载后要靠它显示「上次升级做了什么」，
    // 否则升级完再切会话回来，就看不出刚才动过哪些行。
    upgrade.state.applied = { at: new Date().toISOString(), rows: appliedRows.length, ok: appliedRows.filter((a) => a.ok).length }
    return {
      dryRun: false,
      applied: appliedRows,
      manual: out.manual || [],
      heldByBlocked: out.heldByBlocked || [],
      // 与 dry-run 分支必须一致：只修试运行、不修真执行，会造成「试运行看得到
      // 这 30 条、点全部更新却什么都没有」的幻象，比两个分支都漏更糟。
      ...(out.needsManualStep ? { needsManualStep: out.needsManualStep } : {}),
      ...(out.heldByKind ? { heldByKind: out.heldByKind } : {}),
      restartRequired: out.restartRequired === true,
      note: out.note ?? null,
    }
  }

  /**
   * 启用/停用一格。
   *
   * MCP 与插件的开关**不是同一件事**：
   *   - 插件 → 宿主的 `pluginManager.setPluginEnabled(id, enabled)` /
   *     `setBundleEnabled(name, enabled)`，由 profile 的 patch 层落地；
   *   - MCP → 走 settings 的 `mutate`，写 `servers.<name>.enabled`。
   *
   * @param {object} opts - `{ name, kind, enabled }`。
   * @returns {Promise<object>} 结果。
   */
  const toggle = async ({ name, kind, enabled, entryId = null }) => {
    if (kind === 'plugin') {
      const pm = pluginManagerOf(ctx)
      if (!pm) return { ok: false, error: '宿主的 PluginManager 不在（这个 profile 没加载插件管理），无法启用/停用插件' }
      // bundle 与 plugin 是两套 id：包名走 setBundleEnabled，行 id 走
      // setPluginEnabled。先试 bundle —— 面板列出的是包名。
      // ★ 错误必须是可读文本，不能是 `[object Object]`。
      //
      // 2026-12-11 真机：`/toggle` 传一个不存在的插件名，面板收到的 error 是
      // `两种 id 都没认下来：bundle=[object Object]; plugin=[object Object]` ——
      // 因为宿主 reject 的是**对象**（带 code/message 的结构），`String(obj)`
      // 只能给出 `[object Object]`，用户完全无法判断是「名字拼错」还是
      // 「权限不够」还是「profile 没加载插件管理」。
      // 这里统一走 describeError()，把对象里的 message/code 摊平。
      const asBundle = await pm.setBundleEnabled(name, enabled).catch((e) => ({ error: describeError(e) }))
      if (!asBundle || asBundle.error === undefined) {
        return { ok: true, kind, name, enabled, via: 'setBundleEnabled', result: asBundle }
      }
      const asPlugin = await pm.setPluginEnabled(name, enabled).catch((e) => ({ error: describeError(e) }))
      if (!asPlugin || asPlugin.error === undefined) {
        return { ok: true, kind, name, enabled, via: 'setPluginEnabled', result: asPlugin }
      }
      return { ok: false, error: `两种 id 都没认下来：bundle=${asBundle.error}; plugin=${asPlugin.error}` }
    }
    if (kind === 'mcp') {
      if (typeof deps.toggleMcp === 'function') {
        return deps.toggleMcp({ name, enabled, entryId })
      }
      return { ok: false, error: 'MCP 开关需要宿主 pluginManager，本 profile 没有提供' }
    }
    if (kind === 'skill') {
      // skill 的开关**不是**往 profile patch 写 override（skill 不在 loader 里），
      // 而是改它自己 SKILL.md 的 frontmatter —— 宿主 `parseInvocationPolicy()`
      // 只认 `disable-model-invocation`，`dsh-tool-skill` 再用
      // `snapshot.skills.filter(isModelInvocable)` 把它从模型的技能目录里滤掉。
      // 语义是「对模型关闭」，不是「删掉」：用户仍可用 skill 工具显式加载。
      const dir = findSkillDir(name)
      if (!dir) return { ok: false, error: `找不到 skill 目录：${name}` }
      const file = join(dir, 'SKILL.md')
      if (!existsSync(file)) {
        // 宿主对目录条目写死 `join(entry.path,'SKILL.md')`，没有这个文件就等于
        // 没被扫到 —— 那时面板根本不该列出它，所以到这里说明目录里有异常。
        return { ok: false, error: `${dir} 下没有 SKILL.md（宿主不会扫描它，无法切换）` }
      }
      let before = ''
      try { before = readFsSync(file, 'utf8') } catch (error) {
        return { ok: false, error: `读不了 ${file}：${describeError(error)}` }
      }
      const stamp = skillInvocationState(before)
      if (stamp.state === 'no-frontmatter') {
        return { ok: false, error: 'SKILL.md 没有 frontmatter，宿主本来就忽略它；无法写入开关', state: stamp.state }
      }
      if (stamp.state === 'invalid') {
        // 旧键（modelInvocable 之流）会让宿主整条丢弃。此时「启用」是有意义的
        // 修复动作，「关闭」没有意义 —— 直接说明，不做半吊子修改。
        if (enabled === true) {
          return {
            ok: false, error: stamp.reason,
            hint: `请手工删掉 SKILL.md frontmatter 里的 ${stamp.legacy.join(' / ')}，改完后这条 skill 会重新出现`,
            file, state: stamp.state,
          }
        }
        return { ok: false, error: stamp.reason, file, state: stamp.state }
      }
      const want = enabled !== true
      const r = setSkillDisabled(before, want)
      if (!r.ok) return { ok: false, error: r.error, file }
      if (!r.changed) {
        return { ok: true, kind, name, enabled: !want, via: 'frontmatter', file, changed: false, note: r.note || '状态未变' }
      }
      // 原子写：先写同目录临时文件再 rename。直接 writeFileSync 中途崩溃会留下
      // 半截 frontmatter，宿主的解析器会把整条 skill 判无效（静默消失）。
      const tmp = `${file}.autoupdate-${process.pid}.tmp`
      try {
        writeFileSync(tmp, r.text, 'utf8')
        renameSync(tmp, file)
      } catch (error) {
        try { if (existsSync(tmp)) rmSync(tmp, { force: true }) } catch { /* 清理失败不该盖住真正的原因 */ }
        return { ok: false, error: `写入 ${file} 失败：${describeError(error)}` }
      }
      // 写完必须**回读验证**，不能凭「写成功」就报 ok。判据是宿主那条：
      // 重新解析出来的状态要等于刚想要的状态。
      let after = null
      try { after = skillInvocationState(readFsSync(file, 'utf8')) } catch { /* 下面统一报 */ }
      const wantState = want ? 'disabled' : 'enabled'
      if (!after || after.state !== wantState) {
        return {
          ok: false, kind, name, via: 'frontmatter', file,
          error: `写入后回读状态是 ${after ? after.state : '读不出'}，期望 ${wantState}`,
          wrote: r.text,
        }
      }
      return {
        ok: true, kind, name, enabled: !want, via: 'frontmatter', file, changed: true,
        state: after.state,
        note: want
          ? '已从模型的技能目录里下线（disable-model-invocation: true）。用户仍可用 skill 工具显式加载；本轮之后的下一次技能目录刷新即生效。'
          : '已重新上线（删掉了 disable-model-invocation 这一行）。下一次技能目录刷新即生效。',
      }
    }
    return { ok: false, error: `不支持的 kind: ${kind}（只处理 plugin / mcp / skill）` }
  }

  /**
   * 卸载一格。
   *
   * 卸载比停用危险得多，所以：
   *   - 插件 → `pluginManager.removeBundle(name)`（它会持 profile 锁并回滚）；
   *   - skill → **不真删**，把目录改名成 `<dir>.removed-<时间戳>`。理由与
   *     `installSkillFromHub` 保留 `.bak-autoupdate` 一致：skill 目录里常有
   *     用户手改的内容，直接 rm 等于静默毁掉它。改名后 DSH 不再扫到它，
   *     效果等同卸载，但能一键改回来。
   *
   * @param {object} opts - `{ name, kind }`。
   * @returns {Promise<object>} 结果。
   */
  const remove = async ({ name, kind }) => {
    if (kind === 'plugin') {
      const pm = pluginManagerOf(ctx)
      if (!pm) return { ok: false, error: '宿主的 PluginManager 不在，无法卸载插件' }
      const r = await pm.removeBundle(name)
      return { ok: true, kind, name, via: 'removeBundle', result: r }
    }
    if (kind === 'skill') {
      // **改目录名是无效的**（2026-12-12 实测，也是原实现的 bug）。
      //
      // `dsh-skill-filesystem` 的 `discoverRoot` 对目录条目把 locator 写死成
      // `join(entry.path, 'SKILL.md')`，而 skill 的名字来自 frontmatter 的
      // `name:` —— 与目录叫什么完全无关。所以把 `<dir>` 改名成
      // `<dir>.removed-<stamp>` 之后，`<新目录>/SKILL.md` 依然存在、依然被
      // 扫到、依然用同一个 name 注册。原实现返回 `ok:true` 加一句「效果等同
      // 卸载」，而实际上什么都没发生（用户会以为「点了没反应」）。
      //
      // 真正让一条 skill 消失的动作只有两个：
      //   · 把 SKILL.md 移走/改名（本函数）—— 目录条目即没有 locator，跳过；
      //   · 删掉整个目录（不可逆，不做）。
      // 这里取第一个：把 SKILL.md 改名成 `SKILL.md.removed-<stamp>` 留在原目录，
      // 于是「卸载」可一键恢复，也能让用户自己看还剩什么。
      const dir = findSkillDir(name)
      if (!dir) return { ok: false, error: `找不到 skill 目录：${name}` }
      const file = join(dir, 'SKILL.md')
      if (!existsSync(file)) {
        return { ok: false, error: `${dir} 下没有 SKILL.md（宿主本来就不会扫描它）`, dir }
      }
      const stamp = new Date().toISOString().replace(/[:.]/g, '-')
      const target = join(dir, `SKILL.md.removed-${stamp}`)
      try {
        renameSync(file, target)
        return {
          ok: true, kind, name, via: 'archive-skill-md',
          dir, from: file, to: target,
          note: '已把 SKILL.md 改名归档（不是删除）：宿主扫不到它，因此这条 skill 消失。'
            + '整个目录与其它文件都还在。要恢复就把这个文件名改回 SKILL.md。',
        }
      } catch (error) {
        return { ok: false, error: `归档 SKILL.md 失败：${describeError(error)}`, dir, file }
      }
    }
    if (kind === 'mcp') {
      // 不代删的理由：MCP 行住在某个 bundle 的 cordis.patch.yml 里（`mcp-xerj`
      // 来自 xerj-mcp-bundle，`mcp-context-mode` 来自 context-mode-mcp）。删掉那一行
      // 等于手改别人的插件清单，下次那个 bundle 升级会把改动冲掉，而用户看到的是
      // 「删了又回来了」。所以只给命令，不动手。
      return {
        ok: false,
        kind,
        name,
        error: 'MCP 不支持从面板卸载：它的那一行由所属 bundle 的 cordis.patch.yml 提供，删了会在 bundle 升级时被写回',
        alternative: '要停用它请用「关闭」（toggle）—— 那是往 profile patch 写一条 disabled override，bundle 升级不会覆盖它',
      }
    }
    return { ok: false, error: `不支持的 kind: ${kind}（只处理 plugin / skill）` }
  }

  /**
   * 在真实 skill 根里找目录。
   *
   * 必须查所有根：`~/.claude/skills`、`~/.workbuddy/skills`、`$DSH_HOME/skills`、
   * `<profile>/skills`。本机上前两个是 `~/.agents/skills` 的 junction，
   * 所以同一个目录会被看到多次 —— 返回第一个即可（改名是幂等的）。
   *
   * @param {string} name - skill 名（目录名）。
   * @returns {string | null} 绝对目录路径。
   */
  const findSkillDir = (name) => {
    const roots = deps.skillRoots ? deps.skillRoots() : []
    // ① 目录名直接命中：绝大多数 skill 的目录名就是它的名字。
    for (const root of roots) {
      const dir = join(root, name)
      if (existsSync(dir)) return dir
    }
    // ② 目录名与 slug 不一致时必须再找一轮。
    //    实测 8 个从市场装来的 skill 目录带 `__skillhub` 后缀
    //    （`pdf-image-text-extractor__skillhub`），而审计行上的 name 取自
    //    sidecar 的 `slug`（`pdf-image-text-extractor`）。只按目录名找的话，
    //    这 8 条在面板上能列出来却「查不到来源」，remove 还会报
    //    「找不到 skill 目录」—— 违反本文件头部那条「枚举与卸载必须看同一批根」。
    //    判据是 sidecar 里的 slug，不是前缀猜测：要 slug 全等才认。
    const SLUG_SIDECARS = ['_skillhub_meta.json', '_meta.json', '_skill_meta.json', '.skill-meta.json']
    for (const root of roots) {
      let names = []
      try {
        names = readdirSync(root, { withFileTypes: true })
          .filter((d) => d.isDirectory())
          .map((d) => d.name)
      } catch { continue }
      for (const d of names) {
        if (d === name) return join(root, d)
        // 只有形如 `<name>__*` 的目录才值得读 sidecar，避免每次全量读盘。
        if (!d.startsWith(name + '__')) continue
        for (const f of SLUG_SIDECARS) {
          let meta = null
          try { meta = JSON.parse(readFsSync(join(root, d, f), 'utf8')) } catch { continue }
          if (meta && typeof meta.slug === 'string' && meta.slug === name) return join(root, d)
        }
      }
    }
    return null
  }

  return { status, audit, apply, toggle, remove, findSkillDir }
}
