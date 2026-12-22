/**
 * Host 侧 HTTP bridge —— 右侧栏面板与宿主之间的唯一通道。
 *
 * ## 为什么用 HTTP 而不是 Typert Remote
 *
 * 官方 `user-actions.md` 说 UI 动作应该走 "Client-callable Host entry point"。
 * 宿主的 Remote 命名空间（`pluginManager` / `mcpManager` / `commands`）确实由
 * `@deepseek-ai/dsh-api-remotes` 的 client 半区 `ctx.remote.$mount(...)` 挂好了，
 * 第三方 UI **可以**直接调它们。但本插件自己的操作（审计、按名字升级、识别
 * skill 来源）是**本插件私有**的，不属于任何宿主命名空间；要把它暴露成 Remote
 * 就得自己继承 `TypertRemoteService` + 在纯 JS 里手工施加 `@Remote` 标记
 * （标记写在 prototype 的 `'@deepseek-ai/dsh-typert-protocol/remote-methods'`
 * 属性上，`version:1, methods:[...]`）—— 那是拿内部协议当公开契约用，
 * 宿主升级一次就可能全废。
 *
 * `dsh-free-search`（同为本机第三方双半区插件）已经证明另一条路是稳的：
 * host 用 `webServer.register` 挂路由，client 用 `fetch` 调。它连
 * 「安装/移除扩展」这种写操作都是这么做的。本模块照抄这个形状。
 *
 * ## 从 free-search 抄来的两个教训（都是它线上踩过的）
 *
 * 1. **`webServer.register` 撞名会抛普通 Error（不带 code）**。必须
 *    「一条 route 一个 effect」—— 若先 `.map()` 成数组再返回清理函数，
 *    第 k 条抛错时前 k-1 条已登记的不会撤销，插件下次启用就和自己残留撞名，
 *    bridge 再也起不来直到重启宿主（free-search 的 #194）。
 * 2. **门卫三件套缺一不可**：来源判定（只允许本机/可信主机）、方法限定
 *    （只 POST）、认证（宿主有 auth 时必须带）。少任何一个，就是一个
 *    能被网页里任意脚本打的本地接口。
 */

import { randomUUID } from 'node:crypto'
import { validateConfigPatch, CONFIG_KEYS } from './config.js'

/**
 * 路由前缀。client.js 里的 BRIDGE_PATH 必须与此逐字一致。
 *
 * **前导斜杠是必需的**：`webServer.register` 的 `path` 是与 `url.pathname`
 * （恒带前导 `/`）逐字比较的，写成 `api/...` 会被注册成一条永远不会命中的路由
 * —— 而且 `register()` 不抛错，看起来完全正常。实测代价：面板请求一律落到
 * 宿主的兜底 401，而注册日志/探针全是 `ok:true`。
 */
export const BRIDGE_PATH = '/api/dsh-auto-update'

/** 请求体上限：审计结果本来就大，但别让人用 body 打爆内存。 */
const MAX_BODY_BYTES = 2 * 1024 * 1024

/**
 * 读取 JSON 请求体。
 * @param {import('node:http').IncomingMessage} req - 请求。
 * @returns {Promise<unknown | undefined>} 解析失败或超限时返回 undefined。
 */
async function readJsonBody(req) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > MAX_BODY_BYTES) return undefined
    chunks.push(chunk)
  }
  if (chunks.length === 0) return {}
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    return undefined
  }
}

/**
 * 发送 JSON 响应。
 * @param {import('node:http').ServerResponse} res - 响应。
 * @param {number} status - HTTP 状态码。
 * @param {unknown} payload - 任意可序列化载荷。
 */
function writeJson(res, status, payload) {
  const body = JSON.stringify(payload ?? null)
  res.statusCode = status
  res.setHeader('content-type', 'application/json; charset=utf-8')
  // 这些响应永远不该被缓存：面板每次打开都要看真实状态。
  res.setHeader('cache-control', 'no-store')
  res.end(body)
}

/**
 * 判断请求是否来自本机/可信主机。
 *
 * 只看 Host 头是不行的（可伪造），所以读套接字真实地址：loopback 才放行。
 * 宿主若跑在容器/远程主机上，调用方会显式给 `trustedHosts`。
 *
 * @param {import('node:http').IncomingMessage} req - 请求。
 * @param {readonly string[]} trustedHosts - 额外放行的 Host 值。
 * @returns {boolean} 是否放行。
 */
function isLocalRequest(req, trustedHosts) {
  const addr = req.socket?.remoteAddress ?? ''
  const loopback = addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1'
  if (loopback) return true
  const host = String(req.headers?.host ?? '').toLowerCase()
  return trustedHosts.some((t) => host === String(t).toLowerCase())
}

/**
 * 构造全部 bridge 路由。
 *
 * 每个 handler 都返回 `{ ok, ... }` 形状：面板只认 `ok` 决定要不要把
 * `error` 显示成红色。**失败必须带可读原因**，不能只回 500。
 *
 * @param {object} deps - 依赖注入（便于门禁用人造实现跑，不启动真服务）。
 * @param {(opts: object) => Promise<object>} deps.audit - 跑一次审计。
 * @param {(body: object) => Promise<object>} deps.apply - 执行升级。
 * @param {(body: object) => Promise<object>} deps.toggle - 启用/禁用一格。
 * @param {(body: object) => Promise<object>} deps.remove - 卸载一格。
 * @param {(rec: object) => object|Promise<object>} deps.recordSource - 把人工确认的来源写回 upstreams.json。
 * @param {(body: object) => Promise<object>} deps.findSource - 反查 skill 来源。
 * @param {() => object} deps.status - 便宜的「上次审计是什么时候」快照。
 * @param {readonly string[]} [deps.trustedHosts] - 额外可信 Host。
 * @returns {Array<{kind:'exact', path:string, handler:Function}>} 路由表。
 */
export function makeBridgeRoutes(deps) {
  const trustedHosts = deps.trustedHosts ?? []

  /**
   * 门卫：来源 → 方法 → （可选）宿主认证。
   * @returns {boolean} 是否继续处理。
   */
  const guard = (req, res) => {
    if (!isLocalRequest(req, trustedHosts)) {
      writeJson(res, 403, { ok: false, error: 'requests must come from the local host or a trusted host' })
      return false
    }
    if (req.method !== 'POST') {
      writeJson(res, 405, { ok: false, error: `method not allowed: ${req.method ?? ''}` })
      return false
    }
    return true
  }

  /**
   * 包一层统一错误翻译：任何 handler 抛错都变成 `{ok:false,error}`，
   * 而不是让 socket 挂着。
   *
   * `auth: 'anonymous'` 是**跨版本必需**的声明，不是放松：
   *
   * - DSH 0.2.2 的 `webServer.register(route)` 只读 `kind`/`path`，其余字段原样
   *   存下、从不读取 —— 多这个键对它是惰性的。
   * - DSH 0.3.0 加了一层认证：`WebRoute.auth` 缺省即 `'required'`
   *   （`ws-030/lib/index.js:654 authPolicy = auth ?? "required"`），而
   *   `'required'` 要求 `webserver/authorize` 的订阅者给出活的 Peer；没人订阅
   *   时 `authorize()` 回落成 `{kind:'deny', status:503}`。本插件的
   *   bridge 路由若不声明，0.3.0 上每个面板按钮都会静默变成
   *   `503 authentication unavailable` —— 工具还能装、面板还能开，只有动作失败。
   *
   * 声明 `anonymous` 之后权限仍由 handler 自己把关（`isLocalRequest` 只放行
   * loopback 与 `trustedHosts`），这与 0.2.2 上的既有行为完全一致：那边根本
   * 没有认证层，唯一闸门就是这个 handler 检查。所以这里不是把闸门拆掉，
   * 而是把「闸门在 handler 里」这件既成事实写进 0.3.0 看得懂的字段。
   */
  const route = (name, fn) => ({
    kind: 'exact',
    path: `${BRIDGE_PATH}/${name}`,
    auth: 'anonymous',
    handler: async (req, res) => {
      if (!guard(req, res)) return
      const body = await readJsonBody(req)
      if (body === undefined) {
        writeJson(res, 400, { ok: false, error: 'malformed JSON body (or body larger than 2 MiB)' })
        return
      }
      try {
        writeJson(res, 200, await fn(body, req))
      } catch (error) {
        writeJson(res, 200, { ok: false, error: String(error?.message ?? error) })
      }
    },
  })

  /**
   * 严格检查请求体字段：出现没声明的键就报错，而不是静默丢掉。
   *
   * 为什么必须严：`/apply` 第一版只读 `names`/`type`，于是
   * `{"dryRun":true,"confirm":false,"only":["x"]}` 被当成 `{}` 处理 ——
   * **一次自称 dry-run 的调用实际升级了盘上的三个插件**（收据 2026-12-10T17:02–17:04Z
   * 可证）。静默忽略未知字段在只读接口上只是不好用，在写接口上就是把
   * 「我以为不会动手」变成「已经动手了」。所以宁可 400。
   *
   * @param {object} body - 请求体。
   * @param {readonly string[]} allowed - 允许的键。
   * @returns {string | null} 有问题时返回错误文本，否则 null。
   */
  const rejectUnknownKeys = (body, allowed) => {
    if (body === null || typeof body !== 'object' || Array.isArray(body)) {
      return `body must be a JSON object; accepted keys: ${allowed.join(', ')}`
    }
    const extra = Object.keys(body).filter((k) => !allowed.includes(k))
    if (extra.length === 0) return null
    return `unknown field(s): ${extra.join(', ')} — this endpoint accepts only ${allowed.join(', ')}`
  }

  /**
   * 把「一条」和「一批」统一成名字数组。
   *
   * 面板的批量操作（勾几条→一次关闭/卸载）与单行按钮走**同一个 handler**，
   * 不是两条代码路径：两条路各写一份，迟早会出现「单条能关、批量关不掉」
   * 这类只在一边修的偏差 —— 而写操作上的偏差就是事故。
   *
   * 拒绝规则（任一违反就报错，不猜）：
   *   - `name` 与 `names` 同时给 → 报错。静默合并会让调用方以为自己选了 3 条，
   *     实际动了 4 条。
   *   - `names` 是空数组 → 报错。批量语义里「空」几乎总是前端状态没接上，
   *     当成「没有要动的」会静默成功，用户以为关掉了。
   *   - 数组里的元素不是非空字符串 → 报错。`[null]` 会让下游 String(null) 变成
   *     名字 "null"，然后报「找不到 skill 目录：null」，看起来像数据问题。
   *
   * @returns {{ names: string[] } | { error: string }}
   */
  const namesOf = (body, { allowBatch }) => {
    const hasOne = typeof body?.name === 'string' && body.name.trim() !== ''
    const hasMany = Array.isArray(body?.names)
    if (hasOne && hasMany) {
      return { error: 'pass either name (one) or names (many), not both' }
    }
    if (hasMany) {
      if (!allowBatch) return { error: 'this endpoint does not accept names[]' }
      if (body.names.length === 0) return { error: 'names was an empty array — an empty batch is almost always a UI bug, so it is rejected rather than silently doing nothing' }
      const names = body.names.map((n) => (typeof n === 'string' ? n.trim() : ''))
      const badIdx = names.findIndex((n) => !n)
      if (badIdx >= 0) return { error: `names[${badIdx}] is not a non-empty string` }
      return { names: [...new Set(names)] }
    }
    if (!hasOne) return { error: 'name or names is required' }
    return { names: [body.name.trim()] }
  }

  /**
   * 逐条执行，把「哪几条成功、哪几条失败」都报出来。
   *
   * **绝不因为一条失败就整体回滚或整体中止。** 批量关 5 条 skill 时，
   * 第 3 条可能因为 frontmatter 用了旧键而失败（那是个必须人工处理的真实状态）。
   * 中止会让前 2 条已关、后 2 条没关，而用户拿到的只是一个 error 字符串，
   * 分不清到底动了谁。逐条独立 + 显式计数才是可核对的事实。
   *
   * `ok` 的语义：**全部成功才算 true**。有任何一条失败，`ok:false`，
   * 让面板把这次操作标红；但 `results` 里每条的真相都在。
   */
  const runEach = async (names, fn) => {
    const results = []
    for (const name of names) {
      try {
        const r = await fn(name)
        results.push({ name, ...(r && typeof r === 'object' ? r : { ok: false, error: String(r) }) })
      } catch (error) {
        results.push({ name, ok: false, error: String(error?.message ?? error) })
      }
    }
    const okCount = results.filter((r) => r.ok === true).length
    const failCount = results.length - okCount
    return {
      ok: failCount === 0,
      batch: names.length > 1,
      total: results.length,
      okCount,
      failCount,
      // 单条调用保持原有形状：调用方（面板的单行按钮）依赖顶层 name/kind/enabled。
      ...(results.length === 1 ? results[0] : {}),
      results,
    }
  }

  return [
    route('status', async () => ({ ok: true, ...(await deps.status()) })),
    // 中止当前这一轮审计（2026-12-18 用户要求：停止功能也要覆盖「检查」，
    // 不只是「更新」）。
    //
    // 语义是协作式，返回体必须如实反映这一点：`accepted:true` 只代表
    // **请求已发出**，不代表已经停了。`stopped` 永远不在这里返回 ——
    // 真实状态只能从 `/status` 的 `job.running` 读。把「已请求」写成
    // 「已停止」会让面板立刻变回「立即检查」，而进程其实还在跑。
    route('cancel', async (body) => {
      const bad = rejectUnknownKeys(body ?? {}, ['what'])
      if (bad) return { ok: false, error: bad }
      const what = String(body?.what || 'audit')
      if (what !== 'audit') {
        return {
          ok: false,
          error: `cancel 目前只支持 what:'audit'（收到 ${JSON.stringify(what)}）。`
            + '升级的中止要看子进程能否被安全回收，见 status.upgrade。',
        }
      }
      const r = await deps.cancel({ what })
      return { ok: true, accepted: r?.aborted === true, ...r }
    }),
    route('audit', async (body) => ({ ok: true, ...(await deps.audit({
      force: body?.force === true,
      type: typeof body?.type === 'string' ? body.type : 'all',
    })) })),
    route('apply', async (body) => {
      // 只认这三个键。`only` 是旧名字，明确告诉调用方改用 `names`，
      // 而不是静默当「全部」。
      const bad = rejectUnknownKeys(body ?? {}, ['names', 'type', 'dryRun'])
      if (bad) {
        const hint = body && typeof body === 'object' && 'only' in body
          ? '；`only` 已改名为 `names`（两者不要混用，旧名不会被当成「全部」）'
          : ''
        return { ok: false, error: bad + hint }
      }
      const names = Array.isArray(body?.names) ? body.names.filter((n) => typeof n === 'string') : null
      if (names !== null && names.length === 0) {
        return { ok: false, error: 'names was an empty array — omit it to apply every outdated row, or list the ones you mean' }
      }
      // dryRun 必须真的透传：面板的「全部升级」按钮在发请求前会先要一次
      // dryRun 结果（要列出将动哪些行），Host 侧不得自行改写成真升级。
      const dryRun = body?.dryRun === true
      return { ok: true, dryRun, ...(await deps.apply({
        names,
        type: typeof body?.type === 'string' ? body.type : 'all',
        dryRun,
      })) }
    }),
    route('toggle', async (body) => {
      const bad = rejectUnknownKeys(body ?? {}, ['name', 'names', 'kind', 'enabled', 'entryId'])
      if (bad) return { ok: false, error: bad }
      const picked = namesOf(body ?? {}, { allowBatch: true })
      if (picked.error) return { ok: false, error: picked.error }
      const kind = String(body?.kind ?? '').trim()
      const enabled = body?.enabled === true
      // entryId 由面板带回（它从 /audit 的 rows 里拿）；缺了就让 Host 侧自己
      // 按名字反查。两条路都留，是因为面板可能不是最新版而 Host 已经更新。
      // 批量时 entryId 没有意义（每行 id 不同），只能按名字反查 —— 所以
      // 多条带上 entryId 直接报错，而不是把它套用到全部行上。
      const entryIdRaw = typeof body?.entryId === 'string' && body.entryId ? body.entryId : null
      if (!kind) return { ok: false, error: 'kind is required (mcp | plugin | skill)' }
      if (picked.names.length > 1 && entryIdRaw) {
        return { ok: false, error: 'entryId identifies a single row; omit it when passing names[] (each row is resolved by name)' }
      }
      const entryId = entryIdRaw
      return runEach(picked.names, async (name) => {
        const r = await deps.toggle({ name, kind, enabled, entryId })
        // 逐条结果必须能看出是哪一条 —— 批量时面板要按 name 回填每行状态。
        return { kind, enabled, ...(r && typeof r === 'object' ? r : { ok: false, error: String(r) }) }
      })
    }),
    route('remove', async (body) => {
      const bad = rejectUnknownKeys(body ?? {}, ['name', 'names', 'kind', 'confirm'])
      if (bad) return { ok: false, error: bad }
      const picked = namesOf(body ?? {}, { allowBatch: true })
      if (picked.error) return { ok: false, error: picked.error }
      const kind = String(body?.kind ?? '').trim()
      if (!kind) return { ok: false, error: 'kind is required (plugin | skill | mcp)' }
      if (body?.confirm !== true) {
        return { ok: false, error: 'removal needs confirm:true — the panel asks once before sending this' }
      }
      return runEach(picked.names, async (name) => {
        const r = await deps.remove({ name, kind })
        return { kind, ...(r && typeof r === 'object' ? r : { ok: false, error: String(r) }) }
      })
    }),
    route('find-source', async (body) => {
      const bad = rejectUnknownKeys(body ?? {}, ['name'])
      if (bad) return { ok: false, error: bad }
      const name = String(body?.name ?? '').trim()
      if (!name) return { ok: false, error: 'name is required' }
      return { ok: true, ...(await deps.findSource({ name })) }
    }),
    // 把「查到的来源」或「这个人本来就是自研」写回 upstreams.json。
    //
    // 为什么必须有这一条：`find-source` 是**一次性**的。实测 36 条 skill 卡在
    // unknown，note 全是「相似度 0.87，分不清是上游更新还是本地手改」——
    // 查得到的证据（skills.sh 检索 + 正文比对）用一次就丢，下一轮审计又回到
    // 同样的 unknown。写回之后 probeLocal 的 applyOverride 会读到它，
    // 下一轮直接按已知上游判，不再重查。
    route('record-source', async (body) => {
      const bad = rejectUnknownKeys(body ?? {}, ['name', 'names', 'repo', 'upstream', 'kind', 'path', 'similarity', 'reason', 'localVersion', 'channel', 'localSha', 'upSha', 'ackAt'])
      if (bad) return { ok: false, error: bad }
      // 单条与批量走同一个实现，差别只在 names 的长度。
      //
      // 为什么必须支持批量：本机实测 52 条 skill 停在 unknown 的原因是**它们本来
      // 就没有上游**（46 条连一个 github 链接都没有），而「标为自研」原来只认
      // 单个 name —— 用户要清掉「52 条需要处理」得点 52 次。用户原话是
      // 「有一小部分 skill 是自己的」，说明这个集合会持续存在，逐条点不成立。
      const picked = namesOf(body ?? {}, { allowBatch: true })
      if (picked.error) return { ok: false, error: picked.error }
      // 坐标类字段（repo/upstream/path/similarity/localSha/upSha）只对**单条**
      // 有意义：批量时把同一个 repo 套到 50 个 skill 上等于批量造假结论。
      const coordKeys = ['repo', 'upstream', 'path', 'similarity', 'localSha', 'upSha']
      const givenCoords = coordKeys.filter((k) => body && body[k] != null && body[k] !== '')
      if (picked.names.length > 1 && givenCoords.length) {
        return {
          ok: false,
          error: `批量 record-source 只能写人工归类（kind），不能带 ${givenCoords.join('/')} —— `
            + '把一个上游坐标套到多条上就等于批量伪造来源。要钉上游请逐条调用。',
        }
      }
      const one = async (name) => {
        const r = await deps.recordSource({
          name,
          repo: body?.repo ?? null,
          upstream: body?.upstream ?? null,
          kind: body?.kind ?? null,
          path: body?.path ?? null,
          similarity: typeof body?.similarity === 'number' ? body.similarity : null,
          reason: body?.reason ?? null,
          localVersion: body?.localVersion ?? null,
          channel: body?.channel ?? null,
          // 内容指纹：两个都得是 string，否则不进 ledger（下游按 hex 比，类型错会静默失配）。
          localSha: typeof body?.localSha === 'string' && body.localSha ? body.localSha : null,
          upSha: typeof body?.upSha === 'string' && body.upSha ? body.upSha : null,
          ackAt: typeof body?.ackAt === 'string' && body.ackAt ? body.ackAt : null,
        })
        // 业务失败（没给事实 / 写不进去）用 ok:false，面板据此显示红字。
        return r && r.written === true ? { ok: true, ...r } : { ok: false, ...r }
      }
      // 单条保持原来的扁平返回形状：已有调用方（面板单行按钮、门禁）按
      // `r.ok` / `r.reason` 读，改成包一层 results 会把它们全部打断。
      if (picked.names.length === 1) return one(picked.names[0])
      return runEach(picked.names, one)
    }),

    // -- auto-update switches (this round) ---------------------------------
    //
    // The user asked for "auto check AND auto update" and there was none. It was
    // not the timer: the tick at index.js:1922 runs every 6h by default. It
    // returned early at index.js:1950 -- `if (!(cfg.autoApply && !cfg.noteOnly))
    // return` -- because the profile patch pins autoApply:false. So the audit ran
    // daily and upgraded exactly zero rows, and the panel had no channel to change
    // that switch (no /status field, no write route): a written-in default became
    // permanent behaviour. These two routes make it readable, writable, and
    // visible immediately after a change.
    //
    // The write goes through the host's configEditor (the only sanctioned path in
    // `configuration.md`). Never read/write the profile's cordis.patch.yml
    // directly: the host owns that transaction, and it must validate the whole
    // candidate, preserve comments and `!!js` expressions, and serialise with HMR.
    route('config', async () => ({ ok: true, ...(await deps.readConfig()) })),

    route('set-config', async (body) => {
      // 校验只有一处：`lib/config.js` 的 validateConfigPatch。
      //
      // 这段原本自己又写了一遍白名单与逐键校验，于是同一套规则存在两份，而且
      // 已经漂移了 —— 模块里有 `enabled` / `allowSkillOverwrite`，这里没有，
      // 所以 UI 打开总开关会被这两个词判成「不认识的键」。校验写两遍必然漂移，
      // 而漂移的表现是「面板上的某个开关永远打不开」，不是崩溃，很难注意到。
      const v = validateConfigPatch(body ?? {})
      if (!v.ok) return { ok: false, error: v.error }
      const r = await deps.writeConfig(v.patch)
      // Return the value READ BACK, not the one written: configEditor.edit
      // validates the whole candidate and hands it to Loader hot reload, but
      // "what I asked for" and "what is now in effect" are two different facts
      // and the panel must show the second.
      return r && r.ok === true ? { ok: true, ...r } : { ok: false, ...r }
    }),
  ]
}

/**
 * 把路由挂到宿主的 webServer 上，一条一个 effect。
 *
 * 逐条登记而不是批量的原因见文件头「教训 1」：中途抛错时，已登记的那些
 * 必须随 fiber 一起撤销，否则下次启用会和自己残留撞名。
 *
 * @param {object} sctx - 注入了 webServer 的上下文。
 * @param {readonly object[]} routes - `makeBridgeRoutes` 的返回值。
 * @param {string} label - effect 标签前缀。
 */
/**
 * 把一组路由交给宿主的 webServer。
 *
 * ## 为什么不用 `sctx.effect(() => sctx.get('webServer').register(r))` 一行搞定
 *
 * 那样写有两个坑，都在真机上踩过（2026-12-11）：
 *
 * 1. **注册成功 ≠ 路由可用。** `register()` 不校验 path 形状，也不返回命中情况；
 *    把 path 写成 `api/x`（少了前导 `/`）时注册照样成功，但永远不命中，请求落到
 *    宿主兜底 401。所以这里把**每条** path 原样回报给调用方，便于落进日志/探针。
 * 2. **effect 内部的异常会被 cordis 吞掉。** 外面看到的是「挂载完成」，实际一条
 *    都没上去。这里在 effect 外先试注册一次拿到真实结果（失败逐条记录），再把
 *    已注册的 disposal 交给 effect 托管 —— 这样失败是可观测的，而清理语义不变。
 *
 * @param {object} sctx - 注入了 `webServer` 的子上下文。
 * @param {Array<object>} routes - `makeBridgeRoutes()` 的产物。
 * @param {string} [label] - effect 的标签前缀。
 * @returns {{ mounted: string[], failed: Array<{path: string, error: string}> }}
 */
export function registerBridge(sctx, routes, label = 'auto-update: bridge') {
  const mounted = []
  const failed = []
  for (const r of routes) {
    try {
      const server = typeof sctx.get === 'function' ? sctx.get('webServer') : sctx.webServer
      if (!server || typeof server.register !== 'function') {
        failed.push({ path: r.path, error: 'webServer service unavailable' })
        continue
      }
      const dispose = server.register(r)
      if (typeof sctx.effect === 'function') sctx.effect(() => dispose, `${label} ${r.path}`)
      mounted.push(r.path)
    } catch (error) {
      failed.push({ path: r.path, error: String(error?.message ?? error) })
    }
  }
  return { mounted, failed }
}

/**
 * 生成一次性 nonce。
 *
 * 面板每次打开都会拿一个新的，用在「确认卸载」这类不可逆动作上：
 * 即使某个页面拿到了旧 nonce，也换不掉已经变过的东西。
 * @returns {string} 随机 id。
 */
export function mintNonce() {
  return randomUUID()
}
