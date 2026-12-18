/**
 * 版本判定 + 上游查询缓存 + 收据账本。
 *
 * 三条被这台机器逼出来的纪律：
 *   1. 面板「检查更新」只认 npx/uvx 固定版本（dsh-overall-mcp/lib/updates.js:39-100），
 *      实测 25/25 条 detectable:false。这里按「本地版本从哪读 + 上游是谁」分派，不看命令形态。
 *   2. 没有上游就是 local-only，绝不把「查不到」写成「有更新」。
 *   3. GitHub 匿名限额 60/h/IP，一次全量审计就吃掉 20+，所以上游结果落盘缓存（默认 6h），
 *      并且单次审计有 GitHub 调用预算（默认 20），超了留到下次而不是记成 unknown 噪音。
 */
import { readFileSync, writeFileSync, mkdirSync, renameSync, existsSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { dirname, join } from 'node:path'
import { homedir } from 'node:os'
import { DSH_HOME } from './inventory.js'
import { probeLocal, loadOverrides, binOf, rememberUpstreams } from './probe.js'
import { findGithubToken, resolveSkillSource, readSkillSidecars, fetchCandidateBody, normalizeSkillBody, similarity, cachedSourceIsStale } from './skill-source.js'
import { skillhubLatest, skillhubIdentities, normalizeNamespace } from './skillhub.js'
import { categorize, shortDescription } from './categorize.js'

const UA = { 'user-agent': 'dsh-auto-update', accept: 'application/json' }
const TIMEOUT_MS = 12_000

/**
 * 单行审计的硬超时。见 `audit()` 里 `withRowTimeout` 处的注释：
 * 没有它，一行悬住就足以让整次审计永不结束。
 *
 * 90 秒的标定依据（2026-12-12 实测）：skill 行 8–31 秒、MCP 行 1–3 秒；
 * 一次慢上游 + 一次重试仍在 90 秒内。
 */
export const ROW_TIMEOUT_MS = 90_000

/**
 * 集合仓库暖机的预算。
 *
 * 暖机是 **整轮只付一次** 的开销：15 个仓库的 `git/trees?recursive=1`
 * 实测 34.1 秒（2026-12-14，真网络，3 个仓 ~1 MB 以上）。
 *
 * 为什么单独给它一个预算而不是共用行预算：它发生在 worker 启动**之前**，
 * 没有行的概念；但也不能无限等 —— 网络断时 15 × 45 秒超时 = 11 分钟，
 * 比它省下的网络预算贵得多。50 秒 = 一次实测暖机 + 半个超时余量，
 * 到点就停，剩下没查的仓记 `skipped`（不是「没有」，见 warmTrees）。
 */
const WARM_BUDGET_MS = 50_000

/**
 * 给一个 promise 套上硬超时。
 *
 * 与 `Promise.race([p, sleep])` 的差别在于**必须把定时器清掉**：审计一次跑
 * 339 行，每行留一个 90 秒的 `setTimeout`，峰值就是 8 路 × 90 秒的悬挂定时器，
 * 让进程在审计结束后仍然等着退出（`node --test` 与门禁会因此挂住）。
 *
 * 超时不取消原 promise（JS 没有通用的取消），只是不再等它 —— 它会自己
 * 因为内部的 AbortController 超时而结束，结果被丢弃。
 *
 * @template T
 * @param {Promise<T>} promise 被守护的 promise
 * @param {number} ms 超时毫秒
 * @param {string} label 超时时写进错误消息的名字（哪一行超时）
 * @returns {Promise<T>}
 */
export function withRowTimeout(promise, ms, label) {
  let timer = null
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`单行审计超时（${Math.round(ms / 1000)} 秒）：${label}`)
      err.code = 'ROW_TIMEOUT'
      reject(err)
    }, ms)
    // 绝不能在这里 `timer.unref()`。
    //
    // 我第一版加了它，理由是「别让定时器钉住进程退出」。门禁立刻把它照出来：
    // 一个**永不 resolve** 的 promise 喂进来，门禁自己的顶层 await 悬住
    // （`Detected unsettled top-level await`）—— 因为 `unref()` 的定时器不保持
    // 事件循环存活，而那时进程里恰好没有别的活干，于是定时器根本没机会触发，
    // 超时形同虚设。**「不钉住进程」与「超时必须能触发」在这里是同一个开关，
    // 取前者就等于取消超时。**
    //
    // 正确做法是靠 `finally` 里的 `clearTimeout`：无论 race 以哪条臂结算，
    // 定时器都会被清掉，进程不会被钉住，超时也一定有效。
  })
  return Promise.race([promise, timeout]).finally(() => {
    if (timer) clearTimeout(timer)
  })
}
/**
 * 数据目录。三层，优先级从上到下：
 *
 *   1. `DSH_AUTO_UPDATE_DATA` —— 显式指定，门禁/回归用它，永远最优先。
 *   2. **自动隔离** —— 被 `tmp/*.mjs` 这类临时脚本直接 `node` 起来时，落到
 *      `<脚本目录>/.autoupdate-test-data`，并在 stderr 打一行说明。
 *   3. 生产目录 `<DSH_HOME>/auto-update`。
 *
 * 第 2 层是 2026-12-16 补的，起因是**第 1 层靠自觉，而自觉不可靠**：
 * 当时 `tmp/` 下有二十多个脚本 import 本模块却没设这个变量，于是 142 条
 * `probe-skill` 假收据写进了用户的真实账本，且每条都是 `ok:false` —— 之后读收据
 * 的人会以为这些 skill 真的装过并失败了。逐个给那些文件加环境变量只治当次：
 * **下一轮新写的探针照样会漏**，因为漏了也不报错。所以把判据放到唯一必须经过的
 * 地方（本模块求值），并且让它出声。
 *
 * 判定为什么看 `argv[1]` 而不是 `NODE_ENV`：宿主 DSH 进程的 `argv[1]` 是 DSH 自己的
 * 入口（app.asar 里），永不落在 `tmp/` 下；临时脚本被 `node tmp/x.mjs` 直接起来时
 * `argv[1]` 就是那个 `.mjs`。两个世界不重叠，且不依赖调用方记得设任何东西。
 */
function resolveDataDir() {
  const explicit = process.env.DSH_AUTO_UPDATE_DATA
  if (explicit) return { dir: explicit, reason: 'env' }
  const entry = String(process.argv[1] || '')
  // `tmp/` 段下的任意深度脚本都算临时脚本。只认一级会让 `tmp/neg/x.mjs`
  // 这类嵌套脚本逃出隔离（2026-12-16 阴性对照实测逃掉过）。
  if (/(^|[\\/])tmp([\\/].*)?[\\/][^\\/]+\.(mjs|js)$/i.test(entry)) {
    return { dir: join(dirname(entry), '.autoupdate-test-data'), reason: 'tmp-script' }
  }
  return { dir: join(DSH_HOME, 'auto-update'), reason: 'production' }
}
const _dataDir = resolveDataDir()
// 写根：临时脚本落到隔离目录，宿主用生产目录。所有 `save*` / `appendReceipt` 只写这里。
const DATA_DIR = _dataDir.dir
// 读根：永远是生产目录。
const READ_DIR = join(DSH_HOME, 'auto-update')

/**
 * 读穿（copy-on-write）路径：先看自己写过的，没有才看生产。
 *
 * 为什么要拆读/写两个根（2026-12-16 的教训，两次）：最初把整个 DATA_DIR 一起
 * 挪走，`gate_auto_update_ui.mjs` 的端到端断言立刻 FAIL 5 条 —— 那条判据要拿
 * **真上游坐标**（repo/path）判 `remedy.auto === 'skill-raw'`，而隔离目录里没有
 * `upstream-cache.json`。把「防污染」做成「让端到端判据失效」，是拿安全措施
 * 删功能。第二版只隔离收据、缓存却仍**写**生产，于是临时探针会把用户的
 * `last-audit.json` 整个覆盖掉 —— 污染只是从账本挪到了快照。
 *
 * 最终切法：**写隔离，读穿透**。临时脚本写自己的目录，读不到再回落到生产，
 * 于是既看得见真坐标，又碰不到真文件。
 */
function writePath(name) {
  return join(DATA_DIR, name)
}
/**
 * 读路径**在调用时判定**，不能在模块求值时定死。
 *
 * 2026-12-16 踩到的实例：早先写成 `dataPath()` 在模块顶层把 `read` 一起算好，
 * 而那时隔离目录还不存在（第一个写入尚未发生）→ `read` 永远指着生产目录；
 * 于是 `saveLastAudit()` 写进隔离目录、`loadLastAudit()` 却读生产，
 * `gate_auto_update.mjs` 的「落盘后磁盘上也是 blocked」拿到 `undefined` 崩掉
 * （`Cannot read properties of undefined (reading 'state')`）。
 * 写与读必须是同一个判据的两次求值，不能一次求值后各存一份。
 */
function readPath(name) {
  const own = join(DATA_DIR, name)
  if (DATA_DIR === READ_DIR) return own
  return existsSync(own) ? own : join(READ_DIR, name)
}
if (_dataDir.reason === 'tmp-script') {
  // 出声，不静默：静默的自动改写比污染更难查（2026-12-16 的 `%20` 事故就是这样）。
  process.stderr.write(
    `[dsh-auto-update] 临时脚本：写入隔离到 ${DATA_DIR}；读不到时回落到 ${READ_DIR}\n`,
  )
}
const CACHE_FILE = writePath('upstream-cache.json')
const RESULT_FILE = writePath('last-audit.json')
const RECEIPT_FILE = writePath('receipts.jsonl')
export const DEFAULT_TTL_MS = 6 * 60 * 60 * 1000
/**
 * 失败结果的缓存时长。**不能跟成功结果共用 6h**：
 * 实测一次匿名限流（403）被当成功一样钉了 6 小时，期间每一次审计都报
 * 「上游限流，稍后重试」而其实是「早就该重查了」—— 把瞬时故障写成了永恒结论。
 * 60 秒足够挡住同一个 run 内的重复请求，又不会让一次抖动卡住半天。
 */
export const ERROR_TTL_MS = 60 * 1000

const readJsonSafe = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')) } catch { return null } }

function writeJsonAtomic(file, value) {
  try {
    mkdirSync(dirname(file), { recursive: true })
    const tmp = `${file}.tmp-${process.pid}`
    writeFileSync(tmp, JSON.stringify(value, null, 1), 'utf8')
    renameSync(tmp, file)
    return true
  } catch { return false }
}

export function loadCache() {
  // 读穿：自己的写优先，没有才看生产（见 readPath 注释）。
  const doc = readJsonSafe(readPath('upstream-cache.json'))
  return doc && typeof doc === 'object' && doc.entries ? doc : { version: 1, entries: {} }
}
export const saveCache = (cache) => writeJsonAtomic(CACHE_FILE, cache)
export const loadLastAudit = () => readJsonSafe(readPath('last-audit.json'))
export const saveLastAudit = (r) => writeJsonAtomic(RESULT_FILE, r)

/** 收据：每一次自动动作（安装/改文件）都必须留一条，失败也要留。 */
export function appendReceipt(rec) {
  try {
    mkdirSync(dirname(RECEIPT_FILE), { recursive: true })
    const line = JSON.stringify({ at: new Date().toISOString(), ...rec }) + '\n'
    // 不读穿：账本是追加式，读到生产内容再写回隔离目录只会制造副本；
    // 而写到生产就是当初 142 条假收据的来源。只认自己的那个文件。
    const prev = existsSync(RECEIPT_FILE) ? readFileSync(RECEIPT_FILE, 'utf8') : ''
    const trimmed = prev.length > 512 * 1024 ? prev.slice(prev.length - 256 * 1024) : prev
    writeFileSync(RECEIPT_FILE, trimmed + line, 'utf8')
    return true
  } catch { return false }
}
export const RECEIPT_PATH = RECEIPT_FILE
export const CACHE_PATH = CACHE_FILE
export const RESULT_PATH = RESULT_FILE
export const DATA_ROOT = DATA_DIR

/**
 * GitHub token，取一次就记住。
 *
 * 为什么必须有：实测本机 `~/.dsh/overall-mcp/github-auth.json` 里就有一个可用
 * token（`/rate_limit` 回 `remaining: 4976/5000`），但本模块原先只发 `user-agent`，
 * 于是全部按**匿名 60/h** 计算 —— 一次全量审计 25 条 MCP 直接打满，
 * 16 条被判成「上游限流」，看起来像网络问题，其实是自己没带凭证。
 * 拿不到 token 时不报错：匿名仍能查，只是额度小。
 */
let _ghToken
function githubToken() {
  if (_ghToken !== undefined) return _ghToken
  try {
    _ghToken = findGithubToken(homedir(), existsSync, (p) => readFileSync(p, 'utf8'))
  } catch { _ghToken = null }
  return _ghToken
}
/** 判据/回归用：强制指定 token（null = 走匿名），并清掉记忆。 */
export function setGithubToken(t) {
  _ghToken = t === undefined ? undefined : t
  return _ghToken
}
export const hasGithubToken = () => Boolean(githubToken())

async function jget(url) {
  const ac = new AbortController()
  const t = setTimeout(() => ac.abort(), TIMEOUT_MS)
  try {
    const token = githubToken()
    const headers = token ? { ...UA, authorization: `Bearer ${token}` } : UA
    const r = await fetch(url, { headers, signal: ac.signal })
    if (r.status === 404) return { ok: false, status: 404, error: 'not-found' }
    if (r.status === 403 || r.status === 429) {
      const reset = r.headers.get('x-ratelimit-reset')
      const remaining = r.headers.get('x-ratelimit-remaining')
      return {
        ok: false, status: r.status, error: 'rate-limited',
        resetMs: reset ? Number(reset) * 1000 - Date.now() : null,
        // 有没有带 token 决定了「等一小时」还是「配额小得可怜」，要报出去。
        authenticated: Boolean(token),
        remaining: remaining === null ? null : Number(remaining),
      }
    }
    if (!r.ok) return { ok: false, status: r.status, error: `http-${r.status}` }
    return { ok: true, status: r.status, body: await r.json() }
  } catch (e) {
    return { ok: false, error: e?.name === 'AbortError' ? 'timeout' : String(e?.message || e) }
  } finally {
    clearTimeout(t)
  }
}

export function parseSemver(v) {
  // 段数必须可变。Java/Maven 生态的四段版本（`4.2.5.4`）是常态，写死三段
  // 会让 jd-mcp-duo 的 `4.2.5.4` 与上游 tag `v4.2.5.4` 被判成「形态不可比」
  // —— 那是同一个版本，却报成 unknown。最少两段（`1.5`）也接受。
  const m = /^v?(\d+(?:\.\d+)+)(?:[-+](.*))?$/.exec(String(v ?? '').trim())
  if (!m) return null
  const nums = m[1].split('.').map(Number)
  if (nums.some((n) => !Number.isFinite(n))) return null
  return { nums, pre: m[2] || null }
}

export function semverCmp(a, b) {
  const x = parseSemver(a), y = parseSemver(b)
  if (!x || !y) return null
  // 按较长的段数比，缺的段当 0 —— `4.2.5` 与 `4.2.5.0` 是同一个版本。
  const len = Math.max(x.nums.length, y.nums.length)
  for (let i = 0; i < len; i++) {
    const l = x.nums[i] ?? 0
    const r = y.nums[i] ?? 0
    if (l !== r) return l > r ? 1 : -1
  }
  if (x.pre === y.pre) return 0
  if (!x.pre) return 1
  if (!y.pre) return -1
  return preCmp(x.pre, y.pre)
}

/**
 * 预发布标识符比较（semver 规范 §11 的第三条）。
 *
 * **不能直接比字符串**：`rc.9` 与 `rc.10` 按字典序会得出 `rc.9 > rc.10`，
 * 于是「本地 rc.9、上游 rc.10」被判成已是最新 —— 又是一个把「落后」
 * 伪装成「不用升」。真机踩到过的形态：xerj 的 `1.0.0-rc.101` 对
 * `1.0.0-rc.105`（那一对只是位数相同才碰巧对）。
 *
 * 规则：按 `.` 切段逐段比；两边都是纯数字则按数值比；一个数字一个
 * 非数字时数字段**更小**；都不是数字则按字典序。
 *
 * @param {string} a
 * @param {string} b
 * @returns {1 | 0 | -1}
 */
function preCmp(a, b) {
  const xs = String(a).split('.')
  const ys = String(b).split('.')
  const len = Math.max(xs.length, ys.length)
  for (let i = 0; i < len; i++) {
    const l = xs[i]
    const r = ys[i]
    // 段数少的那边视为「没有这一段」，规范里视为更小。
    if (l === undefined) return -1
    if (r === undefined) return 1
    const ln = /^\d+$/.test(l)
    const rn = /^\d+$/.test(r)
    if (ln && rn) {
      const d = Number(l) - Number(r)
      if (d !== 0) return d > 0 ? 1 : -1
      continue
    }
    if (ln !== rn) return ln ? -1 : 1
    if (l !== r) return l > r ? 1 : -1
  }
  return 0
}

/** npx/uvx/pipx 形态的包坐标（含钉死的版本）。 */
export function packageFromCommand(command, args) {
  const bin = binOf(command)
  const list = Array.isArray(args) ? args.slice() : []
  if (bin === 'npx' || bin === 'pnpx' || bin === 'bunx') {
    while (list.length && list[0].startsWith('-')) list.shift()
    const spec = list[0] || ''
    if (!spec || spec.startsWith('-')) return null
    const at = spec.lastIndexOf('@')
    const name = at > 0 ? spec.slice(0, at) : spec
    const pinned = at > 0 ? spec.slice(at + 1) : null
    return { eco: 'npm', name, pinned: pinned && /^\d/.test(pinned) ? pinned : null, floating: pinned === 'latest' || pinned === null }
  }
  if (bin === 'uvx' || bin === 'uv' || bin === 'pipx') {
    const i = list.indexOf('run')
    const cand = (i >= 0 ? list[i + 1] : list[0]) || ''
    if (!cand || cand.startsWith('-')) return null
    const m = /^([A-Za-z0-9._-]+)(?:==(.+))?$/.exec(cand)
    return m ? { eco: 'pypi', name: m[1], pinned: m[2] || null, floating: !m[2] } : null
  }
  return null
}

/**
 * 某个**文件**最后被改动的提交。
 *
 * `?path=<file>` 是 GitHub commits API 的文件过滤参数，返回的 `commit.author.date`
 * 才是「这份正文的成文时间」。没有它就只能拿仓库 head，而仓库 head 与单个文件
 * 毫无关系 —— 误报来源见 `githubUrl` 的注释。
 *
 * `since` 不传：要的就是最后一条，限定时间窗会把「很久没改」误判成「没有提交」。
 */
const fileCommitUrl = (up, path) => {
  const p = String(path || '').trim().replace(/^\/+/, '')
  const base = `https://api.github.com/repos/${up.ref}/commits?per_page=1`
  return p ? `${base}&path=${encodeURIComponent(p)}` : base
}

const upstreamUrl = (up) => up.eco === 'npm'
  ? `https://registry.npmjs.org/${encodeURIComponent(up.ref).replace('%40', '@').replace('%2F', '%2f')}/latest`
  : up.eco === 'pypi' ? `https://pypi.org/pypi/${up.ref}/json` : null

/**
 * 仓库级 URL（不含文件维度）。
 *
 * **`kind === 'commit'` 不能用来判「这个 SKILL.md 有没有更新」。**
 * 它查的是仓库 head，2026-12-12 真机就是这么把 33 条 skill 误报成 outdated 的：
 * `obra/superpowers` 的 head 每天都动，于是挂在它下面的每一个 skill 都被判
 * 「上游比本地新 38 天」，而其中大多数文件本身几年没改过。判文件要带 `path=`，
 * 走 `fileCommitUrl()`。
 */
const githubUrl = (up, kind) => kind === 'commit'
  ? `https://api.github.com/repos/${up.ref}/commits?per_page=1`
  : kind === 'tags'
    ? `https://api.github.com/repos/${up.ref}/tags?per_page=5`
    : kind === 'releases'
      ? `https://api.github.com/repos/${up.ref}/releases?per_page=5`
      : `https://api.github.com/repos/${up.ref}/releases/latest`

/**
 * 把毫秒时间戳写成人类读得懂的时刻（本地时区，精确到分钟）。
 *
 * 用 `toISOString()` 的 UTC 形式会让人反复换算 —— 判「谁更新」时差一小时
 * 就足以改变结论，显示成本地时间能少一次换算错误。
 */
export function fmtWhen(ms) {
  if (!Number.isFinite(ms)) return '时间未知'
  const d = new Date(ms)
  const p = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`
}

/**
 * 把毫秒差写成「3 天」「5 小时」这种跨度。
 *
 * 不写成「3.42 天」：这里要回答的是「差得够不够多」，不是精确时长，
 * 两位小数会让人误以为那是可比较的精度。
 */
export function fmtSpan(ms) {
  const n = Math.abs(Number(ms) || 0)
  const mins = Math.round(n / 60_000)
  if (mins < 60) return `${mins} 分钟`
  const hours = Math.round(mins / 60)
  if (hours < 48) return `${hours} 小时`
  const days = Math.round(hours / 24)
  if (days < 60) return `${days} 天`
  return `${Math.round(days / 30)} 个月`
}

/**
 * 从上游响应里取「这个版本是什么时候发的」（毫秒），取不到返回 null。
 *
 * 存在的理由：正文相似度只能回答「像不像」，回答不了「谁更新」。
 * 相似度 0.72 的 skill 到底是上游改过、还是本地手改过，只有**时间先后**能分开 ——
 * 而 GitHub commits API 每条都带 `commit.author.date`，一直都有，只是没被读。
 *
 * 诚实边界：这是**作者时间**（author date，作者最后一次改动该提交的时间），
 * 不是 committer date。rebase / cherry-pick 之后两者会不同，但用它回答
 * 「上游这份内容比本地的旧还是新」仍然是恰当的：本地 mtime 记的是「我什么时候
 * 拿到这份正文」，与正文的成文时间比先后是同类量。
 */
function pickDate(up, body) {
  if (!body) return null
  if (up.eco === 'github') {
    const first = Array.isArray(body) ? body[0] : body
    if (!first) return null
    const raw = first?.commit?.author?.date || first?.commit?.committer?.date || null
    const t = raw ? Date.parse(raw) : NaN
    return Number.isFinite(t) ? t : null
  }
  if (up.eco === 'npm') {
    const t = body.time ? Date.parse(body.time) : NaN
    return Number.isFinite(t) ? t : null
  }
  return null
}

function pickLatest(up, body) {
  if (!body) return null
  if (up.eco === 'npm') return body.version || null
  if (up.eco === 'pypi') return body?.info?.version || null
  if (up.eco === 'github') {
    // list 形态：commits[] / tags[] / releases[] 都取第一项。
    if (Array.isArray(body)) {
      const first = body[0]
      if (!first) return null
      if (first.sha) return String(first.sha).slice(0, 12)
      // tags 与 releases 的版本标识不同：tag 是 `name`（v1.2.3），release 是 `tag_name`。
      if (first.tag_name) return first.tag_name
      if (first.name) return first.name
      return null
    }
    // 单对象：releases/latest 是 tag_name；commits[0] 是 sha。
    return body.tag_name || (body.sha ? String(body.sha).slice(0, 12) : null)
  }
  return null
}

/** 查上游（带缓存）。有未过期缓存就直接用 —— GitHub 限额能活下来全靠这个。 */
export async function upstreamLatest(up, { cache, ttlMs = DEFAULT_TTL_MS, force = false, kind = 'release', filePath = null } = {}) {
  if (!up) return { latest: null, error: 'no-upstream' }
  // **path 必须进 key。** 同一个仓库下不同文件有各自的最后提交，共用一条缓存
  // 会让第二个文件直接拿到第一个文件的答案（`latest` 与 `upstreamAt` 一起错）。
  const p = kind === 'commit' && filePath ? String(filePath).replace(/^\/+/, '') : ''
  const key = up.eco === 'github'
    ? `github:${up.ref}:${kind}${p ? `:${p}` : ''}`
    : `${up.eco}:${up.ref}`
  const hit = cache?.entries?.[key]
  const now = Date.now()
  // 失败记录用短 TTL：否则一次 403 会被当成「结论」缓存一整天。
  const effTtl = hit?.error ? Math.min(ttlMs, ERROR_TTL_MS) : ttlMs
  if (!force && hit?.at && now - hit.at < effTtl) {
    return {
      latest: hit.latest ?? null, checkedAt: hit.at, fromCache: true, error: hit.error || null,
      // 上游日期也要跟着缓存走：判「谁更新」的两个量必须来自同一次查询，
      // 否则缓存命中时日期变 null，judge 会静默退回「说不清」。
      upstreamAt: hit.upstreamAt ?? null,
      ...(hit.authenticated === undefined ? {} : { authenticated: hit.authenticated }),
    }
  }
  const r = await jget(up.eco === 'github'
    ? (p ? fileCommitUrl(up, p) : githubUrl(up, kind))
    : upstreamUrl(up))
  const rec = {
    at: now, latest: r.ok ? pickLatest(up, r.body) : null, error: r.ok ? null : r.error,
    ...(r.ok ? { upstreamAt: pickDate(up, r.body) } : {}),
    ...(r.ok || r.authenticated === undefined ? {} : { authenticated: r.authenticated }),
  }
  if (cache) { cache.entries = cache.entries || {}; cache.entries[key] = rec }
  return {
    latest: rec.latest, checkedAt: now, fromCache: false, error: rec.error,
    upstreamAt: rec.upstreamAt ?? null, authenticated: r.authenticated,
  }
}

/**
 * 把一个本地 skill 解析到「某个具体发布身份」。
 *
 * 为什么必须有这一步：SkillHub 上 **slug 不是唯一键**。同一个 slug 可以被多个
 * namespace 各发一份，版本互不相同（实测 agent-browser 有 7 个身份，裸 slug 回 1.0.0，
 * 而 @org-b6kzcl68 是 1.0.4）。只传 slug 时详情端点由**服务端挑一个**返回，
 * 于是「本地 1.0.0、上游 1.0.0 → current」这句结论可能是在拿别人的包做证明。
 *
 * 三级策略，每一级都留下「依据是什么」，不猜：
 *   1. sidecar 记了 namespace（dsh-auto-update 装过一次之后会有）→ 直接用，by='sidecar'
 *   2. 没有 namespace → 枚举该 slug 的全部身份：
 *        a. 只有 1 个 → 就是它，by='sole'
 *        b. 多个，但**恰好一个**的版本与本地版本相同 → 就是它，by='version-match'
 *        c. 多个且版本吻合不唯一（0 个或多个）→ 无法判定，回落到裸 slug，
 *           但把 ambiguous + candidates 一并交出去，让 note 写清「这份不确定」。
 *
 * 诚实边界：b 的反推不是证明。两个 namespace 发同一版本时它判不出来（走 c）；
 * 本地版本被人手改过之后它也可能反推错。所以调用方必须把 by 报给用户，
 * 不能把「推断」写成「确认」。
 *
 * 可测性：`deps` 只为判据存在。默认就是真实的那两个函数；判据传入假实现
 * 才能确定性地跑到 `bare-owner` 分支 —— 那个分支的触发条件依赖市场当时
 * 恰好枚举不到某些 slug（skill-check 曾经能、现在不能），拿实时数据当
 * 断言等于把判据绑在别人的数据上，过去就这样假失败过一次。
 *
 * @returns {{hub:object, namespace:string|null, by:string|null, ambiguous:boolean, candidates:Array}}
 */
async function resolveSkillIdentity(entry, { cache, ttlMs, force, deps = null }) {
  const opts = { cache, ttlMs, force }
  const latestFn = deps?.skillhubLatest || skillhubLatest
  const identitiesFn = deps?.skillhubIdentities || skillhubIdentities
  if (entry.namespace) {
    const hub = await latestFn(entry.slug, { ...opts, namespace: entry.namespace })
    // sidecar 里的身份在服务端查不到（发布者删号/改名）→ 不能静默回落到裸 slug，
    // 那等于「拿别人的包来证明你没更新」。原样把 not-found 交出去，由调用方报 local-only。
    return { hub, namespace: entry.namespace, by: 'sidecar', ambiguous: false, candidates: [] }
  }
  const listed = await identitiesFn(entry.slug, opts)
  const candidates = listed.ok ? listed.identities : []
  if (candidates.length === 1) {
    const [only] = candidates
    const hub = await latestFn(entry.slug, { ...opts, namespace: only.namespace })
    return { hub, namespace: only.namespace, by: 'sole', ambiguous: false, candidates }
  }
  if (candidates.length > 1) {
    if (entry.version) {
      const same = candidates.filter((c) => c.version && semverCmp(c.version, entry.version) === 0)
      if (same.length === 1) {
        const hub = await latestFn(entry.slug, { ...opts, namespace: same[0].namespace })
        return { hub, namespace: same[0].namespace, by: 'version-match', ambiguous: false, candidates }
      }
    }
    // 多个身份且无法反推 → 不查裸 slug 然后假装知道。
    // 「报 current」在有歧义时是**假阴性**：另一个身份可能已经有新版，而你比的是别人的包。
    // 这里把全部候选交出去，由调用方按「所有候选都说没更新才算没更新」处理。
    return { hub: null, namespace: null, by: null, ambiguous: true, candidates }
  }
  // 搜索没枚举到（实测 2/19 会这样：skill-check 详情 200 但按 slug 搜索 exact=0）
  // → 只能先查裸 slug，但**不是就此放手**：详情响应自己带 namespace.canonicalName，
  // 那正是服务端这次挑给我们的身份。把它记下来，下一次起这条就是精确寻址，
  // 不再依赖「服务端挑一个」的运气。
  const hub = await latestFn(entry.slug, opts)
  const owner = normalizeNamespace(hub.owner)
  if (owner) return { hub, namespace: owner, by: 'bare-owner', ambiguous: false, candidates: [] }
  return { hub, namespace: null, by: null, ambiguous: false, candidates: [] }
}

/**
 * 判定一条。state ∈ current | outdated | local-only | unknown
 * remedy = 能不能自动做 / 要跑什么 / 风险是什么；auto:'never' 表示本插件永不自动执行。
 */
/**
 * 来源判定的持久缓存时长。
 *
 * 「这个 skill 的上游是谁」几乎不变，而 skills.sh 一次检索要 5-7 秒 ——
 * 285 条每轮都重查是不可接受的。但**失败要快重试**：一次网络抖动若钉 7 天，
 * 就会把「当时没查成」冻结成「查不到」。
 */
const SKILL_SRC_TTL_OK = 7 * 24 * 60 * 60 * 1000
const SKILL_SRC_TTL_MISS = 24 * 60 * 60 * 1000

/**
 * 来源判定**判据**的版本号。改判据就必须加一。
 *
 * 事故（2026-12-12）：`readWorkbuddyMarket` 原先把「WorkBuddy 缓存里登记了这个目录」
 * 当成「这是市场安装的 skill，可以查新版」，184 条用户自写的 skill 因此被报成
 * `verdict: 'market'`。判据改成只认 `marketplaceSource` 之后，`upstream-cache.json`
 * 里那 184 条旧结论**仍在 7 天 TTL 内**，面板继续显示旧答案 —— 改代码看不出任何变化，
 * 这也是「为什么有时候判断更新、有时候无法判断」的直接成因之一。
 *
 * 把版本号并进缓存键，旧条目自然失配，不需要用户手动删缓存文件。
 */
const SKILL_SRC_SCHEMA = 3

/** 缓存键带上判据版本；`hit.schema` 不等于当前版本即视为未命中。 */
function skillSrcKey(name) {
  return `skillsrc:v${SKILL_SRC_SCHEMA}:${name}`
}

/**
 * 「上游正文与本地一致」的门限。
 *
 * 与 `CONTENT_MATCH_MIN`（0.55，判「是不是同一个 skill」）**不是一回事**，
 * 混用会把两份差三成的文本判成「没变」。0.98 意味着只容许少量改动
 * （换行、末尾补充），任何实质内容变化都落进灰区交人工。
 */
const CONTENT_SAME_MIN = 0.98

/**
 * 给一条 skill 反查上游来源（带持久缓存 + 每轮预算）。
 *
 * 只在 judge() 的 skill 分支、且「sidecar 没给仓库」时调用 —— 这是 265 条
 * local-only 的唯一成因：来源反查函数一直存在且好用（实测相似度 0.999/1.0），
 * 但它只挂在面板的 /find-source 按钮上，审计主循环从不调用。
 */
async function resolveSkillUpstream(entry, ctx, { deadline = 0 } = {}) {
  const { cache, force } = ctx
  const key = skillSrcKey(entry.name)
  const hit = cache?.entries?.[key]
  const now = Date.now()
  if (!force && hit?.at) {
    const ttl = hit.verdict === 'unknown' ? SKILL_SRC_TTL_MISS : SKILL_SRC_TTL_OK
    // **命中缓存也要过一遍结构闸，否则「改代码」不会「改结论」。**
    //
    // 事故（2026-12-15 真机）：`imagegen` 与 `hindsight-coding-agent` 在
    // 23:36 加上 `pathLooksLikeSkillMd` **之前**（22:52/22:53）写进了缓存，
    // 于是新代码跑起来仍然从缓存里取回两条坏坐标：
    //   · imagegen            -> skills/working-with-codex/references/imagegen-SKILL.md
    //   · hindsight-coding-agent -> hindsight-docs/docs-integrations/skills.md
    // 两条 basename 都不是 SKILL.md，现行闸一定拦得住 —— 但缓存分支
    // **整个绕过了闸门**，`found` 结论一路送到面板（state 还是 local-only，
    // 因为它们的上游时间比本地旧，用户看到的是一条「有上游但不用更新」的假事实）。
    //
    // 判据不能只在写缓存时成立、读缓存时失效：那是两套判据。缓存是**结论的搬运工**，
    // 不是免检通道。读时重验一次，命中坏坐标就当作未命中，走下面的真实反查。
    //
    // 成本：纯字符串判断，无网络、无磁盘读，7 天 TTL 也照旧生效。
    const stale = cachedSourceIsStale(hit)
    if (!stale && now - hit.at < ttl) return { ...hit, fromCache: true }
  }
  // 预算：每一轮审计最多反查 N 条。超了**不猜**，交给上层按「本轮未查」处理。
  const budget = ctx.sourceBudget
  if (budget && budget.used >= budget.max) return null
  if (budget) budget.used++

  let meta = null
  try {
    meta = readSkillSidecars(entry.dir, existsSync, (q) => readFileSync(q, 'utf8')).meta
  } catch { meta = null }
  let md = ''
  try { md = readFileSync(join(entry.dir, 'SKILL.md'), 'utf8') } catch { /* 没有 SKILL.md 也能靠 sidecar */ }
  // workbuddy 的市场缓存：265 条里 227 条的来源唯一线索就在这里（filePath 是绝对路径）。
  const marketCaches = []
  const push = (q) => { if (q && !marketCaches.includes(q)) marketCaches.push(q) }
  push(join(homedir(), '.workbuddy', '.skill-list-cache.json'))
  if (process.env.WORKBUDDY_HOME) push(join(process.env.WORKBUDDY_HOME, '.skill-list-cache.json'))
  const token = findGithubToken(homedir(), existsSync, (q) => readFileSync(q, 'utf8'))
  // githubCodeSearch:false —— code search 认证后每分钟只有 10 次，285 条一轮必然
  // 撞墙；skills.sh（不限流、直接给 owner/repo）才是这一轮的主力。
  const resolved = await resolveSkillSource(
    { name: entry.name, dir: entry.dir, meta, md, slug: entry.slug },
    {
      token,
      marketCachePaths: marketCaches,
      githubCodeSearch: false,
      // 整行的截止时刻，一路传到 `fetchCandidateBodyDetailed`。
      // 缺了它会退化成「每个候选各吃一份预算」，8 个候选就能越过行上限。
      deadline,
      // 第 2.7 档：网页搜索。插在这里而不是再往下一档，是因为它**不占**
      // code search 那 10 次/分钟的预算，而 skills.sh 已经先跑过（结构化坐标优先）。
      // `ctx.webSearch` 为空表示宿主没提供搜索服务 —— 这一档整体跳过，
      // `lib/skill-source.js` 不会因此编造「搜了没有」。
      webSearch: ctx.webSearch || null,
      webSearchFn: ctx.webSearch || null,
    },
  )
  // `name` 必须写进缓存记录：`cachedSourceIsStale()` 读缓存时要用它重验
  // 「路径目录名与这个 skill 名是否一致」（见 skill-source.js 里那一节）。
  // 不存的话，读侧只能看到 `repo`/`path`，**无证据就无法否决**，旧错误记录
  // 照样会 TTL 7 天内一直生效 —— 那正是 `imagegen`/`hindsight-coding-agent`
  // 两条旧事故的形态。
  const rec = { at: now, schema: SKILL_SRC_SCHEMA, name: entry.name, ...resolved }
  if (cache) {
    cache.entries = cache.entries || {}
    cache.entries[key] = rec
  }
  return rec
}

/**
 * 判一行的更新状态。
 *
 * `opts.probe` 可以传一份**已经算好的探针结果**，两个用途：
 *   1. 真实路径的性能：audit 为了做 GitHub 配额预算，在调用前已经 probeLocal 过
 *      一次（见 audit 里的 `const probe = probeLocal(entry, overrides)`）。不复用
 *      就等于每行把探针跑两遍 —— 而探针里有 `xerj.exe --version` 这类**起子进程**
 *      的读取，342 行乘两遍不是小开销。
 *   2. 可测性：判据要能注入人造探针（比如「exe 缺失但包装着」），否则只能靠
 *      真实磁盘状态碰运气，而这种状态恰恰是最难复现的。
 */
export async function judge(entry, ctx, opts = {}) {
  const { overrides, cache, ttlMs, force, profile } = ctx
  const probe = opts.probe || probeLocal(entry, overrides)
  const base = {
    name: entry.name, kind: entry.kind, managed: entry.managed || null,
    // dir / slug 只对 skill 有意义：升级要用它们定位目标目录与市场键。
    ...(entry.dir ? { dir: entry.dir } : {}),
    ...(entry.slug ? { slug: entry.slug } : {}),
    // command/args 必须跟着行走：升级后的**实测验证**要重跑 probeLocal 才能读到
    // 新的 commit / 版本，而 audit 行原本只有名字与坐标。不带上它们，
    // `verifyInstalled` 对 git 直装的 MCP 只能报 not-installed —— 那会把一次
    // 成功的升级记成失败收据（rust-anything 5.2.0 事故的同类错误，方向相反）。
    ...(entry.command ? { command: entry.command } : {}),
    ...(Array.isArray(entry.args) && entry.args.length ? { args: entry.args } : {}),
    // gitHosted 插件的本地 commit 指纹来自 lockfile（package.json 与 node_modules
    // 都不记 commit）。没有它就只能报 unknown —— 见 inventory.js 的 lockfilePinned。
    ...(entry.lockedCommit ? { lockedCommit: entry.lockedCommit } : {}),
    // loader entry id，只有想关掉这条时才用得上（pluginManager.setPluginEnabled
    // 只认它，不认显示名）。放在行里而不是让 Host 反查，是因为 MCP 的显示名与
    // entry id 之间没有可推导规则（`xerj` ↔ `mcp-xerj`、`restack` ↔ `mcp-restack`），
    // 反查一旦碰上重名就会关错行 —— 关错 MCP 比关不掉更难查。
    ...(entry.entryId ? { entryId: entry.entryId } : {}),
    // enabled 决定按钮该写什么字。缺了它，面板只能一律显示「停用」——
    // 已经停用的行点一下会再写一次 disabled:true，看着像没反应。
    ...(typeof entry.enabled === 'boolean' ? { enabled: entry.enabled } : {}),
    // skill 的 invocation 状态单独带一档：`enabled:false` 只说「关着」，
    // 说不清是**关掉**还是**frontmatter 坏掉被宿主丢弃**——这两件事对用户的
    // 处置完全不同（前者点「启用」，后者必须手改文件）。
    ...(entry.invocationState ? { invocationState: entry.invocationState } : {}),
    // 描述与分类：面板上「这条是干什么的」和「它属于哪一类」的唯一来源。
    //
    // 两件事都必须在**这里**算，不能留给 client：client 只有审计行，没有读磁盘的权限；
    // 而 collectSkills 已经读过每份 SKILL.md 的全文，描述在那一层拿是零成本的。
    // `shortDescription` 把 2778 字的描述压到一句（无描述时兜 null，面板显示「无描述」，
    // 而不是一个空行 —— 用户要知道那是**事实**而不是加载失败）。
    description: shortDescription(entry.description || '') || null,
    ...(() => {
      const c = categorize({
        kind: entry.kind, name: entry.name,
        // 分类只看名字与描述；**不要把 command/args 传进去**。
        // 实测：`antidebug-breaker` 的 args 里含 `.../mcp/src/index.js`，
        // 传进去会让「检索/索引」规则命中，把逆向 skill 分进检索。
        description: entry.description || '',
      })
      return { category: c.id, categoryLabel: c.label, categoryWhy: c.why, categoryBy: c.by }
    })(),
  }

  // npx/uvx 形态的原生行：命令本身就带坐标（drawio 就是 @next-ai-drawio/mcp-server@latest）
  let upstream = probe.upstream
  let local = probe.local
  let via = probe.via
  // 采集器在行上直接写明的版本（`npm i -g` 的全局包走这条）。
  //
  // npm 全局包的可执行是 `<prefix>/<cli>.cmd`（shim），不是包目录，所以
  // `probeLocal` 只看到「一个裸二进制」，跑 `--version` 又常常不打印版本
  // （实测 pnpm.cmd 直接空输出），于是 `local` 恒为 null —— 上游版本读到了、
  // 本地读不到，7 条全判 unknown（2026-12-18）。
  //
  // 而采集器读的是 `<node_modules>/<pkg>/package.json` 的 `version`，
  // 那是**同一个包**的权威版本声明，比跑 --version 可靠。所以：
  // probe 读不到时才采用它（probe 是现场证据，优先级仍然更高）。
  if (!local && entry.version) {
    local = String(entry.version)
    via = via && via !== 'none' ? via : 'package.json(collector)'
  }
  // 采集器在行上直接写明的坐标（`pypi:cad` / `npm:x`）。
  //
  // `uv tool install` 装的独立 CLI 就走这条：它的 command 是
  // `~/.local/bin/cad.exe`（uv 的 shim），**既不指向 node_modules 也不在
  // uv/tools 目录里**，所以 probeLocal 认不出任何生态，`probe.upstream` 为 null。
  // 没有这一步，inventory 采进来的 uv-tool 行会全部落进 local-only ——
  // 「采到了但永远不说可更新」，等于白采（2026-12-18 实测 4/4 都是这个结果）。
  //
  // 只在 probe 读不到时才采用：probe 是**现场证据**，优先级必须高于行上的声明。
  if (!upstream && entry.upstream) {
    const m = /^(npm|pypi|github):(.+)$/i.exec(String(entry.upstream))
    if (m) upstream = { eco: m[1].toLowerCase(), ref: m[2] }
  }
  if (!upstream && entry.kind === 'mcp') {
    const pkg = packageFromCommand(entry.command, entry.args)
    if (pkg) {
      upstream = { eco: pkg.eco, ref: pkg.name }
      if (pkg.pinned) { local = pkg.pinned; via = 'command-pinned' }
      else if (!local) { local = null; via = via === 'none' ? 'command-floating' : via }
    }
  }
  // 插件：npm 范围的依赖，本地版本取自 node_modules，上游取自范围名
  if (!upstream && entry.kind === 'plugin' && entry.npmSpec) upstream = { eco: 'npm', ref: entry.npmSpec }

  // 判定依据。按 commit 判时，local/latest 两个字段里一个是版本号、
  // 另一个是 sha，直接并列显示会读成「0.1.0 → 8171dab29162」——
  // 两个根本不是同一度量。面板据 basis 改写展示。
  let basis = null
  // 来源反查的结论：让面板能区分「本地自写」「市场登记但查不到来源」「已定到上游仓库」。
  let sourceInfo = null
  // 内容指纹（确认来源那一刻的两侧 sha256）。算出来的地方就在下面的正文比对里。
  let contentFingerprint = null

  const out = (state, latest, note, remedy) => ({
    ...base, state, local, latest, via,
    upstream: upstream ? `${upstream.eco}:${upstream.ref}` : null,
    channel: probe.channel || upstream?.eco || 'manual',
    // 人工归类必须走到行上：自研（self-developed）与厂商自带（vendor-*）不是
    // 「读不出来」，而是本来就没有上游。面板据此把它们收进「无需更新」分组，
    // 而不是和真正没查到的 unknown 混在一起。
    ...(probe.classification ? { classification: probe.classification } : {}),
    // 本地安装（uv tool 从本机 .whl/目录装）必须走到行上。
    //
    // 审计的「每条 MCP 都必须可归因」不变量有三种成立方式：有上游 / 有人工归类 /
    // 是本地安装的文件。第三种由采集器写在 entry 上（`localOnlyInstall`），
    // 而 `out()` 不透传它的话，这一行在审计里就是孤儿 —— 不是数据缺失，
    // 是字段没走到位（2026-12-18 实测 skillspector 就是这样卡住的）。
    ...(entry.localOnlyInstall ? {
      localOnlyInstall: true,
      ...(entry.installPath ? { installPath: entry.installPath } : {}),
    } : {}),
    ...(probe.localVersionUnreliable ? { localVersionUnreliable: true } : {}),
    // 「装上了但用不了」必须走到行上，否则 front 报 current 就是假阳性。
    // 实测 rust-anything@5.3.1：包在、版本号读得出、上游也是 5.3.1，于是判
    // `current`(已是最新) —— 可它的 MCP 根本起不来（配置指向的 exe 从未生成，
    // 平台子包缺装）。用户点「已是最新」不会有任何动作，环境就一直坏着。
    ...(probe.missingExe ? { missingExe: probe.missingExe } : {}),
    ...(probe.broken ? { broken: probe.broken } : {}),
    ...(basis ? { basis } : {}),
    ...(sourceInfo ? { source: sourceInfo } : {}),
    // 供面板「记为上游」时一并提交的内容指纹。judge 已经算过两侧正文，
    // 这时不算就等于让面板去重复下载一次上游 SKILL.md。
    ...(contentFingerprint ? { contentFingerprint } : {}),
    note: note || null, remedy: remedy || null,
  })

  const query = async (kind) => {
    // 可注入：判据要能造出「上游某时刻更新过」这个状态，否则灰区 fall-through
    // 那条路径在离线环境里永远跑不到（GitHub 不可达时只会走 rate-limited 分支）。
    const upstreamFn = ctx.deps?.upstreamLatest || upstreamLatest
    // `filePath` 只对 commits 有意义：它把「仓库 head」换成「这份文件的最后提交」。
    const r = await upstreamFn(upstream, {
      cache, ttlMs, force, kind,
      filePath: kind === 'commit' ? (sourceInfo?.path || null) : null,
    })
    if (r.error === 'rate-limited') {
      const why = r.authenticated === false
        ? '本次是**匿名**请求（60/h）。本机有待用的 GitHub token，却没被带上 —— 这是缺陷，不是网络问题'
        : '已带 token，额度用尽'
      return { stop: out('unknown', null, `上游限流（${why}），稍后重试`, null) }
    }
    if (r.error === 'not-found') return { stop: out('unknown', null, `上游不存在或该仓库无 ${kind === 'commit' ? ' commits' : ' release'}`, null) }
    if (r.error) return { stop: out('unknown', null, `上游查询失败：${r.error}`, null) }
    if (!r.latest) return { stop: out('unknown', null, '上游没有可读的版本号', null) }
    return { latest: r.latest, fromCache: r.fromCache, checkedAt: r.checkedAt, upstreamAt: r.upstreamAt ?? null }
  }

  // 「装上了但起不来」优先于一切版本结论。
  //
  // 实测 rust-anything@5.3.1：包在、版本读得出 5.3.1、上游也是 5.3.1，于是
  // semverFlow 判 cmp>=0 → `current`（已是最新）。可它的 MCP 根本起不来 ——
  // 配置指向的 `binaries/win32-x64/rust-anything.exe` 从未生成，平台子包
  // rust-anything-win32-x64 缺装。用户看到「已是最新」不会有任何动作，
  // 环境就一直坏着，而 bad-versions.json 里早已记着这件事（2026-12-12 06:23）。
  //
  // 版本号相等 ≠ 可用。这一档必须单列，且 remedy 指向「重装该包」而不是升级。
  if (probe.missingExe || probe.broken) {
    return out('broken', local,
      `已装 ${local || '?'}，但 ${probe.note || '这个条目现在用不了'}`,
      remedyFor(entry, upstream, local, local, profile, probe))
  }

  const semverFlow = async () => {
    const q = await query('release')
    if (q.stop) return q.stop
    const cmp = local ? semverCmp(local, q.latest) : null
    if (local === null) {
      return out('unknown', q.latest, `本地未记录版本（${via}），只有上游 ${q.latest}`, null)
    }
    if (cmp === null) return out('unknown', q.latest, `版本号形态不可比（本地 ${local}）`, null)
    if (cmp >= 0) return out('current', q.latest, null, null)
    return out('outdated', q.latest, `本地 ${local} → 上游 ${q.latest}`, remedyFor(entry, upstream, local, q.latest, profile, probe))
  }

  /**
   * GitHub 仓库的上游判定。三级，每级都写下「依据是什么」，不猜：
   *   1. releases 里有带版本号的 tag（最常见）→ 直接 semver 比，与 npm/pypi 同判据
   *   2. 无 release 但 tags 有版本号（很多库只打 tag 不发 release）→ 同样 semver 比
   *   3. 两者都没有版本号 → **只有 commit 可比**：
   *        a. 本地记了 commit（git 直装时 direct_url.json 里有）→ 相等即 current，
   *           不等即 outdated。这是完整判据，不是猜测。
   *        b. 本地没记 commit（裸二进制/无 direct_url）→ unknown，说明缺什么。
   *
   * 为什么必须查三层：实测 `TLSRUF/re-audit` 的 `/releases/latest` 返回 404、
   * `/releases` 与 `/tags` 都返回 `[]`，只有 `/commits` 有 `8753ede8` ——
   * 只查 release 的实现会把它永远判成 unknown，而它其实完全可比（有 commit 指纹）。
   */
  const githubFlow = async (localCommit) => {
    // ★ 本地版本号不可信时不比版本。
    //
    // 实测 `tools/CyberChef-MCP`：package.json.version 是它 vendor 的
    // CyberChef 本体 11.5.0，而仓库的 tag 是 v4.2.1 —— 按 semver 比会得出
    // 「11.5.0 > 4.2.1 = 已是最新」，而它其实落后不知多少个 commit。
    // 这是最坏的一类错：把「追不到」伪装成「不用升」。探针用
    // localVersionUnreliable 标出这类目录，这里就跳过 ①② 直接按 commit 判。
    const versionTrustworthy = !probe?.localVersionUnreliable
    const rel = versionTrustworthy
      ? await upstreamLatest(upstream, { cache, ttlMs, force, kind: 'releases' })
      : { latest: null, error: null }
    if (rel.error === 'rate-limited') {
      const why = rel.authenticated === false ? '匿名（60/h）' : '已带 token'
      return out('unknown', null, `上游限流（${why}），稍后重试`, null)
    }
    // ★ 传输错误 ≠ 「上游没有 release」。
    //
    // 实测 xerj：`releases` 请求超时（那次 60s 没回来），`rel.latest` 是 null，
    // 而 tags 回退的条件里带着 `!rel.error`，于是连 tags 都不查，直接掉进 commit
    // 分支，输出的 note 成了「上游无 release/tag」—— 而上游明明有
    // `v1.0.0-rc.106`（本地 1.0.0-rc.101 落后 5 个 rc）。把「没问到」写成
    // 「不存在」，比报 unknown 更糟：用户会据此认为这个项目不发 release。
    //
    // 所以：任何非 rate-limit 的错误都先**再试一次另一个端点**（releases 挂了
    // 不代表 tags 也挂），两条都失败就如实报传输失败，不下「没有 release」的结论。
    let tagged = rel.latest
    let via2 = 'release'
    if (!tagged && rel.error) {
      const tg2 = await upstreamLatest(upstream, { cache, ttlMs, force, kind: 'tags' })
      if (!tg2.error && tg2.latest) { tagged = tg2.latest; via2 = 'tag' }
      else {
        return out('unknown', null,
          `上游请求失败（releases: ${rel.error}；tags: ${tg2.error || '无结果'}），这是传输问题而不是「没有 release」，稍后重试`,
          { auto: 'never', risk: 'low', command: null, caveat: '上游查询失败，不代表本地版本已是最新；稍后重新检查' })
      }
    }
    if (versionTrustworthy && !tagged && !rel.error) {
      // ② tag（release 为空数组时 pickLatest 给 null，但请求本身是成功的）
      const tg = await upstreamLatest(upstream, { cache, ttlMs, force, kind: 'tags' })
      if (!tg.error && tg.latest) { tagged = tg.latest; via2 = 'tag' }
    }
    if (tagged) {
      const cmp = local ? semverCmp(local, tagged) : null
      if (local === null) {
        return out('unknown', tagged, `上游${via2} ${tagged}；本地未记录版本（${via}）`, null)
      }
      if (cmp === null) {
        return out('unknown', tagged, `上游${via2} ${tagged}；本地版本形态不可比（${local}）`,
          { auto: 'never', risk: 'medium', command: null, caveat: `需人工比对；本地 ${local} 与上游 ${tagged} 不是同一套版本命名` })
      }
      if (cmp >= 0) return out('current', tagged, null, null)
      return out('outdated', tagged,
        `本地 ${local} → 上游${via2} ${tagged}`,
        remedyFor(entry, upstream, local, tagged, profile, probe))
    }

    // ③ 没有版本号（或版本号不可信），只剩 commit
    const q = await query('commit')
    if (q.stop) return q.stop
    if (localCommit) {
      basis = 'commit'
      const same = String(localCommit).toLowerCase().startsWith(String(q.latest).toLowerCase())
        || String(q.latest).toLowerCase().startsWith(String(localCommit).toLowerCase().slice(0, 12))
      if (same) return out('current', q.latest, `本地 commit 与上游 head 一致（${String(localCommit).slice(0, 8)}）`, null)
      const whyTag = versionTrustworthy
        ? '上游无 release/tag'
        : `本地版本号不可信（${local} 是 vendor 的本体版本，不是仓库 tag）`
      return out('outdated', q.latest,
        `本地 commit ${String(localCommit).slice(0, 8)} → 上游 head ${q.latest}（${whyTag}，只能按 commit 判）`,
        remedyFor(entry, upstream, local, q.latest, profile, probe))
    }
    return out('unknown', q.latest,
      versionTrustworthy
        ? `上游无 release/tag，head ${q.latest}；本地${local ? ` ${local}` : ''}无 commit 指纹（${via}），无法判定`
        // 措辞分两类，因为修复手段不同：
        //   同一产品、命名不同   → 需要人工看一眼标签规则
        //   根本是两个产品       → 换一个可比的本地来源，或接受只能报 commit
        : `本地 ${local} 与 ${upstream.ref} 的发行版不同尺度（常见于版本读自厂商主程序，而上游是单独发布的 MCP），
          且本地没有 .git 指纹，无法判定；上游 head ${q.latest}`,
      { auto: 'never', risk: 'high', command: null,
        caveat: '需人工比对 CHANGELOG，或重装后取得 commit 指纹' })
  }

  // 人工归类是**结论**，不是线索 —— 必须先于所有上游查询短路。
  //
  // 这三类（自研 / 厂商自带 / 厂商服务）的含义就是「本来就没有上游」，是用户在
  // 面板上点过「标为自研」写进 upstreams.json 的。可在 2026-12-15 之前，
  // `classification` 只被 `out()` 附到行上做**装饰**，`state` 照样往下走完
  // 「查 GitHub → 查 skills.sh → 网页搜索」全过程，最后停在 `unknown`。实测后果：
  //   · 21 条已登记的 skill 每轮都要跑一遍完整反查（它们注定查不到，纯浪费预算，
  //     而 sourceLookupBudget 是全体共享的 —— 它们把配额吃掉，真正可能查到上游的
  //     那几条就没机会了）；
  //   · 面板把它们算进 `actionable`（client.js 的 counts 里 `unknown` 计入待处理），
  //     用户永远看到「N 条需要处理」，而那 N 条里有一半是他自己写的；
  //   · 头部注释说「面板据此把它们收进无需更新分组」，但这个分组按 **state** 聚合，
  //     classification 从不影响 state —— 注释描述的行为从未存在过。
  //
  // 状态取 `local-only` 而不是新造一个：它的定义正是「本机没有找到任何上游」，
  // 而人工归类是这一条的**人工确认版**，两者对用户是同一件事（无需更新）。
  // 差别由 `classification` 徽标表达（面板已渲染「自研 / 厂商自带 / 厂商服务」）。
  //
  // 只在**没有上游坐标**时短路：`recordManualSource` 允许同时记 `_kind` 与 upstream，
  // 那种情况下用户是「记了上游、顺手标了类别」，仍应按上游判有没有更新。
  if (probe.classification && !upstream) {
    return out('local-only', null,
      probe.note || '人工归类为「' + probe.classification + '」：本来就没有上游，无需更新',
      { auto: 'never', risk: 'low', command: null,
        caveat: '人工归类写在 ~/.dsh/auto-update/upstreams.json 的 _kind；要恢复自动检测请删掉该条' })
  }

  // MCP
  if (entry.kind === 'mcp') {
    if (upstream && (upstream.eco === 'npm' || upstream.eco === 'pypi')) return semverFlow()
    if (upstream?.eco === 'github') return githubFlow(probe.gitCommit)
    return out('local-only', null,
      probe.note || (entry.managed === 'dsh-native'
        ? 'DSH 原生 MCP 行，命令指向本地脚本/二进制，无发布坐标'
        : (entry.panelUpdateCheck?.reason || '未通过包管理器启动，无可比对的发布版本')),
      entry.managed === 'dsh-native'
        ? { auto: 'never', risk: 'low', command: null, caveat: '升级 = 更新该 bundle 或它指向的二进制，然后重启 DSH' }
        : null)
  }

  // Skill
  if (entry.kind === 'skill') {
    // 带 slug 的才是从市场装来的（_skillhub_meta.json / _meta.json 里那个 slug），
    // 也只有它们有可比版本。SkillHub 给 latestVersion.version，ClawHub 只给时间戳。
    if (!upstream && entry.slug) {
      // skill 的「本地版本」来自 sidecar 元数据，不走 probeLocal（它只处理 mcp/plugin 命令形态）。
      if (entry.version && !local) { local = entry.version; via = entry.metaFile || 'skill-meta' }
      const ident = await resolveSkillIdentity(entry, { cache, ttlMs, force, deps: ctx.deps || null })

      // 有歧义且无法确定身份 → **不能**拿裸 slug 的答案冒充结论。
      // 逐个身份查一遍，全部齐了才谈「有没有更新」；任何分歧都报未知而不是 current。
      if (ident.ambiguous) {
        const probes = []
        for (const c of ident.candidates) {
          const h = await (ctx.deps?.skillhubLatest || skillhubLatest)(entry.slug, { cache, ttlMs, force, namespace: c.namespace })
          probes.push({ namespace: c.namespace, latest: h.latest, error: h.error })
        }
        const readable = probes.filter((p) => p.latest)
        if (!readable.length) {
          return out('unknown', null,
            `slug=${entry.slug} 在市场上有 ${ident.candidates.length} 个身份，全部未能取到版本`, null)
        }
        const cmpAll = entry.version ? readable.map((p) => semverCmp(entry.version, p.latest)) : null
        // 只有「所有身份都不比本地新」才是确定没更新。任一身份更新 → 报 unknown，
        // 因为不知道该装谁：装错身份会把本地覆盖成另一个人的包。
        if (cmpAll && cmpAll.every((c) => c !== null && c >= 0)) {
          return out('current', entry.version,
            `slug=${entry.slug} 在市场上有 ${ident.candidates.length} 个身份，逐个体比对后均不高于本地 ${entry.version}` +
            `（${readable.map((p) => `${p.namespace}=${p.latest}`).join(', ')}）`, null)
        }
        // 注意方向：semverCmp(local, upstream) < 0 才是「上游更新」。
        // 写反了会把最老的身份当成「更高的那个」报进 latest（本行首版就写反过）。
        const newer = readable.filter((p) => semverCmp(entry.version || '0.0.0', p.latest) < 0)
        const top = newer.sort((a, b) => semverCmp(b.latest, a.latest))[0] || null
        return out('unknown', top?.latest ?? null,
          `slug=${entry.slug} 在市场上有 ${ident.candidates.length} 个身份且版本不同：` +
          `${readable.map((p) => `${p.namespace}=${p.latest}`).join(', ')}；本地 ${entry.version || '未知'}。` +
          `无法确定该跟哪一个（装错身份等于把本地换成别人的包），请先指定 namespace 再更新`, {
          auto: 'never', risk: 'high', command: null,
          caveat: '同 slug 多发布者。确认身份后可用 auto_update_apply 指定 namespace，或手动从市场页面安装',
        })
      }

      const hub = ident.hub
      if (hub.error === 'not-found') {
        // A delisted entry is NOT "self-written". We have positive evidence that it
        // WAS installed from the market (the sidecar carries a slug) and that the
        // market no longer carries it. That is 'market' -- registered, but no
        // traceable coordinates any more -- never 'local-only' ('we found no
        // upstream at all'). Measured 2026-12-15: skill-creator-king hits this
        // branch and was labelled self-written while its own note said
        // "the source may have been delisted" -- one row, two contradictions.
        return out('market', null,
          `本地有市场元数据（slug=${entry.slug}）但 SkillHub 已无此条目，来源可能已下架`, null)
      }
      if (hub.error === 'rate-limited') {
        return out('unknown', null, 'SkillHub 限流，稍后重试', null)
      }
      if (hub.error) return out('unknown', null, `SkillHub 查询失败：${hub.error}`, null)
      const latest = hub.latest
      if (!latest) {
        return out('unknown', null, `SkillHub 有条目但未给出 latestVersion.version（slug=${entry.slug}）`, null)
      }
      if (!entry.version) {
        return out('unknown', latest,
          `本地未记录版本（${entry.metaFile || '无 sidecar'}），只有上游 ${latest}` +
          (ident.namespace ? `（身份 ${ident.namespace}）` : ''), null)
      }
      const cmpHub = semverCmp(entry.version, latest)
      if (cmpHub === null) return out('unknown', latest, `版本号形态不可比（本地 ${entry.version}）`, null)
      // 身份是**推断**出来的 → 把依据和不确定度都写进 note。
      // 最危险的是「报 current」：你可能在拿另一个人的包证明自己是新版。
      const byLabel = {
        sidecar: '身份',
        sole: '身份',
        'version-match': '身份（按本地版本唯一吻合推断）',
        // 搜索没枚举到时只能认服务端给的那个 —— 那不是确认，是「暂时只能这样」
        'bare-owner': '身份（服务端默认，搜索未枚举到，无法确认是否唯一）',
      }[ident.by] || '身份'
      const idNote = ident.namespace ? `${byLabel} ${ident.namespace}` : null
      if (cmpHub >= 0) {
        return out('current', latest,
          idNote ? `${idNote} 已是 ${latest}` : null,
          // remedy 只在 outdated 时被执行，但 current 也要把身份留住 ——
          // 否则下一轮又退化成「按 slug 猜身份」，这条修复就只生效一次。
          idNote ? { auto: 'never', risk: 'low', command: null, caveat: null, namespace: ident.namespace } : null)
      }
      return out('outdated', latest,
        `本地 ${entry.version} → SkillHub ${latest}${hub.owner ? `（${hub.owner}）` : ''}` +
        (idNote ? `；${idNote}` : ''), {
        auto: 'skillhub-zip', risk: 'medium',
        command: null,
        caveat: '覆盖安装：旧目录 rename 成 <dir>.bak-autoupdate 再解包（成功即删，失败改回）；本地对 SKILL.md 的手改会丢失',
        ...(ident.namespace ? { namespace: ident.namespace } : {}),
      })
    }
    // 走到这里说明 sidecar / frontmatter 都没给仓库坐标 —— 265 条 skill 原先
    // 全部死在这个出口。但「没有来源元数据」不等于「没有上游」：实测
    // skills.sh 按名字检索 + 正文比对能以 0.999 / 1.0 的相似度定回上游仓库。
    if (!upstream && !entry.repo && entry.dir) {
      const src = await resolveSkillUpstream(entry, ctx, { deadline: opts.deadline || 0 })
      if (src === null) {
        // 必须把预算说清：只说「已达上限」，用户无法判断是「差一点」还是
        // 「差得远」，也就不知道该不该调大 sourceLookupBudgetPerRun。
        const b = ctx.sourceBudget
        return out('unknown', null,
          `本轮来源反查已达上限（${b ? b.max : '?'} 条，本次已查 ${b ? b.used : '?'} 条），`
          + '本条没查 —— 不是查不到。调大 sourceLookupBudgetPerRun 后重跑即可',
          null)
      }
      if (src.verdict === 'found' && src.repo) {
        upstream = { eco: 'github', ref: String(src.repo) }
        sourceInfo = { verdict: 'found', repo: src.repo, path: src.path || null, url: src.url || null, reason: src.reason || null }
      } else {
        // 其余都是**结论**，原样交代 —— 「市场登记过」不等于「查到来源」。
        sourceInfo = {
          verdict: src.verdict || 'unknown',
          registry: src.registry || null,
          slug: src.slug || null,
          linkable: src.linkable === true,
          url: src.url || null,
          reason: src.reason || null,
        }
        // **市场来源必须走 `market`，不能塌成 `local-only`。**
        //
        // 2026-12-11 真机：286 个 skill 里有 20 条在 workbuddy 市场缓存里命中
        // （目录名、登记名、版本都对上），却全被显示成「本地自有」。原因就是这里
        // 无条件写了 `local-only` —— 而 `client.js` 的 STATE_LABEL 里明明有
        // 'market': '市场来源'，那个标签从来没被任何一行用到过。
        //
        // 二者的**事实强度完全不同**，不能合并：
        //   · local-only = 「本机没有找到任何上游」→ 用户会自己写，无需更新；
        //   · market     = 「市场里登记过，但没有可追的上游坐标」→ 有版本、
        //                  可能能更新，只是拼不出商品页 / 仓库。
        // 把后者说成前者，等于告诉用户「这是你自己写的」，是错的。
        // Four distinct conclusions. They must NOT collapse into two.
        //
        // 2026-12-11: this branch unconditionally wrote `local-only`, so 20
        // market-sourced skills were shown as "local, self-written". That was
        // fixed for `market` -- but the replacement form
        // `market ? 'market' : 'local-only'` still WELDED `unknown` into
        // `local-only`: the same bug, fixed only halfway.
        //
        // 2026-12-15 measured: of 543 skillsrc entries in upstream-cache.json,
        // 93 are `verdict: 'unknown'` and every single one reasons
        // "no same-named SKILL.md on GitHub" (not rate-limited, not network,
        // not body-too-short). All 93 rendered as "local, self-written" while
        // client.js STATE_LABEL already carries 'unknown': 'undetermined'
        // and no skill row had ever used it.
        //
        // The three strengths differ:
        //   local-only = nothing upstream was FOUND -> user wrote it, no update;
        //   unknown    = looked, could NOT CONFIRM -> do not claim there is none;
        //   market     = registered in a market, but no traceable coordinates.
        // Reporting unknown as local-only turns an open question into a
        // negative answer -- the same class of error as mixing
        // assert_unknown with assert_not_applicable.
        const srcState = src.verdict === 'market' ? 'market'
          : src.verdict === 'unknown' ? 'unknown'
          : 'local-only'
        return out(srcState, null,
          src.reason || '无上游仓库', null)
      }
    }
    const up = upstream || (entry.repo
      ? { eco: 'github', ref: String(entry.repo).replace(/^https?:\/\/github\.com\//, '').replace(/\.git$/, '') }
      : null)
    if (!up) {
      return out('local-only', null,
        entry.version ? `只有本地记录的版本 ${entry.version}，无上游仓库` : '无版本、无上游仓库（手工放入或来源元数据缺失）',
        null)
    }
    upstream = up

    // 人工确认过来源、也确认过路径时，**直接按正文比对判**，不必再去反查。
    //
    // 实测（2026-12-11）：`wait-what` 记了 `tejas-kale/skills` +
    // `skills/wait-what/SKILL.md` 之后，仍然报「缺少可比的时间/版本锚点」——
    // 因为下面那条 commit 分支只认 installedAt/mtime，而 skill 普遍没有版本号、
    // mtime 又会被任何一次写入改掉。可 `find-source` 当初就是靠正文相似度
    // 0.959 认出来的，同一个判据在这一步同样是唯一可靠的。
    // 这条捷径只对**人工确认过**的条目生效（`recordedPath` 只来自
    // upstreams.json 的 `_path`），自动推断永远走不到这里。
    if (!sourceInfo && probe.recordedPath && upstream?.eco === 'github') {
      sourceInfo = {
        verdict: 'found',
        repo: upstream.ref,
        path: probe.recordedPath,
        reason: `人工确认的来源（相似度 ${probe.recordedSimilarity ?? '未记录'}）`,
        fromRecord: true,
      }
    }

    // 内容锚点：**没有版本号、没有安装时间时，唯一可靠的判据是正文本身**。
    //
    // 用户提的问题正是这个：「缺少时间锚点，只能从 commit 或源码变化判断是否更新」。
    // 本机的 skill 绝大多数没有 version、也没有可信的 installedAt（安装时间取自
    // 目录 mtime，而 mtime 会因任何一次写入改变），拿它跟上游 head 的提交时间比
    // 会得出随机结论。正文比对不依赖时钟：上游 SKILL.md 与本地**一致**就是
    // 「没有更新」，不一致才是「上游变了或本地改过」——后者必须交给人工判断，
    // 因为分不清是上游更新还是用户自己改的。
    // **sourceInfo 不能只由来源反查分支赋值。**
    //
    // `entry.repo` 直给的 skill（sidecar 里带仓库坐标）从不进反查分支，于是
    // sourceInfo 恒为 null —— 走灰区时既说不出仓库名，也给不出 diff 链接，
    // 用户只能看到「需人工确认」而不知道该看什么。真机 284 条 skill 里
    // 这类占多数。这里补一个最小底座，反查分支再按需覆盖它。
    if (!sourceInfo && up.eco === 'github') {
      const guessPath = entry.mdPath || 'SKILL.md'
      sourceInfo = {
        verdict: 'found', repo: up.ref, path: guessPath,
        url: `https://github.com/${up.ref}/blob/HEAD/${guessPath}`,
        reason: entry.mdPath ? 'entry.mdPath' : 'entry.repo 直给，未做正文比对',
      }
    }
    if (sourceInfo?.verdict === 'found' && sourceInfo.path) {
      // `ctx.deps.fetchCandidateBody` 只为判据存在：真实路径照旧走网络，判据注入假
      // 正文就能把四个指纹分支全部跑一遍，不必依赖 GitHub 可达。用 `in` 而非
      // truthiness 判断：null 是合法的注入值（= 上游读不到），必须与「没注入」区分。
      const snag = ctx.deps && 'fetchCandidateBody' in ctx.deps
        ? ctx.deps.fetchCandidateBody
        : null
      const body = snag
        ? await snag({ repo: sourceInfo.repo, path: sourceInfo.path })
        : await fetchCandidateBody(
          { repo: sourceInfo.repo, path: sourceInfo.path },
          { token: findGithubToken(homedir(), existsSync, (q) => readFileSync(q, 'utf8')) },
        )
      if (body !== null) {
        const a = normalizeSkillBody(entry.md ?? (() => {
          try { return readFileSync(join(entry.dir, 'SKILL.md'), 'utf8') } catch { return '' } })())
        const b = normalizeSkillBody(body)
        const score = similarity(a, b)
        sourceInfo.similarity = Number(score.toFixed(3))
        // 顺手产出指纹：面板拿到 source 行的同时就有一份可直接提交的
        // `_localSha`/`_upSha`，点「记为上游」时不需要再下载一次上游正文。
        {
          const h = (t) => createHash('sha256').update(t, 'utf8').digest('hex')
          contentFingerprint = {
            localSha: h(a), upSha: h(b),
            repo: sourceInfo.repo, path: sourceInfo.path,
            similarity: Number(score.toFixed(3)),
          }
        }

        // ★ 有内容指纹时，用指纹判，不用相似度。
        //
        // 相似度在灰区（0.55~0.98）里说不清「上游更新了」还是「本地手改过」——
        // 实测 `wait-what` 停在 0.959，于是「记为上游」这个按钮点了也白点，
        // 下一轮还是同一句「需人工确认」。sha256 能给确定答案，而且是三个
        // 互不重叠的结论：
        //   · 本地 sha 变了      → 本地手改（确认之后的事，不该被覆盖）
        //   · 本地没变、上游变了  → 上游确实更新（该升）
        //   · 两侧都没变          → current
        // 只在两侧 sha 都记过时才走这条路；旧条目没有指纹，照旧按相似度判。
        if (probe.recordedLocalSha && probe.recordedUpSha) {
          const sha = (t) => createHash('sha256').update(t, 'utf8').digest('hex')
          const nowLocal = sha(a)
          const nowUp = sha(b)
          const localChanged = nowLocal !== probe.recordedLocalSha
          const upChanged = nowUp !== probe.recordedUpSha
          sourceInfo.contentSha = { local: nowLocal.slice(0, 12), upstream: nowUp.slice(0, 12), ackAt: probe.recordedAckAt || null }
          if (!localChanged && !upChanged) {
            basis = 'content'
            // 「确认之后没变」≠「本地与上游一致」。
            //
            // 确认那一刻两边的 sha 可能本来就不同（实测 skill-creator 相似度 0.730，
            // 本地是改过的版本）。此时报 current 是对的 —— 确实没有新版本可升 ——
            // 但note 必须说出「本地与上游本来就不同」，否则用户会以为自己在跑
            // 与上游逐字相同的副本，那比不报更糟。
            const forked = probe.recordedLocalSha !== probe.recordedUpSha
            if (forked) {
              return out('current', null,
                `上游 ${sourceInfo.repo} 在确认之后没有变动；但本地与上游**本来就不一致**` +
                `（确认时相似度 ${probe.recordedSimilarity ?? '未记录'}，本地是改过的版本）—— 没有可更新的新版本，` +
                `也没有可覆盖的东西：这不是「与上游一致」，是「上游没动、本地是自有分支」`,
                { auto: 'never', risk: 'low', command: null,
                  caveat: `本地与上游不同（相似度 ${probe.recordedSimilarity ?? '未记录'}）。要跟上上游请手动 diff：https://github.com/${sourceInfo.repo}/blob/HEAD/${sourceInfo.path}` })
            }
            return out('current', null,
              `上游 ${sourceInfo.repo} 的正文与确认时逐字相同（sha 校验通过）—— 内容未变，无需更新`,
              { auto: 'never', risk: 'low', command: null,
                caveat: '判据是内容指纹（确认时记下的两侧 sha256），不看时间戳' })
          }
          if (!localChanged && upChanged) {
            basis = 'content'
            return out('outdated', null,
              `上游 ${sourceInfo.repo} 的 ${sourceInfo.path} 在确认之后有更新（本地未改，上游变了）；` +
              `本地 ${sourceInfo.contentSha.local} → 上游 ${sourceInfo.contentSha.upstream}`,
              { auto: 'never', risk: 'medium', command: null,
                caveat: `本地没有改过，可以安全覆盖。diff：https://github.com/${sourceInfo.repo}/blob/HEAD/${sourceInfo.path}` })
          }
          if (localChanged && !upChanged) {
            basis = 'content'
            return out('current', null,
              `本地正文在确认之后改过，上游未变（本地 ${sourceInfo.contentSha.local}，确认时 ${String(probe.recordedLocalSha).slice(0, 12)}）—— ` +
              '这是你自己的改动，不会被覆盖；上游没有新版本',
              { auto: 'never', risk: 'low', command: null,
                caveat: '本地改过就不再按正文判上游；要重新跟上上游请显式覆盖' })
          }
          // 两侧都变了：分不清，交人工。
          return out('unknown', null,
            `本地与上游在确认之后都改过（本地 ${sourceInfo.contentSha.local}，上游 ${sourceInfo.contentSha.upstream}）—— ` +
            `需人工看 diff：https://github.com/${sourceInfo.repo}/blob/HEAD/${sourceInfo.path}`,
            { auto: 'never', risk: 'high', command: null, caveat: '两侧同时变化时无法自动判定谁动了什么' })
        }
        // **两个门限不能混用**：CONTENT_MATCH_MIN(0.55) 判的是「这是不是同一份 skill」，
        // 用它判「内容有没有变」会得出荒谬结论 —— 实测 skill-creator 得分 0.730、
        // android-emulator-qa 0.717，都有三成正文不同，却会被写成「内容一致」。
        // 「一致」必须是**几乎逐字相同**才算；中间地带一律交给人工看 diff。
        if (score >= CONTENT_SAME_MIN) {
          basis = 'content'
          return out('current', null,
            `上游 ${sourceInfo.repo} 的 ${sourceInfo.path} 与本地正文一致（相似度 ${score.toFixed(3)}）—— 内容未变，无需更新`,
            { auto: 'never', risk: 'low', command: null,
              caveat: '判据是正文比对，不看时间戳；本地手改若发生在这之后，这里就不会报 current' })
        }
        // 0.55 ~ 0.98 之间是**真正的灰区**：可能上游更新了，也可能是本地手改。
        //
        // **必须 fall through，不能在这里 return unknown。** 相似度说不清，
        // 但下面还有两个能说清的判据：时间先后（上游 commit 的 author date vs
        // 本地 SKILL.md 的 mtime）与 commit 变动（entry.stale）。第一版在这里
        // 直接 return，于是时间判据成了不可达代码 —— 真机 284 条 skill 里
        // 38 条永远停在「需人工确认」，而它们的时间锚点其实是齐全的。
        // 只有两个判据都答不出来时，才回落到 unknown 并交出 diff 链接。
        sourceInfo.bodyDiffers = Number(score.toFixed(3))
      // Body unreadable ≠ no update: fall through to the commit basis and say so
      // in the note. **Only when the body really was unreadable.**
      //
      // 2026-12-15 measured: this line sat AFTER the `if (body !== null) { ... }`
      // block closed, so it fired on EVERY row that reached here -- including the
      // rows where the body WAS read and `contentFingerprint` was built two dozen
      // lines above. Result: 57 of 348 rows carried both a sha256 fingerprint
      // (proof the text was hashed) and `contentUnreadable: true` (claim the text
      // could not be read). Those two are mutually exclusive; the panel showed the
      // note "上游 SKILL.md 取不到，正文比对没做成" next to a similarity score
      // computed from that very text.
      //
      // 填在 `else` 里而不是抬到上面：这个标志的含义是「正文这个判据没用上」，
      // 它只能在没读到正文时为真。与下面的 `bodyDiffers` 互斥。
      } else {
        sourceInfo.contentUnreadable = true
      }
    }

    const q = await query('commit')
    if (q.stop) return q.stop
    // **本地锚点优先取 SKILL.md 的 mtime，不是目录 mtime。**
    //
    // 目录 mtime 会被任何子项写入改掉（本插件写 sidecar、宿主写 meta、市场
    // 更新版本信息都会碰到它），于是「本地安装时间」永远很新，与上游比先后
    // 必然得出「本地更新」——这个判据于是变成恒真，等于没有。
    // `mdMtime` 在 inventory.js 里单独采集，理由是同一个。
    const localTime = entry.installedAt || entry.mdMtime || entry.mtime || null
    const upTime = q.upstreamAt ?? null
    // 时间判据：上游这份正文的成文时间 vs 本地的落盘时间。
    //
    // 为什么允许 60 秒容差：从 GitHub 下载到写盘之间有零星延迟，有些安装器
    // 还会保留归档内的时间戳 —— 1 秒之内的差没有语义。超过 60 秒才算
    // 「上游确实更晚」。这是标定值：本机 54 条 skill 的 SKILL.md mtime 与上游
    // author date 的差，落在容差内的全部是同一份内容。
    const TIME_TOLERANCE_MS = 60_000
    if (Number.isFinite(upTime) && Number.isFinite(localTime)) {
      const delta = upTime - localTime
      if (delta > TIME_TOLERANCE_MS) {
        // **能说得清「上游改过」，就应该给得出一个能点的按钮。**
        //
        // 2026-12-12 真机：这里原来硬编码 `auto:'never', command:null`，于是
        // 30 条 outdated 里 25 条 skill 全部「检测得出、执行不了」——
        // 用户看到「可更新 30」，点下去「没有处于 outdated 的条目」。
        //
        // 判据没变（上游 author date 比本地 SKILL.md mtime 新 60 秒以上，且正文
        // 相似度落在 [CONTENT_MATCH_MIN, CONTENT_SAME_MIN) 的灰区）。变的只是
        // 结论能不能落地：只要 repo+path 都在，就交 `skill-raw` 去取正文并写回。
        //
        // 拿不到坐标时仍退回 never —— 没有 repo/path 的去处，猜一个比不动更危险。
        const canRaw = Boolean(sourceInfo?.repo && sourceInfo?.path)
        const diffUrl = `https://github.com/${sourceInfo?.repo || upstream.ref}/blob/HEAD/${sourceInfo?.path || ''}`
        // basis 必须跟着走：这一支把 q.latest（上游 head 的 sha）写进行里，
        // 而 local 是 SKILL.md 的 mtime —— 两个不同度量。不标 basis，面板就画成
        // `? → 75cd8e69b29b`。2026-12-16 全量：348 行里 25 行（15 diverged +
        // 8 outdated + 2 unknown）同时具备「latest 是 12 位 sha」与「basis undefined」，
        // 全部来自下面这四个 q.latest 分支。前一轮只补了纯 commit 分支（:919），
        // 漏了这一片。
        basis = 'commit'
        return out('outdated', q.latest,
          `上游 ${sourceInfo?.repo || upstream.ref} 的这份正文比本地新 ${fmtSpan(delta)}` +
          `（上游 ${fmtWhen(upTime)}，本地 SKILL.md ${fmtWhen(localTime)}），且正文不一致 —— 上游改过`,
          canRaw
            ? {
                auto: 'skill-raw', risk: 'medium', command: null,
                repo: sourceInfo.repo, path: sourceInfo.path,
                caveat: `会用上游正文覆盖本地 SKILL.md（只这一个文件）；覆盖前把原文改名成 ` +
                  `SKILL.md.bak-<时间戳> 留在同目录，可一键改回。先看 diff：${diffUrl}`,
              }
            : {
                auto: 'never', risk: 'medium', command: null,
                caveat: `上游仓库坐标不全（repo=${sourceInfo?.repo || '?'}，path=${sourceInfo?.path || '?'}），` +
                  `无法自动取回正文。请手动 diff：${diffUrl}`,
              })
      }
      if (delta < -TIME_TOLERANCE_MS) {
        // **这里有上游坐标，就不能叫「本地自有」（local-only）。**
        //
        // `local-only` 的语义是「本机没有找到任何上游」（见下面 :1048 那一支，
        // 那里的前提是 `!up`，连 repo 都没有）。而走到这里时 repo+path 齐全、
        // 上游正文也读到了、时间先后也判出来了 —— 唯一的事实是「本地这份比上游新」，
        // 它有三种互不相同的可能，面板无权替用户挑一个：
        //   · 本地手改过（上游没跟上）→ 不该被覆盖；
        //   · 上游改回了旧版（罕见但存在）→ 该降级；
        //   · 两边各自演化 → 分叉。
        // 三者共性是**分叉**，不是「没有上游」。
        //
        // 2026-12-15 全量实测：348 行里 11 行同时带 `source.repo`+`source.path`
        // 和 `state='local-only'`，面板上一行内自己打自己（标签「本地自有」+
        // note「上游 github.com/xxx/yyy 的这份正文比本地旧」）。
        // 更糟的是 `client.js` 的 `SELF_MADE_VERDICTS` 让这些行显示「标为自研」
        // 按钮，点下去就把「没有上游」写进 sidecar，而它明明有。
        // latest 是上游 head 的 sha，local 是本地落盘时间 —— 同属 commit 尺度。
        basis = 'commit'
        return out('diverged', q.latest,
          `本地 SKILL.md 比上游 ${sourceInfo?.repo || upstream.ref} 的这份正文新 ${fmtSpan(-delta)}` +
          `（本地 ${fmtWhen(localTime)}，上游 ${fmtWhen(upTime)}）—— 两边已经分叉，` +
          `可能是本地改过，也可能是上游回退了旧版`,
          { auto: 'never', risk: 'medium', command: null,
            repo: sourceInfo?.repo || null, path: sourceInfo?.path || null,
            caveat: '本地领先于上游，覆盖会丢掉本地改动，所以不自动动。' +
              `先看差异：https://github.com/${sourceInfo?.repo || upstream.ref}/blob/HEAD/${sourceInfo?.path || ''}` +
              '；确认本地改动没用了再手动重装上游版本' })
      }
    }
    const stale = entry.stale == null ? null : entry.stale
    if (stale === true) {
      // 时间判据跑不出来（缺锚点）时才靠它 —— 它能说的只有「上游 head 动过」，
      // 说不出「本地是不是自己改的」，所以只能进灰区。
      basis = 'commit'
      return out('unknown', q.latest, '上游有新提交，但缺可比的时间锚点 —— ' +
        (sourceInfo?.bodyDiffers != null
          ? `正文也有差异（相似度 ${sourceInfo.bodyDiffers}）`
          : '正文比对没做成') +
        '；分不清是上游更新还是本地手改，需人工确认', {
        auto: 'never', risk: 'high', command: null,
        caveat: '覆盖会丢失本地改动。请先 diff：'
          + `https://github.com/${sourceInfo?.repo || upstream.ref}/blob/HEAD/${sourceInfo?.path || ''}` })
    }
    // 走到这里说明：正文有差异（或取不到），且时间锚点不全，且没有 stale 信号。
    // 有 diff 链接就必须给出来 —— 否则用户只知道「说不清」，不知道该去看什么。
    const diffUrl = sourceInfo?.repo
      ? `https://github.com/${sourceInfo.repo}/blob/HEAD/${sourceInfo.path}`
      : null
    // 这一支的 latest 同样是上游 head 的 sha。
    basis = 'commit'
    return out('unknown', q.latest,
      (sourceInfo?.bodyDiffers != null
        ? `上游 ${sourceInfo.repo} 的 ${sourceInfo.path} 与本地正文有差异（相似度 ${sourceInfo.bodyDiffers}，` +
          `一致门限 ${CONTENT_SAME_MIN}），但时间锚点不全` +
          `${Number.isFinite(upTime) ? `（上游 ${fmtWhen(upTime)}）` : '（上游时间取不到）'}` +
          `${Number.isFinite(localTime) ? `（本地 ${fmtWhen(localTime)}）` : '（本地无安装时间）'}`
        : `上游 head ${q.latest}${localTime ? '' : '；本地无安装时间'}`) +
      (sourceInfo?.contentUnreadable ? '；上游 SKILL.md 取不到，正文比对没做成' : '') +
      '；分不清是上游更新还是本地手改 —— 需人工确认',
      diffUrl ? { auto: 'never', risk: 'high', command: null,
        caveat: `覆盖会丢失本地改动。请先 diff：${diffUrl}` } : null)
  }

  // 插件
  if (entry.kind === 'plugin') {
    // **插件版本检查已交给 dshmarket，本插件不再自己判。**
    //
    // 事故（2026-12-12）：本插件对 8 个插件报「可更新」，dshmarket 同时只报 4 个，
    // 且 dshmarket 面板显示「更新暂未完成」。两边给出的清单不一致，用户无法判断
    // 该信谁。根因是本插件**完全没有兼容性判定**：
    //   - grep `peerDependencies|engines|satisfies` 在 lib/ 下零命中；
    //   - dshmarket 有两道本插件没有的闸：`isUpdatablePlugin()`（是不是插件）
    //     与 `hostCompatibility`（目标版本是否兼容当前 DSH 宿主），见
    //     dshmarket/lib/updates.js:1110-1163；
    //   - 还有 24 小时发布年龄窗口（DEFAULT_RELEASE_AGE_WINDOW_MS），
    //     把刚发布、还没经过验证的版本挡在外面。
    // 一个不判兼容性、不判宿主、不判发布年龄的检查器，其「可更新」结论与
    // dshmarket 冲突时，错的必然是它自己 —— 而且它可能推一个网页端插件到
    // 桌面端、或推一个不兼容当前 DSH 的版本。按用户要求：不要检查插件更新。
    //
    // 保留行（而不是从清单里剔除）是因为「这个包存在、版本是什么」仍需可见；
    // 把 state 标成 delegated、remedy 指向 dshmarket，用户点过去就能拿到
    // 带兼容性校验与回滚的正路。
    return out('delegated', null,
      '插件版本由 dshmarket 判定（它带宿主兼容性校验、24 小时发布年龄窗口与回滚）；' +
      '本插件不重复检查，避免给出与它冲突、且未经兼容性验证的「可更新」结论',
      {
        auto: 'never', risk: 'low', command: null,
        caveat: '打开 dshmarket 的「插件 → 版本」页面查看并升级；它会验证目标版本与当前 DSH 是否兼容，失败可回滚',
      })
  }

  return out('unknown', null, '未知类别', null)
}

/**
 * 哪些 remedy 形态是「可以代跑」的。
 *
 * **这个集合必须只存在一份。** 实测（2026-12-11）：面板用
 * `autoKind !== null` 判「能不能点更新」，而 Host 的 doApply 用另一个
 * 硬编码的 safeShaped 集合判「能不能跑」。`auto: 'never'` 不是 null，于是
 * 面板给出一个可点的「更新」按钮，点下去却返回
 * 「没有处于 outdated 的条目」—— 这句话还是错的，那一行明明就是 outdated。
 *
 * 现在两边都问这一个函数。新增一种可代跑形态时只改这里，
 * 不会再出现「检测该跑、执行不证」的分裂。
 */
export function isAutoShaped(auto) {
  return auto === 'npm-global' || auto === 'npm-plugin' || auto === 'skillhub-zip'
    || auto === 'plugin-manager' || auto === 'uv-tool'
    || auto === 'uv-git' || auto === 'venv-pip-git'
    // 2026-12-12：skill 的「已知 repo+path、正文确已更新」形态。
    // 缺它的时候 30 条 outdated 里 25 条 skill 全是 auto:'never' —— 检测得出、
    // 一条也执行不了。它只替 SKILL.md 一个文件并留 .bak 备份，所以不要求
    // allowSkillOverwrite（那是给整目录覆盖的 skillhub-zip 用的）。
    || auto === 'skill-raw'
}

/** 只有「包管理器装的东西」才存在安全的自动升级路径。 */
export function remedyFor(entry, upstream, local, latest, profile, probe = null) {
  if (entry.kind === 'mcp') {
    // GitHub 直装：没有 registry 版本可查，重装来源必须回到那个仓库。
    // 两种落盘形态的重装方式不同，判据是 probe.via —— 它记录了「版本是从哪读到的」，
    // 也就等于记录了「这个包是怎么装进来的」：
    //   dist-info(direct_url):<pkg>  → uv tool 装（uv 自己管目录与 receipt）
    //   venv-direct_url:<pkg>        → 普通 venv（pip 装，共享 site-packages）
    //
    // **必须用 codeload tarball，不能用 git+https**：本机 git 协议被 TLS 重置
    // （`git ls-remote https://github.com/TLSRUF/re-audit` → `Recv failure: Connection
    // was reset`），而 codeload 可通（`pip download https://codeload.github.com/
    // TLSRUF/re-audit/tar.gz/HEAD` 实测成功，5.8 MB，`Preparing metadata
    // (pyproject.toml)` 通过）。写 `git+https://` 的命令在真机上必然失败 ——
    // 这种「检测对了但装不上」比检测不到更糟，因为它会不断重试并写失败收据。
    //
    // `@latest` 对 git 源无效（没有 tag 可解），`tar.gz/HEAD` 取的就是仓库当前 head，
    // 这正是「检测到 head 变了就重装」的语义。
    if (upstream?.eco === 'github') {
      const repo = upstream.ref
      if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) {
        return {
          auto: 'never', risk: 'high', command: null,
          caveat: `仓库坐标形态不合法（${repo}），不代跑`,
        }
      }
      const tarball = `https://codeload.github.com/${repo}/tar.gz/HEAD`
      if (probe?.pkgEco !== 'pypi') {
        // 不是 Python 包（没有 dist-info）：可能是 node/git bundle。不代跑。
        //
        // 但「不代跑」必须说出**为什么**，否则面板上就只有一个点不动的按钮。
        // 实测三个本地 checkout 全不干净（dirty=3/15/93，CyberChef-MCP 还 ahead=1），
        // 在那些目录上跑 `git pull` 不是升级而是冲突：`git pull --ff-only`
        // 直接报 `fatal: Not possible to fast-forward, aborting.`
        // 两种完全不同的形态不能同一句话：裸二进制（xerj.exe）没有工作区，
        // 本地 checkout（CyberChef-MCP）有。说错了人会去 cd 一个不存在的目录。
        if (!probe?.gitDir && !probe?.worktree) {
          // 「到 <repo> 下载新版本后手动替换」是**对的但不可执行**：它没说下载
          // 什么、替换到哪、怎么确认替换成功。2026-12-18 真机上 xerj 这一行
          // 就停在这句话上，用户点更新没反应（其实是没有按钮），也不知道下一步。
          //
          // 既然探针已经知道本地实体的**绝对路径**和**读到的版本**
          // （`probe.bin` / `probe.local`），就把这三件事一起写出来：
          // 去哪拿、覆盖哪个文件、换完怎么验。全部是探针已有的事实，不新增网络请求。
          // 二进制路径只有一个可靠来源：`entry.command`（loader 行上写的那个）。
          // probe 的返回里**没有** bin/exe 字段（实测 xerj 只回 local/via/upstream/
          // note/channel 五项），所以早期版本写 `probe.bin` 会静默退化成
          // 「当前那份二进制」—— 那种「有字段名但永远取不到」的写法本身就是缺陷。
          const dest = String(entry?.command || '').trim() || '当前那份二进制'
          return {
            auto: 'never', risk: 'high', command: null,
            caveat: `本地实体是裸二进制（${probe?.via || '未知形态'}，当前 ${local}），不是包管理器装的，也没有 git 工作区 —— ` +
              `没有任何命令能原地升级它。三步走：① 到 https://github.com/${repo}/releases 下载 ${latest} 的 Windows 包；` +
              `② 用它覆盖 ${dest}；③ 重启 DSH（或让 watchdog 拉起新进程）。` +
              `换完运行 \`${dest} --version\` 应报 ${latest}`,
          }
        }
        const wt = probe?.worktree
        const wtText = wt
          ? `工作区有 ${wt.dirty ?? '?'} 个未提交改动` +
            (wt.ahead ? `、本地领先上游 ${wt.ahead} 个 commit` : '') +
            (wt.behind ? `、落后 ${wt.behind} 个` : '')
          : '工作区状态未知'
        return {
          auto: 'never', risk: 'high', command: null,
          caveat: `本地实体是 git checkout（${probe?.via || '未知形态'}）；${wtText}。` +
            `直接 git pull 会丢修改或冲突，所以不代跑。` +
            `要升级：cd "${probe?.gitDir || `<${repo}>`}" 后先提交或 stash，再 git pull，然后重启 DSH`,
        }
      }
      const isUvTool = /^dist-info\(direct_url\)/.test(String(probe?.via || ''))
      if (isUvTool) {
        return {
          auto: 'uv-git', risk: 'medium',
          command: `uv tool install --force ${tarball}`,
          caveat: '重装仓库当前 head（走 codeload，本机 git 协议被 TLS 重置）；uv 会重建 receipt，升级后必须重启 DSH 才会加载新版本',
        }
      }
      const py = probe?.venvPython || null
      if (py) {
        return {
          auto: 'venv-pip-git', risk: 'high',
          // --force-reinstall 与 --no-cache-dir 都是**实测必需**，不是保守起见：
          // ① 上游 head 变了但 pyproject 里的 version 常常没改（re-audit 一直是 0.1.0），
          //    pip 见到「同名同版本已装」就打印 `Using cached HEAD` 然后**什么都不做**，
          //    退出码 0。没有 --force-reinstall，每轮都会「成功升级」却停在旧 commit。
          // ② --no-cache-dir：pip 会缓存这个 tarball URL，命中后连重新下载都省掉，
          //    于是 `tar.gz/HEAD` 实际拿到的是旧快照 —— 与「取当前 head」的语义直接矛盾。
          //    （缓存键是 URL，而 URL 里的 HEAD 永远不变，这是 pip 的行为，不是我们的错。）
          // --no-deps 是为了不动该 venv 里其它 MCP 的依赖。
          command: `"${py}" -m pip install --upgrade --force-reinstall --no-deps --no-cache-dir ${tarball}`,
          caveat: '在同一 venv 里用 pip 重装仓库当前 head（强制重装，否则同名同版本会被跳过）；' +
            '--no-deps 避免动到该 venv 里其它 MCP 的依赖。升级后必须重启 DSH。' +
            'venv 被两个以上 MCP 共用时，建议先手动确认',
        }
      }
      return {
        auto: 'never', risk: 'high', command: null,
        caveat: `推不出该 venv 的解释器（${probe?.via || '未知'}），不代跑；手动：<该 venv>/Scripts/python.exe -m pip install --upgrade --force-reinstall --no-deps --no-cache-dir ${tarball}`,
      }
    }
    // 「面板托管」本身不是不可升级的理由 —— 面板里一样有 npm 全局包（rust-anything 由
    // `npm i -g` 装、面板只是登记了它的启动命令）。真正的判据是：这个 MCP 的本地实体
    // 是否落在某个 npm 包的目录里（probe.pkg 由 probeBinary 分支从命令路径回溯得到）。
    // 落不进去的（python/脚本/裸二进制/自定义 exe）一律 never，只给命令。
    //
    // ★ `managed === 'npm-global'` 必须直接算作可代跑（2026-12-19）。
    //
    // 这个标记**由采集器自己给出**：它读的是 `<npm prefix>/node_modules/<pkg>/
    // package.json`，那正是「这个工具确实是 npm 全局装的」的权威证据。
    // 而它的可执行是 `<prefix>/<cli>.cmd` 这种 **shim**，路径里没有 node_modules
    // 段，所以 `probe.pkg` 恒为 null —— 第一版漏了这一支，结果 8 条 npm 全局行
    // 全部 `auto:'never', canAuto:false`：检测得出「有新版」，却只给一段命令文本、
    // 不给「更新」按钮（真机：ocr / fast-anything / agent-browser / pnpm 四条都点不动）。
    //
    // 判据仍然要「有 npm 坐标」：没有上游就无从代跑。
    const isNpmGlobalManaged = entry.managed === 'npm-global' && upstream?.eco === 'npm'
    const canNpm = upstream.eco === 'npm'
      && (entry.managed === 'dsh-native' || isNpmGlobalManaged || Boolean(probe?.pkg))
    // uv tool / pipx 装的 Python CLI（semble）：`uv tool upgrade <name>` 与 npm 全局同性质，
    // 也是包管理器形态，所以同样可以无人值守执行。
    const canUv = upstream.eco === 'pypi' && probe?.pkgEco === 'pypi'
    return {
      auto: canNpm ? 'npm-global' : (canUv ? 'uv-tool' : 'never'),
      risk: 'medium',
      command: upstream.eco === 'npm' ? `npm i -g ${upstream.ref}@latest` : `uv tool upgrade ${upstream.ref}`,
      caveat: canNpm || canUv
        ? 'MCP server 进程正被宿主占用；装完必须重启 DSH 才会加载新版本'
        : '本地实体不是 npm 包（脚本/裸二进制），升级要跟着它自己的渠道走；这条只给命令',
    }
  }
  if (entry.kind === 'plugin') {
    // 关键事实：profile 由 pnpm 管理（node_modules/.modules.yaml + pnpm-lock.yaml 都在），
    // 所以 `npm i --prefix <profile>` 不是升级路径 —— 它绕开 lockfile，与 pnpm 的
    // 目录布局打架。宿主自带 PluginManager 服务（src/index.ts:323，投影为 ctx.pluginManager），
    // 它的 updateBundle() 才是正路：加锁、按 pnpm-lock 落地、HMR 下先移除再装、
    // 失败回滚到原版本（src/index.ts:738-800）。
    const registryDep = Boolean(entry.npmSpec) && !/^(github:|git\+|https?:|link:|file:)/.test(String(entry.dep || ''))
    return {
      auto: registryDep ? 'plugin-manager' : 'never',
      risk: 'medium',
      command: registryDep ? ('dsh plugin add ' + entry.npmSpec + '@latest') : null,
      caveat: registryDep
        ? '走宿主 PluginManager.updateBundle（同一把 profile 锁、按 pnpm-lock 落地、失败回滚）；本机没有 dsh CLI，手动等价操作在面板「插件 → 版本」里'
        : 'link:/git 依赖没有可自动升级的发布坐标，只能改源码或改 spec 后重装',
    }
  }
  return { auto: 'never', risk: 'medium', command: null, caveat: '需人工处理' }
}

/** 全量审计。串行 + 缓存 + GitHub 预算，避免把限额一次打满。 */
export async function audit(inv, options = {}) {
  const { force = false, ttlMs = DEFAULT_TTL_MS, maxGithub = 20, maxSourceLookups = 40, onProgress = null, webSearch = null } = options
  const { file: overrideFile, map: overrides } = loadOverrides()
  const cache = loadCache()
  // 来源反查先于 GitHub 查询：它才是「这条 skill 的上游是谁」的入口，
  // 而 skills.sh 不限流，可以比 GitHub 的 20 次预算给得宽得多。
  const sourceBudget = { used: 0, max: maxSourceLookups }
  const ctx = { overrides, cache, ttlMs, force, profile: inv.profile, sourceBudget, webSearch }

  const rows = []
  const deferred = []
  const discovered = []
  let githubCalls = 0

  const list = [
    ...inv.mcp,
    ...inv.skills,
    ...inv.plugins.map((p) => ({ ...p, profile: inv.profile })),
  ]

  // 并发跑：串行时 342 行实测 **7.1 秒/行、全量 2431 秒（40 分钟）** —— 用户报的
  // 「点了立即检查过了很久也没反应」一半是这个，另一半才是进度不可见。
  // 慢的是网络（skill 行 8–31 秒，MCP 行 1–3 秒），所以并行是唯一有效的做法。
  //
  // 上限 8 而不是不限：GitHub 匿名 60/h、认证 5000/h，而且 skills.sh 那边也不想
  // 一次打 300 个并发。8 路已经能把 40 分钟压到 5–6 分钟。
  //
  // 并发安全点（都不许改动）：
  //   * `githubCalls++` 与 `budget.used++` 前的判断与自增之间**没有 await**，
  //     所以 JS 单线程下仍然是原子的，不会超发预算。
  //   * 结果按 `list` 下标回填，输出顺序与串行时完全一致（门禁依赖这个顺序）。
  //   * `discovered` 只 push 不读，顺序不影响去重（rememberUpstreams 里按键判重）。
  const CONCURRENCY = Math.max(1, Math.min(16, Number(options.concurrency) || 8))
  const results = new Array(list.length)
  // ── 协作式取消（2026-12-18 用户要求「停止功能包含的不止是停止更新还有检查」）──
  //
  // 一轮全量审计实测 5–13 分钟。原来**没有任何中止路径**：用户点了「立即检查」
  // 发现点错了、或只想看一部分，只能等它跑完（期间面板一直是「检查中」，
  // 再点「立即检查」还会并进同一轮）。
  //
  // 实现取向是**协作式**而不是强杀：`signal.aborted` 在每个 worker 取下一行
  // 之前检查一次，已经发出去的那一行仍然跑完（它有 90 秒硬超时兜底）。
  // 这样做的好处是不会留下半写的缓存/半个收据 —— 那些比「慢 90 秒」更麻烦。
  // 被取消时把未开始的行记成 `unknown` + 明确原因，而不是静默丢掉：
  // 面板上「342 行里少了 200 行」与「这 200 行是用户自己取消的」必须能分辨。
  const signal = options.signal || null
  const aborted = () => signal?.aborted === true
  let cancelledRows = 0
  // 集合仓库暖机的实测结果（见 worker 之前那一段）。放进 result 而不是日志：
  // 「这一档本轮到底查成了几个仓」直接决定下面那些 local-only 里有多少是真没有。
  let collectionWarm = null
  let cursor = 0
  let done = 0
  const reportProgress = () => {
    done++
    if (typeof onProgress === 'function') {
      try { onProgress(done, list.length) } catch { /* 进度回调失败不算审计失败 */ }
    }
  }

  // 集合仓库暖机（**整轮只付一次**）。
  //
  // 为什么在这里而不是等第一条 skill 走到第 2.2 档：暖机是 15 个仓库的 tree
  // 请求（实测 34.1 秒）。让它发生在 worker 里，第一个到那一步的 skill 会
  // 顶着这 34 秒跑，而它自己还有正文比对要做 —— 单行 90 秒的预算被吃掉一半。
  // 放在 worker 启动之前，是唯一能把它与单行预算分开的地方。
  //
  // 失败不算审计失败：暖不成就只是这一档本轮没候选，其余档位照跑。
  // `beginRound()` 放这里是因为它属于「一轮」的边界 —— 下一条 skill 复用
  // 本轮已经暖好的树，而不是各自再发 15 个请求。
  try {
    const coll = await import('./collection-repos.js')
    coll.beginRound()
    // 暖机结果必须进 payload，不能打日志就算 —— 本文件没有 logger（
    // `log?.info?.()` 在这里是一个运行时 ReferenceError，被 catch 吞掉后
    // 就变成「永远不报」）。audit() 的产出只有一个：返回的 result 对象。
    collectionWarm = await coll.warmTrees({ deadline: Date.now() + WARM_BUDGET_MS })
  } catch (error) {
    collectionWarm = { ok: 0, failed: 0, skipped: 0, error: String(error?.message ?? error) }
  }

  const worker = async () => {
    for (;;) {
      const idx = cursor++
      if (idx >= list.length) return
      const entry = list[idx]
      // 取消检查点：每行开始前一次。已发出的那一行会自然跑完（有 90 秒硬超时）。
      //
      // ⚠ 这里必须 **break** 而不是 `continue`。
      //
      // 第一版写的是 continue ——「把剩下的行标成没检查，然后接着下一行」。
      // 听起来对，实际是让 worker **空转跑完全部剩余行**：342 行里已跑 100 行时
      // 点停止，剩下 242 行仍然要一条条走完循环（每条都写 results、都回调进度），
      // 于是「停止」之后 `done/total` 继续爬到 342/342、`running` 迟迟不转 false。
      // 2026-12-18 真机：点停止 20 秒后 job 仍在跑，用户再点检查就卡住（见 run()
      // 里 inflight 的处理）。用户的原话是「点停止再点检查会卡住，然后继续执行检查」
      // —— 前半句是这里的空转，后半句是 run() 的重复等待。
      //
      // break 之后，未处理的行保持 `results[idx] === undefined`，由下面的
      // `for (const row of results) if (row)` 自然过滤掉，并靠 `cancelledRows`
      // 把「有多少行没查」如实报出去。**不写占位行**：写 242 个 unknown 会在面板上
      // 变成 242 行「无法判定」，而真相是「用户让它们别查了」—— 那是两件事。
      if (aborted()) {
        cancelledRows += list.length - idx
        return
      }
      const probe = probeLocal(entry, overrides)
      const needGithub = probe.upstream?.eco === 'github' || (!probe.upstream && entry.kind === 'skill' && entry.repo)
      const key = probe.upstream?.eco === 'github' ? `github:${probe.upstream.ref}:commit` : null
      const fresh = key ? cache.entries?.[key]?.at && Date.now() - cache.entries[key].at < ttlMs : false
      if (needGithub && !fresh && !force) {
        if (githubCalls >= maxGithub) {
          deferred.push(entry.name)
          results[idx] = {
            name: entry.name, kind: entry.kind, managed: entry.managed || null, state: 'unknown',
            local: probe.local, latest: null, via: probe.via, upstream: probe.upstream ? `${probe.upstream.eco}:${probe.upstream.ref}` : null,
            channel: 'github', note: `本次审计的 GitHub 调用已达上限（${maxGithub}），本条留待下次`, remedy: null,
            ...(probe.classification ? { classification: probe.classification } : {}),
            ...(entry.entryId ? { entryId: entry.entryId } : {}),
          }
          reportProgress()
          continue
        }
        githubCalls++
      }
      let row
      try {
        // 单行硬超时。**没有它，一行卡住就能让整次审计永远不结束。**
        //
        // 2026-12-12 真机实测：一次全量审计停在 `done=338 / total=339`，
        // `elapsedMs` 涨到 307439（5 分 7 秒）仍未收尾，`/status` 的
        // `job.running` 永远是 true —— 面板于是永远显示「检查中」，用户按
        // 「立即检查」还会并进这个不结束的 Promise。
        //
        // 根因不在子进程（那些有 spawnSync timeout）也不在 HTTP（各模块都有
        // 12–20 秒的 AbortController），而是**某条 promise 链没有被超时覆盖**：
        // 只要有一个 judge() 悬住，8 路 worker 里的那一路就被永久占用，
        // `Promise.all` 于是永不 resolve。这里给每一行套一层 race，
        // 超时记成 unknown 并写明「哪一行超时」——这比整次审计不结束诚实。
        //
        // 单行 90 秒的依据：慢的是 skill 行（8–31 秒实测），MCP 行 1–3 秒；
        // 90 秒足够容纳一次慢上游 + 一次重试，而不会让一行吃掉整次预算。
        //
        // **光有这一层超时不够。** 它只能「不再等」，不能「省下网络预算」：
        // 被放弃的那条 promise 内部仍会跑完 2 通道 × 3 轮 × (15s + 退避) ≈ 93.6 秒，
        // 8 路并发排队时刚好越过 90 秒线 —— 2026-12-12 真机上 3 个 skill 就是这样
        // 报「判定期抛错：单行审计超时（90 秒）」，单独跑却 1 秒出结果。
        // 所以把行截止时刻传下去，让网络层自己提前收手（见 skill-source.js
        // `fetchCandidateBodyDetailed` 的 `deadline`）。
        const rowDeadline = Date.now() + ROW_TIMEOUT_MS
        row = await withRowTimeout(
          judge(entry, ctx, { probe, deadline: rowDeadline }),
          ROW_TIMEOUT_MS,
          entry.name,
        )
      } catch (error) {
        // 单行抛错不许拖垮整次审计：342 行里一行网络异常就全盘失败，比缺一行更糟。
        // 记成 unknown 并带上原因，面板能看见是哪一条、为什么。
        row = {
          name: entry.name, kind: entry.kind, managed: entry.managed || null, state: 'unknown',
          local: probe.local ?? null, latest: null, via: probe.via, upstream: null,
          channel: probe.channel || probe.upstream?.eco || 'manual',
          note: `判定期抛错：${String(error?.message ?? error)}`, remedy: null,
        }
      }
      results[idx] = row
      // 顺手记下「这次新看到的上游」。用户要求「以后每新装一个 MCP 和 skill 都把
      // 上游更新来源记录到更新插件里」，而审计本来就是唯一会逐条探测坐标的地方。
      // 只收**这一条还没被 overrides 覆盖**且探针给出强证据的：
      // 已有坐标说明人工核对过，自动记录不许改答案（见 probe.rememberUpstreams）。
      if (probe.upstream && !overrides[entry.name]) {
        discovered.push({ name: entry.name, probe })
      }
      reportProgress()
    }
  }

  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, list.length) }, worker))
  for (const row of results) if (row) rows.push(row)

  saveCache(cache)
  // 一次性落盘（不是每条一个 writeFileSync）：342 行逐条写同一文件既慢，
  // 中途中断还会留下半截 upstreams.json。
  let upstreamsRecorded = null
  try {
    upstreamsRecorded = rememberUpstreams(discovered)
  } catch (error) {
    // 记不上不等于审计失败 —— 坐标仍然在内存里参与了本次判定。
    upstreamsRecorded = { written: [], skipped: discovered.length, file: null, error: String(error?.message ?? error) }
  }
  const tally = {}
  for (const r of rows) tally[r.state] = (tally[r.state] || 0) + 1
  const result = {
    at: new Date().toISOString(), profile: inv.profile, total: rows.length, tally,
    inventory: inv.counts, upstreamsFile: overrideFile,
    githubCallsThisRun: githubCalls, deferredByBudget: deferred,
    sourceLookupsThisRun: sourceBudget.used, sourceLookupBudget: sourceBudget.max,
    // 集合仓库暖机：`{ ok, failed, skipped }`。`skipped > 0` 意味着本轮有仓库
    // 因预算没查 —— 那些仓库里的 skill 报 local-only 时，理由里必须能看出这一点。
    collectionReposWarmed: collectionWarm,
    // 本次新记进 upstreams.json 的名字。空数组是正常结果（都记过了 / 证据不够强）。
    upstreamsRecorded,
    cacheFile: CACHE_FILE,
    // 浮动 URL 依赖单独列一次：它不属于任何一条 row 的升级路线，但它决定了
    // 「插件升级会不会随机失败」。放在结果顶层，读报告的人第一眼就看见。
    floatingUrlDeps: inv.plugins.filter((p) => p.floatingUrl).map((p) => ({ name: p.name, url: p.floatingUrl })),
    // 被用户中止而未检查的行数。必须显式交出去：否则「342 行里只回来 200 行」
    // 与「这 200 行是用户自己取消的」在面板上长得一样，而前者像 bug。
    ...(cancelledRows ? { cancelledRows, cancelled: true } : {}),
    rows,
  }
  // **不在这里落盘。**
  //
  // audit() 是「算一遍」的函数，不是「刷新用户可见状态」的动作。它一落盘，
  // 任何用子集调用它的人都改写面板：2026-12-11 23:08 我用 4 条样本跑探针，
  // 直接把 last-audit.json 从 342 行覆盖成 4 行 —— 用户下次打开面板只看见
  // 4 条。真实路径（index.js 的 doAudit → finaliseAudit）本来就会在状态改写后
  // 写一次，那里才是唯一该落盘的地方，而且它写的是**改写后**的版本。
  //
  // 所以这里只返回结果，落盘权归调用方。
  return result
}

