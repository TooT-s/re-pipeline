/**
 * 「集合仓库」定源档 —— 一次请求换一整个仓库的 skill 清单。
 *
 * ## 为什么需要这一档
 *
 * 到 2026-12-14 为止，本机 346 条记录里还有 103 条 skill 报 `local-only`／
 * `unknown`。逐条看下去，卡点并不都一样，其中最大的一类是这个形状：
 *
 * > 本地这份逐字节来自 `aloc999/exploitninja`，但那条链路只按**名字**
 * > 去猜 `skills/<name>/SKILL.md` 五个路径。它躺在
 * > `skills/hunt-html-injection/SKILL.md` 里 —— 名字对上了，
 * > 但 code search 限流、网页搜索没返回这个仓库、skills.sh 也没收录。
 *
 * 这类 skill 的共同点是**它们从来不是独立仓库**，而是一堆捆在一起发的：
 * `aloc999/exploitninja` 一个仓库里 179 个 `SKILL.md`，
 * `ajtazer/heckit` 256 个，`elementalsouls/claude-bughunter` 85 个。
 * 对它们逐条做「猜五个路径 × N 次网络」是把已知答案再赌一遍。
 *
 * 反过来做就便宜得多：**每个仓库一次 `git/trees?recursive=1`**，拿回全部
 * `SKILL.md` 路径，于是「这个仓库里有哪些 skill」从「猜」变成「查表」。
 * 实测（2026-12-14，真网络）：15 个仓库、暖机 34.1 s、0 个仓库失败，
 * 在 103 条未定源的 skill 里**直接命中 41 条**（40%），
 * 而成本是 15 次请求 —— 逐条猜要 41×5=205 次，且其中大部分是 404。
 *
 * （这 15 个仓库的 tree 里共有 75 条**路径**匹配到本地 skill 名，
 * 去重到目录名是 41 个。报数时要说「41 个 skill」而不是「75 个」——
 * 同一个 skill 在多个镜像仓里各有一条路径，路径数不是 skill 数。）
 *
 * ## 每轮只暖一次，失败也不重试
 *
 * 树是按**仓库**取的，`resolveSkillSource` 却是按**skill** 调的。一轮 346 条
 * 若不缓存，同一个 85 KB 的树会被下载几百次 —— 那不是优化，是把 15 次请求
 * 放大成 5000 次。
 *
 * 但「缓存成功结果」还不够。真正的危险在**失败**：本机到
 * raw.githubusercontent.com / api.github.com 的连接会被按时间窗口掐断，
 * 一次抖动的后果不是「这一条查不到」，而是 346 条 × 15 仓库 × 45 s 超时
 * —— 审计会从三分钟变成几个小时。所以：
 *
 *   1. 成功入缓存（TTL 6 小时）；
 *   2. **失败也入缓存**，但只记 `error` 且不参与匹配 —— 且同样受 TTL 约束；
 *   3. 暖机是**每轮一次**的模块级 promise，同一时刻只有一个在跑，
 *      后续调用复用它而不是各自再发 15 个请求。
 *
 * 只有「新开一轮」才会重试失败项（`beginRound()` 清掉暖机标记）。
 * 这条纪律与 audit 的 `sourceLookupsThisRun` 是同一个思路：**一次运行内的
 * 网络预算必须可数**，不能让失败项无限重生。
 *
 * ## 为什么清单是写死的，而不是「自动发现」
 *
 * 这份清单来自**已经定源成功的那部分记录**：把 202 条 `found` 按 repo 聚合，
 * 取装了 ≥3 个 skill 的那些。它们不是我从网上挑的「热门仓库」，
 * 而是这台机器上**已经证明装着东西**的仓库。
 *
 * 自动发现会更聪明，但那需要「先知道仓库才能发现仓库」——
 * 而 `search/repositories` 实测对 skill 名几乎全是噪声
 * （`apk-redteam-pipeline` total=0，`audit-loop` total=2302 全无关）。
 * 所以清单宁可写死 + 可覆盖（`opts.repos`），也不假装能自动长大。
 *
 * ## 判据边界
 *
 * 这一档**只产出候选**，判定仍归 `pickByContent`：路径里有这个名字
 * 不等于内容就是它（`implicits` 与 `implicit-cad` 只差一个字母）。
 * 树接口只回答「这个仓库里有没有同名目录」，不回答「是不是同一个 skill」。
 */

/**
 * 已知的集合仓库。来源：2026-12-14 审计结果按 repo 聚合，取 skill 数 ≥3 的。
 *
 * 注释里的数字是那次聚合的结果（该仓库当时承载的**已定源** skill 条数），
 * 括号里是该仓 `git/trees` 实测的 SKILL.md 总数。
 */
export const COLLECTION_REPOS = [
  'elementalsouls/claude-bughunter', // 36（仓内 85 个 SKILL.md）
  'aloc999/exploitninja', // 22（179）
  'earthtojake/text-to-cad', // 9
  'obra/superpowers', // 8（15）
  'elementalsouls/Claude-BugHunter', // 8（85，与上同名但大小写不同的另一个仓）
  'kareemkhaled111/Claude-Red', // 8（58）
  'elementalsouls/claude-osint', // 5（10）
  'Naren44/Claude-Red', // 5（58）
  'TechbyAsh/Claude-Red', // 5（79）
  'Dark-Night0/Claude-Red', // 5（58）
  'crymises/opencode-red', // 5（10）
  'ruskicoder/system-prompts', // 4
  'Miosa-osa/OSA', // 4
  'ajtazer/heckit', // 3（256，仓内最多）
  'pa4uslf/codex-Red', // 3（78）
]

/**
 * 树接口可能很大：`ruskicoder/system-prompts` 实测响应 4.1 MB、
 * `Miosa-osa/OSA` 1.06 MB，两者在 15 s 超时下会 `IncompleteRead`。
 * 所以这一档单独放宽超时，并接受「读不完就跳过这个仓库」——
 * 跳过是**诚实的失败**（这次没查成），不是「它没有这些 skill」。
 */
const TREE_TIMEOUT_MS = 45_000

/** 一个仓库最多取多少条路径。256 是本机实测最大 SKILL.md 数，留一倍余量。 */
const TREE_MAX_PATHS = 512

/** 树缓存默认活多久。一个仓库加几个 skill 是周级别的变化，6 小时足够新鲜。 */
const TREE_TTL_MS = 6 * 60 * 60 * 1000

/** 进程级树缓存（**成功与失败都存**，见文件头「每轮只暖一次」）。 */
const _trees = new Map()

/** 本轮暖机状态：`{ promise, startedAt, reposKey }`。 */
let _warm = null

/**
 * 开始新一轮：让下一次调用重新尝试失败的仓库。
 *
 * **不要每条 skill 都调它** —— 那正是文件头警告的形态。
 * 一轮审计开始时调一次即可（`refreshSkillSource()` 与单条 `find-source` 各自调一次）。
 *
 * 只清**失败**的条目，不清成功的：这是本轮两个目标（不重试 / 新轮重试）的唯一
 * 交汇点。只清 `_warm` 而不删失败条目是不够的 —— `warmTrees` 的过期判定会
 * 把缓存里的失败条目当成新鲜命中而 `continue`，于是“新轮重试”只是一个词。
 * （2026-12-15 门禁抓到：那条断言是真的。）
 *
 * 成功的树故意保留：它们是 34 秒暖机买来的东西，用户调一次刷新不该再付一遍。
 * 要连成功缓存一起清，用 `clearTreeCache()`。
 *
 * @param {{keepTrees?: boolean}} [opts] - `keepTrees: false` 时连成功缓存也清掉。
 */
export function beginRound(opts = {}) {
  _warm = null
  if (opts.keepTrees === false) {
    _trees.clear()
    return
  }
  // 失败条目每轮重试：网络是间歇的（实测本机到 api.github.com 按时间窗口切），
  // 把上一轮的抖动结果永远当成事实，等于让第一次失败永久地毁掉那一仓的所有 skill。
  for (const [repo, tree] of _trees) if (tree?.error) _trees.delete(repo)
}

/** 只读缓存，**绝不发请求**。给「已经知道本机网络不通」的场景用。 */
export function peekTree(repo) {
  return _trees.get(String(repo || '')) || null
}

/**
 * 从 git tree 的路径列表里挑出「目录名恰好等于 skill 名」的那些。
 *
 * 为什么比**目录名**而不是整条路径：同一个 skill 在不同仓库里的布局不同
 * （`skills/x/SKILL.md` / `Skills/api/x/SKILL.md` / `x/SKILL.md`），
 * 但「SKILL.md 的父目录名 == skill 名」这条在所有实测布局里都成立。
 *
 * @param {string[]} paths - 仓库内全部路径（来自 `git/trees`）。
 * @param {Set<string>|string[]} names - 要找的 skill 名（大小写不敏感）。
 * @returns {Map<string, string[]>} 名字小写 → 仓库内路径（同名最多留 4 条）。
 */
export function matchSkillDirs(paths, names) {
  const wanted = names instanceof Set
    ? names
    : new Set((Array.isArray(names) ? names : []).map((n) => String(n).toLowerCase()).filter(Boolean))
  const out = new Map()
  for (const p of Array.isArray(paths) ? paths : []) {
    const s = String(p || '')
    if (!s) continue
    const parts = s.split('/').filter(Boolean)
    if (parts.length < 2) continue
    // basename 必须恰好是 SKILL.md —— 与 `pathLooksLikeSkillMd` 同一条判据。
    // `references/imagegen-SKILL.md` 这类参考文档因此不会被误当成 skill。
    if (parts[parts.length - 1].toLowerCase() !== 'skill.md') continue
    const dir = parts[parts.length - 2].toLowerCase()
    if (!wanted.has(dir)) continue
    const arr = out.get(dir) || []
    if (arr.length < 4) arr.push(s) // 同名多处命中时留前几条，够 pickByContent 比
    out.set(dir, arr)
  }
  return out
}

/**
 * 把一个仓库的 tree 响应解析成「全部路径」。
 *
 * 单独拆出来是为了可离线测：门禁喂一份人造 tree 就行，不碰网络。
 *
 * 诚实边界：`truncated: true` 时 GitHub 只返回了部分树，此时**不能**把
 * 「没找到」当成「不存在」—— `truncated` 原样交出去，调用方据此决定
 * 要不要把这个仓库算作「没查成」而不是「没有」。
 *
 * @param {any} body - `git/trees` 的 JSON（`{ tree: [{path,type}], truncated? }`）。
 * @returns {{paths: string[], truncated: boolean}}
 */
export function pathsFromTree(body) {
  const tree = Array.isArray(body?.tree) ? body.tree : []
  const paths = []
  for (const t of tree) {
    // 只要 blob：`tree` 类型的条目理论上也可能是目录。
    if (t?.type && t.type !== 'blob') continue
    const p = String(t?.path || '')
    if (p && paths.length < TREE_MAX_PATHS) paths.push(p)
  }
  return { paths, truncated: body?.truncated === true }
}

/** 一个仓库的树：`{ repo, paths, truncated, error, status, at }`。 */
async function fetchTree(repo, { fetchImpl, token, timeoutMs, sleep }) {
  const headers = {
    // UA 不是装饰：GitHub 对没有 UA 的请求回 403。
    'user-agent': 'dsh-auto-update',
    accept: 'application/vnd.github+json',
  }
  if (token) headers.authorization = `Bearer ${token}`
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetchImpl(`https://api.github.com/repos/${repo}/git/trees/HEAD?recursive=1`, {
      headers, signal: controller.signal,
    })
    if (!res.ok) {
      // 404 是「仓库不存在/改名」，403/429 是限流 —— 两者都不产生路径，
      // 但含义不同，所以 `status` 留给调用方判断要不要重试。
      return { repo, paths: [], truncated: false, error: `HTTP ${res.status}`, status: res.status, at: Date.now() }
    }
    const body = await res.json()
    const { paths, truncated } = pathsFromTree(body)
    return { repo, paths, truncated, error: null, status: res.status, at: Date.now() }
  } catch (error) {
    const aborted = error?.name === 'AbortError'
    return {
      repo, paths: [], truncated: false,
      error: aborted ? `超时 ${Math.round(timeoutMs / 1000)}s` : String(error?.message ?? error),
      status: 0, at: Date.now(),
    }
  } finally {
    clearTimeout(timer)
    await sleep(120) // 仓库之间留间隔：十几个连打会撞 secondary rate limit
  }
}

/**
 * 暖一轮：把清单里所有仓库的树读进缓存（成功失败都记），**同一时刻只跑一个**。
 *
 * 覆盖语义：本轮内重复调用拿到同一个 promise。这是本模块最重要的性能保证 ——
 * 没有它，346 条 skill 会各自发起 15 个请求。
 *
 * @param {object} [opts]
 * @param {string[]} [opts.repos] - 覆盖清单。
 * @param {string} [opts.token] - GitHub token。
 * @param {number} [opts.timeoutMs] - 单仓超时。
 * @param {boolean} [opts.offline] - 只读缓存。
 * @param {number} [opts.deadline] - 行截止时刻（epoch ms）。超过就不再开新仓库。
 * @param {(url: string, init: object) => Promise<any>} [opts.fetchImpl] - 注入点。
 * @param {(ms: number) => Promise<void>} [opts.sleep] - 注入点。
 * @param {Map<string, any>} [opts.cache] - 缓存容器（默认进程级）。
 * @returns {Promise<{ok: number, failed: number, skipped?: number}>}
 */
export async function warmTrees(opts = {}) {
  const repos = Array.isArray(opts.repos) && opts.repos.length ? opts.repos : COLLECTION_REPOS
  const cache = opts.cache instanceof Map ? opts.cache : _trees
  const ttlMs = Number(opts.ttlMs) || TREE_TTL_MS
  const deadline = Number(opts.deadline) || 0
  if (opts.offline) return { ok: 0, failed: repos.length, offline: true }
  // 已经在跑或刚跑完：直接复用，不再发请求。
  if (_warm && cache === _trees) return _warm.promise
  const promise = (async () => {
    let ok = 0
    let failed = 0
    let skipped = 0
    for (const repo of repos) {
      const hit = cache.get(repo)
      if (hit && Date.now() - hit.at < ttlMs) { if (!hit.error) ok += 1; else failed += 1; continue }
      // 预算用完就不再开新仓库：剩下的算「本轮没查」，不是「没有」。
      // 没有这条的话，一轮审计的头一条 skill 会为了 15 棵树花掉 34 秒
      // （实测），而它自己的正文比对还没开始就已经逼近单行 90 秒线。
      if (deadline > 0 && Date.now() > deadline) { skipped += 1; continue }
      const tree = await fetchTree(repo, {
        fetchImpl: opts.fetchImpl || globalThis.fetch,
        token: opts.token || null,
        timeoutMs: Number(opts.timeoutMs) || TREE_TIMEOUT_MS,
        sleep: opts.sleep || ((ms) => new Promise((r) => setTimeout(r, ms))),
      })
      // **失败也写缓存**：本轮内不再重试那个仓库。
      // 不这么做的话，一次网络抖动会把 346 条 × 15 仓库 × 超时 全付一遍。
      cache.set(repo, tree)
      if (tree.error) failed += 1
      else ok += 1
    }
    return { ok, failed, skipped }
  })()
  if (cache === _trees) _warm = { promise, startedAt: Date.now(), reposKey: repos.join(',') }
  return promise
}

/**
 * 用集合仓库给一批 skill 名找候选。
 *
 * 走的是**缓存查表**而不是逐仓请求 —— 第一次调用会触发一次暖机（见
 * `warmTrees`），之后每条 skill 都是纯内存操作。
 *
 * @param {object} opts
 * @param {string[]} opts.names - 要找的 skill 名。
 * @param {string[]} [opts.repos] - 覆盖仓库清单（门禁注入用）。
 * @param {boolean} [opts.offline] - 只读缓存，不发任何请求。
 * @param {object} [opts] - 其余透传给 `warmTrees`（token / timeoutMs / fetchImpl / sleep / cache）。
 * @returns {Promise<Map<string, Array<{repo: string, path: string, url: string}>>>}
 *   名字小写 → 候选列表。另有不可枚举的 `failed` 数组记录没查成的仓库。
 */
export async function findInCollectionRepos(opts = {}) {
  const names = new Set(
    (Array.isArray(opts.names) ? opts.names : []).map((n) => String(n).toLowerCase()).filter(Boolean),
  )
  if (!names.size) return withFailed(new Map(), [])
  const repos = Array.isArray(opts.repos) && opts.repos.length ? opts.repos : COLLECTION_REPOS
  await warmTrees(opts)

  const cache = opts.cache instanceof Map ? opts.cache : _trees
  const found = new Map()
  const failed = []
  for (const repo of repos) {
    const tree = cache.get(repo)
    if (!tree) { failed.push({ repo, error: '未暖机' }); continue }
    if (tree.error) {
      // 没查成 ≠ 没有。原样记下来，调用方不许把它读成「这个仓库里没有」。
      failed.push({ repo, error: tree.error, status: tree.status })
      continue
    }
    // 截断的树只看到一部分：已经看到的路径是真的，照收；但要记一笔。
    if (tree.truncated) failed.push({ repo, truncated: true })
    for (const [name, ps] of matchSkillDirs(tree.paths, names)) {
      const arr = found.get(name) || []
      for (const p of ps) arr.push({ repo, path: p, url: `https://github.com/${repo}/blob/HEAD/${p}` })
      found.set(name, arr)
    }
  }
  return withFailed(found, failed)
}

/** 清空进程级缓存并重置暖机标记（测试与「换 token 重来」用）。返回清掉的条数。 */
export function clearTreeCache() {
  const n = _trees.size
  _trees.clear()
  _warm = null
  return n
}

/** 把 `failed` 挂成不可枚举属性：不影响 Map 的键遍历，但调用方能读到。 */
function withFailed(map, failed) {
  Object.defineProperty(map, 'failed', { value: failed, enumerable: false })
  return map
}
