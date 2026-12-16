/**
 * SkillHub / ClawHub 技能上游。
 *
 * 为什么需要它：本机 278 个 skill 里只有 19 个带 `_skillhub_meta.json`，
 * 但**这 19 个才是从市场装来的**，也只有它们谈得上「有没有更新」——
 * 其余 259 个是手工放进 `~/.claude/skills` 的目录，没有发布坐标，
 * 报 local-only 是正确的结论，不是漏检。
 *
 * 端点（2026-12-09 用 8 个 slug 逐条实测，含阴性对照；状态码不是「全部 200」）：
 *   SkillHub 详情  GET https://api.skillhub.cn/api/v1/skills/<slug>
 *                  → 200 { slug, latestVersion: { version, createdAt }, namespace: { canonicalName } }
 *                  404 = 该 slug 不在此市场
 *   SkillHub 下载  GET https://api.skillhub.cn/api/v1/download?slug=<slug>
 *                  → **302** 到 COS 签名地址，跟随后拿 ZIP（fetch 默认跟随，故调用侧看到的是 zip bytes）
 *                  404 "Skill not found" / 400 "Missing slug" / 15B 纯文本 —— 都不是 zip
 *   ClawHub  详情  GET https://clawhub.ai/api/v1/skills/<slug>
 *                  → { skill: { slug, updatedAt, ... } }  ← **没有 version 字段**，只有时间戳
 *
 * ⚠ **slug 不是唯一键**（2026-12-10 实测，本条推翻了此前「slug 即身份」的隐含假设）：
 *   SkillHub 上同一个 slug 可以被多个 namespace 各发一份，各自有独立版本。
 *   裸 slug 的详情/下载由**服务端挑一个**返回，调用方无法决定。实测 5/19 个本地
 *   市场 skill 是歧义的，而且裸 slug 命中的并不总是版本最高或本地装的那一个：
 *     slug                  裸 slug →            其它 namespace
 *     agent-browser         @clawhub_rez0 1.0.0  @org-b6kzcl68 1.0.4 等共 7 个身份
 *     file-organizer        @user_e4ae361c 1.0.1  @user_65dc9f28 2.0.0
 *     unclecheng-...v2      @user_ab5ae6ee 1.0.7  @user_814dbe54 4.1.0
 *     aihot                 @clawhub_kkkkhazix 0.1.1  @user_59e3ee74 1.0.0
 *     thesis-tutor          @user_e62481f0 4.1.3  @org-0ll53pt7 1.0.0
 *   所以「按 slug 查版本」在有歧义时**报 current 是不可信的**：你可能在拿别人的包比版本。
 *
 *   精确寻址两条都支持，且都**不静默回落**（不存在的 namespace → 404，不返默认记录）：
 *     详情  /api/v1/skills/<slug>?namespace=<@handle>      （`ns` 是别名；`owner` 被静默忽略）
 *     下载  /api/v1/download?slug=<slug>&namespace=<@handle>
 *   namespace 值宽容：`@USER_x` / `user_x` 均可；值是 canonicalName（带 /slug）→ 400。
 *
 *   本地 sidecar 一律**不记 canonicalName**（实测 19 个全没有），所以身份只能反推：
 *   用搜索端点按 slug 枚举出所有 namespace，再看哪个的版本与本地版本**唯一吻合**。
 *
 * 纪律：
 *   - SkillHub 的 latestVersion.version 才是可比版本；ClawHub 只给时间戳，
 *     拿不到版本就报 unknown，不拿「更新时间新」冒充「版本新」。
 *   - 下载回来的包必须自己证明自己是 skill：解包后根上要有 SKILL.md，否则判失败。
 *     **依据不是「坏 slug 会回 200 + zip」（实测是 404 + 15B 文本，那句旧注释是错的）**，
 *     而是三件实测事实：① 302 跟随后的真实体只按 content-type 判不可靠；
 *     ② 「a」这类短 slug、带尾空格的 slug 也能 302 出一个包，存在别名；
 *     ③ 包结构由发布者决定，根目录名/是否有 SKILL.md 不由协议保证。
 *     所以校验要落在**包的内容**上，而不是状态码上。
 *   - 覆盖安装前把旧目录整份改名留底，失败就回滚 —— 用户的本地改动比版本号值钱。
 */
import { inflateRawSync } from 'node:zlib'
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync, statSync } from 'node:fs'
import { dirname, join, posix, sep } from 'node:path'

const UA = { 'user-agent': 'dsh-auto-update/0.1 (+https://github.com/local/dsh-auto-update)' }
const TIMEOUT_MS = 20_000
const MAX_BYTES = 64 * 1024 * 1024
export const SKILLHUB_BASE = 'https://api.skillhub.cn'
export const CLAWHUB_BASE = 'https://clawhub.ai'

async function jget(url, timeout = TIMEOUT_MS) {
  const ac = new AbortController()
  const t = setTimeout(() => ac.abort(), timeout)
  try {
    const r = await fetch(url, { headers: UA, signal: ac.signal })
    if (r.status === 404) return { ok: false, status: 404, error: 'not-found' }
    if (r.status === 403 || r.status === 429) return { ok: false, status: r.status, error: 'rate-limited' }
    if (!r.ok) return { ok: false, status: r.status, error: `http-${r.status}` }
    return { ok: true, status: r.status, body: await r.json() }
  } catch (e) {
    return { ok: false, error: e?.name === 'AbortError' ? 'timeout' : String(e?.message || e) }
  } finally {
    clearTimeout(t)
  }
}

/** SkillHub 详情 → { latest, owner }；带 6h 落盘缓存（跟 update.js 共用同一个文件由调用方决定）。
 *
 * `namespace` 一旦给了就必须进缓存键 —— 否则不同身份共用一条缓存，
 * 报出来的版本会串到别人名下（那正是本函数要修的那类错误）。
 */
export async function skillhubLatest(slug, { cache, ttlMs, force = false, namespace = null } = {}) {
  const ns = normalizeNamespace(namespace)
  const key = ns ? `skillhub:${slug}@${ns}` : `skillhub:${slug}`
  const hit = cache?.entries?.[key]
  const now = Date.now()
  if (!force && hit?.at && now - hit.at < ttlMs) {
    return { latest: hit.latest ?? null, owner: hit.owner ?? null, error: hit.error || null, fromCache: true, checkedAt: hit.at }
  }
  const qs = ns ? `?namespace=${encodeURIComponent(ns)}` : ''
  const r = await jget(`${SKILLHUB_BASE}/api/v1/skills/${encodeURIComponent(slug)}${qs}`)
  const latest = r.ok ? (r.body?.latestVersion?.version || null) : null
  const owner = r.ok ? (r.body?.namespace?.canonicalName || null) : null
  const rec = { at: now, latest, owner, error: r.ok ? null : r.error, status: r.status ?? null }
  if (cache) {
    cache.entries = cache.entries || {}
    cache.entries[key] = rec
  }
  return { latest, owner, error: rec.error, status: rec.status, fromCache: false, checkedAt: now }
}

/**
 * namespace 归一化：只留 `@handle` 形态。
 *
 * 实测宽容度（2026-12-10）：`@user_x` / `user_x` / `@USER_X` 都落到同一记录；
 * 而带 `/slug` 的 canonicalName → **400**。所以这里把 canonicalName 截成 handle，
 * 让调用方传 canonicalName（sidecar / 搜索结果里那种形态）也能用。
 */
export function normalizeNamespace(ns) {
  const s = String(ns || '').trim()
  if (!s) return null
  const handle = s.replace(/^@/, '').split('/')[0].trim()
  if (!handle) return null
  return `@${handle}`
}

/** ClawHub 只有时间戳，没有版本 —— 只用于给 note 补一条线索，不参与判定。 */
export async function clawhubUpdatedAt(slug, { cache, ttlMs, force = false } = {}) {
  const key = `clawhub:${slug}`
  const hit = cache?.entries?.[key]
  const now = Date.now()
  if (!force && hit?.at && now - hit.at < ttlMs) return { updatedAt: hit.updatedAt ?? null, fromCache: true }
  const r = await jget(`${CLAWHUB_BASE}/api/v1/skills/${encodeURIComponent(slug)}`)
  const updatedAt = r.ok ? (Number(r.body?.skill?.updatedAt) || null) : null
  if (cache) {
    cache.entries = cache.entries || {}
    cache.entries[key] = { at: now, updatedAt, error: r.ok ? null : r.error }
  }
  return { updatedAt, fromCache: false, error: r.ok ? null : r.error }
}

/* ─────────────────────────── 市场搜索 ─────────────────────────── */

/**
 * 在 SkillHub 市场里按关键词搜索。
 *
 * ⚠ 参数名是 `keyword`，**不是 `q`**。2026-12-09 实测：
 *   ?q=pdf                  → total=259448（= 全库），前 3 条与 pdf 无关
 *   ?q=zzz-no-such-99999    → total=259448，**同一批**结果
 *   ?keyword=pdf            → total=6272   ✅ 真过滤
 *   ?keyword=zzz-no-such-99999 → total=0   ✅ 阴性对照通过
 * 也就是说 `q` 是被**静默忽略**的：拿它当搜索用，任何查询都会「命中」全库，
 * 于是「搜到了」这件事完全不构成证据。这类「参数名写错但服务器照样 200」的坑，
 * 只有阴性对照能抓到（AGENTS.md §0.4 纪律 1）。
 *
 * `limit` / `offset` / `size` 同样无效：请求 3 / 5 / 20，实际恒为 20 条。
 * 但**分页是真的，参数名是 `pageSize` + `page`**（2026-12-10 实测）：
 *   pageSize 有效区间 1..100，默认 20；101 / 120 / 199 / 200 → **HTTP 400**（不是静默截断）
 *   page 1 基；page=0 / page=-1 → 400；超出末页 → 200 + n=0
 *   翻页确认真换内容：keyword=pdf total=6309，pageSize=100 时 page1=100、page2=100、
 *   overlap=1（不是同一页重复），page64=9 条
 * 所以本函数接受 pageSize/page，并回报「还有多少没取」；调用方不得据单页推断全貌。
 *
 * 为什么需要它：用户原话是「或者在市场里搜索不到」。旧实现只有「按 slug 查详情」，
 * 必须先知道 slug 才能问有没有更新；「我本地这堆 skill 在市场里有没有」根本没法问。
 *
 * 诚实边界（实测 2026-12-09）：用本地 276 个 skill 目录名搜，精确命中仅 1/24 ——
 * 多数本地 skill 来自 GitHub 仓库和手工放入，本来就不在 SkillHub 目录里。
 * 所以返回值是**搜索证据**，不写进「有没有更新」的判据；没搜到仍然只报 local-only。
 *
 * 另有一条 2026-12-10 的补充边界：**按 slug 精确搜索未必搜得到已有条目**
 * （19 个本地市场 slug 里 `skill-check` / `skill-creator-king` exact=0，
 * 但它们的详情端点是有响应的）。所以「搜索没命中」不能推出「市场上没有」，
 * 要判定某个 slug 存在与否必须用详情端点。
 *
 * @param {string|null} sortBy 排序键。**2026-12-15 实测：`score` / `downloads` 有效，
 *   `sort=` / `orderBy=` 都无效**（返回与 baseline 逐条相同）。不带时 URL 与旧版
 *   逐字节相同 —— 默认「相关度」是服务端行为，不是我们替它选的。
 *   为什么要它：baseline 对 `pdf` 返回 `store-owner-media-coach(22337)` 这种无关高下载条目，
 *   加 `sortBy=score` 才拿到 `pdf-image-text-extractor(618018)`。市场页面
 *   https://skillhub.cn/skills?sortBy=score 就是同一参数。
 * @returns {{ok:boolean, total:number|null, items:Array, error?:string, page?:number,
 *            pageSize?:number, hasMore?:boolean, remaining?:number}}
 */
export async function skillhubSearch(query, { cache, ttlMs = 0, force = false, pageSize = 20, page = 1, sortBy = null } = {}) {
  const q = String(query || '').trim()
  if (!q) return { ok: false, total: null, items: [], error: 'no-query' }
  // 服务端 >100 直接 400，这里先夹住，免得把一个可避免的 400 当成网络故障。
  const size = Math.min(100, Math.max(1, Number(pageSize) || 20))
  const pg = Math.max(1, Number(page) || 1)
  // 只放行实测有效的两个值：拼错时静默回落成 baseline 会让调用方以为「排过了」。
  const sb = ['score', 'downloads'].includes(String(sortBy || '').trim()) ? String(sortBy).trim() : null
  // ⚠ 缓存键必须带上 sb：不带的话 sortBy=score 与 baseline 会互相串结果。
  const key = `skillhub-search:${q}:${size}:${pg}:${sb || '-'}`
  const hit = cache?.entries?.[key]
  const now = Date.now()
  if (!force && ttlMs > 0 && hit?.at && now - hit.at < ttlMs) {
    return { ok: true, total: hit.total ?? null, items: hit.items || [], page: pg, pageSize: size,
      hasMore: hit.hasMore ?? null, remaining: hit.remaining ?? null, fromCache: true }
  }
  const url = `${SKILLHUB_BASE}/api/skills?keyword=${encodeURIComponent(q)}&pageSize=${size}&page=${pg}`
    + (sb ? `&sortBy=${sb}` : '')
  const r = await jget(url)
  if (!r.ok) return { ok: false, total: null, items: [], error: r.error, status: r.status ?? null, page: pg, pageSize: size, sortBy: sb }
  const raw = Array.isArray(r.body?.data?.skills) ? r.body.data.skills : []
  const items = raw.map((s) => ({
    slug: s.slug || s.namespace?.publicSlug || null,
    name: s.name || null,
    // 搜索列表里顶层 version 与 latestVersion.version 可能只有一个有值
    version: s.version || s.latestVersion?.version || null,
    summary: s.description_zh || s.description || null,
    downloads: Number(s.downloads) || 0,
    canonicalName: s.namespace?.canonicalName || null,
  })).filter((x) => x.slug)
  const total = Number(r.body?.data?.total) || 0
  const seen = (pg - 1) * size + items.length
  const remaining = Math.max(0, total - seen)
  if (cache) {
    cache.entries = cache.entries || {}
    cache.entries[key] = { at: now, total, items, hasMore: remaining > 0, remaining }
  }
  return { ok: true, total, items, page: pg, pageSize: size, hasMore: remaining > 0, remaining, sortBy: sb, fromCache: false }
}

/**
 * 按 slug 枚举该 slug 在市场上的**全部身份**（namespace）。
 *
 * 存在的理由：sidecar 不记 canonicalName，裸 slug 又有歧义（见文件头）。
 * 要判断「本地这份到底对应哪个发布者」，只能把候选身份都列出来。
 *
 * 诚实边界：搜索端点未必能按 slug 找到条目（实测 2/19 exact=0），
 * 所以 `identities:[]` 不等于「这个 slug 不存在」，只等于「搜索没枚举到」。
 * 判定存在性请用 skillhubLatest（详情端点）。
 *
 * @returns {{ok:boolean, slug:string, identities:Array<{namespace:string, version:string|null}>,
 *            ambiguous:boolean, error?:string}}
 */
export async function skillhubIdentities(slug, { cache, ttlMs = 0, force = false } = {}) {
  const s = String(slug || '').trim()
  if (!s) return { ok: false, slug: '', identities: [], ambiguous: false, error: 'no-slug' }
  // 100 是一页上限；一个 slug 的身份数远小于它，一页足够，取不到就说明搜索没枚举到。
  const r = await skillhubSearch(s, { cache, ttlMs, force, pageSize: 100, page: 1 })
  if (!r.ok) return { ok: false, slug: s, identities: [], ambiguous: false, error: r.error }
  const seen = new Map()
  for (const it of r.items) {
    if (it.slug !== s) continue
    const ns = normalizeNamespace(it.canonicalName)
    if (!ns) continue
    // 同一个 namespace 出现多条时保留版本号最大的那条描述（更可能是当前发布版）
    const prev = seen.get(ns)
    if (!prev || (!prev.version && it.version)) seen.set(ns, { namespace: ns, version: it.version || null })
  }
  const identities = [...seen.values()]
  return { ok: true, slug: s, identities, ambiguous: identities.length > 1 }
}

/**
 * ClawHub 的市场「搜索」——**它其实不搜索**。
 *
 * 2026-12-09 实测：`?q=pdf`、`?q=zzz-no-such-skill-99999`、`?q=wireshark` 三者返回的
 * 条目集合完全相同（同一批 25 条，只有排序微动）。`q` 被忽略，端点实质是
 * 「按活跃度分页列表」，不是检索。
 *
 * 所以本函数**不声称**自己在搜索：名字保留是为了和 skillhubSearch 对称，
 * 但返回里带 `filtered:false`，调用方必须据此知道「这里没有按查询过滤」。
 * 要真在这上面找东西只能翻 nextCursor 自己筛。
 */
export async function clawhubSearch(query, { cache, ttlMs = 0, force = false } = {}) {
  const q = String(query || '').trim()
  if (!q) return { ok: false, items: [], filtered: false, error: 'no-query' }
  const key = `clawhub-list:${q}`
  const hit = cache?.entries?.[key]
  const now = Date.now()
  if (!force && ttlMs > 0 && hit?.at && now - hit.at < ttlMs) {
    return { ok: true, items: hit.items || [], nextCursor: hit.nextCursor ?? null, filtered: false, fromCache: true }
  }
  const r = await jget(`${CLAWHUB_BASE}/api/v1/skills?q=${encodeURIComponent(q)}`)
  if (!r.ok) return { ok: false, items: [], filtered: false, error: r.error, status: r.status ?? null }
  const items = (Array.isArray(r.body?.items) ? r.body.items : []).map((s) => ({
    slug: s.slug || null,
    name: s.displayName || null,
    version: s.latestVersion?.version || null,
    summary: s.summary || null,
    updatedAt: Number(s.updatedAt) || null,
  })).filter((x) => x.slug)
  const nextCursor = r.body?.nextCursor ?? null
  if (cache) {
    cache.entries = cache.entries || {}
    cache.entries[key] = { at: now, items, nextCursor }
  }
  return { ok: true, items, nextCursor, filtered: false, fromCache: false }
}

/* ───────────────────────────── ZIP ───────────────────────────── */

/**
 * 最小 ZIP 读取器：只认 stored(0) 与 deflate(8)，跳过目录项，拒绝越界路径。
 * 不引依赖 —— dsh-overall-mcp 里那份 lib/zip.js 在别人的包内，跨包 import 会在它升级时断。
 */
export function readZipEntries(buf) {
  const files = []
  const skipped = []
  // End of central directory
  let eocd = -1
  for (let i = buf.length - 22; i >= 0 && i > buf.length - 66_000; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break }
  }
  if (eocd < 0) return { error: 'not-a-zip（找不到 EOCD）', files, skipped }
  const count = buf.readUInt16LE(eocd + 10)
  let off = buf.readUInt32LE(eocd + 16)
  for (let n = 0; n < count; n++) {
    if (off + 46 > buf.length || buf.readUInt32LE(off) !== 0x02014b50) {
      return { error: 'central-directory 损坏', files, skipped }
    }
    const method = buf.readUInt16LE(off + 10)
    const csize = buf.readUInt32LE(off + 20)
    const usize = buf.readUInt32LE(off + 24)
    const nameLen = buf.readUInt16LE(off + 28)
    const extraLen = buf.readUInt16LE(off + 30)
    const commentLen = buf.readUInt16LE(off + 32)
    const localOff = buf.readUInt32LE(off + 42)
    const rawName = buf.slice(off + 46, off + 46 + nameLen).toString('utf8')
    off += 46 + nameLen + extraLen + commentLen
    if (rawName.endsWith('/')) continue
    const name = rawName.replace(/\\/g, '/')
    if (!name || name.startsWith('/') || name.split('/').includes('..')) {
      skipped.push({ path: rawName, reason: 'unsafe-path' })
      continue
    }
    if (usize > MAX_BYTES) { skipped.push({ path: name, reason: 'too-large' }); continue }
    if (method !== 0 && method !== 8) { skipped.push({ path: name, reason: `method-${method}` }); continue }
    if (localOff + 30 > buf.length || buf.readUInt32LE(localOff) !== 0x04034b50) {
      skipped.push({ path: name, reason: 'bad-local-header' })
      continue
    }
    const lNameLen = buf.readUInt16LE(localOff + 26)
    const lExtraLen = buf.readUInt16LE(localOff + 28)
    const start = localOff + 30 + lNameLen + lExtraLen
    const data = buf.slice(start, start + csize)
    try {
      const content = method === 0 ? data : inflateRawSync(data)
      if (content.length > MAX_BYTES) { skipped.push({ path: name, reason: 'too-large' }); continue }
      files.push({ path: name, bytes: content })
    } catch (e) {
      skipped.push({ path: name, reason: `inflate: ${e?.message || e}` })
    }
  }
  return { files, skipped }
}

/** `<slug>/SKILL.md` 与 `SKILL.md` 同义；只剥一层单根目录。 */
function stripSingleRoot(files) {
  if (!files.length) return files
  if (files.some((f) => f.path === 'SKILL.md')) return files
  const tops = new Set(files.map((f) => f.path.split('/')[0]))
  if (tops.size !== 1) return files
  const [top] = [...tops]
  if (!files.some((f) => f.path === `${top}/SKILL.md`)) return files
  return files.map((f) => ({ ...f, path: f.path.slice(top.length + 1) }))
}

async function downloadZip(slug, namespace = null) {
  const ns = normalizeNamespace(namespace)
  const ac = new AbortController()
  const t = setTimeout(() => ac.abort(), 60_000)
  try {
    const qs = ns ? `&namespace=${encodeURIComponent(ns)}` : ''
    const r = await fetch(`${SKILLHUB_BASE}/api/v1/download?slug=${encodeURIComponent(slug)}${qs}`, {
      headers: UA,
      signal: ac.signal,
    })
    if (!r.ok) return { ok: false, error: `download http-${r.status}` }
    const len = Number(r.headers.get('content-length'))
    if (Number.isFinite(len) && len > MAX_BYTES) return { ok: false, error: `download 超过 ${MAX_BYTES} 字节` }
    const buf = Buffer.from(await r.arrayBuffer())
    if (buf.length > MAX_BYTES) return { ok: false, error: 'download 过大' }
    // 防御网，**当前没有已知响应形状能走到这里**（坏 slug 是 404，在上一行就返回了）。
    // 留着是因为 302→COS 这条链上，签名 URL 过期时 COS 会回 200 + XML/HTML 错误页；
    // 那天真发生了，错误应该在这里说「不是 zip」，而不是拖到解包层报一个指向错误层次的错。
    // 诚实边界：没有任何门禁用例覆盖这一行（造不出可控的 200+非 zip 响应）。
    if (buf.length < 4 || buf[0] !== 0x50 || buf[1] !== 0x4b) {
      const preview = buf.subarray(0, 60).toString('utf8').replace(/[\x00-\x1f]/g, '.')
      return { ok: false, error: `download 不是 zip（${buf.length}B: ${preview}）` }
    }
    return { ok: true, buf }
  } catch (e) {
    return { ok: false, error: e?.name === 'AbortError' ? 'download timeout' : String(e?.message || e) }
  } finally {
    clearTimeout(t)
  }
}

/**
 * 用市场包覆盖本地 skill 目录。
 *
 * 顺序是「先证明、再备份、最后落盘」：包不合格就一个字节都不动；
 * 落盘失败把备份改回来。返回的 meta 会写回 `_skillhub_meta.json`，
 * 让下一次审计能读到新版本 —— 否则「更新成功但版本号没变」会被反复重装。
 */
export async function installSkillFromHub({ slug, targetDir, version = null, namespace = null }) {
  if (!slug) return { ok: false, error: 'no-slug' }
  if (!targetDir) return { ok: false, error: 'no-target-dir（只更新已存在的 skill，不新建目录）' }
  const ns = normalizeNamespace(namespace)
  const dl = await downloadZip(slug, ns)
  if (!dl.ok) return { ok: false, stage: 'download', error: dl.error, namespace: ns }
  const zip = readZipEntries(dl.buf)
  if (zip.error) return { ok: false, stage: 'unzip', error: zip.error, namespace: ns }
  if (!zip.files.length) return { ok: false, stage: 'unzip', error: '包里没有文件', namespace: ns }
  const files = stripSingleRoot(zip.files)
  const skillMd = files.find((f) => f.path === 'SKILL.md')
  if (!skillMd) {
    // 「可能不存在」这半句是旧注释的残留，实测不成立（坏 slug 是 404，走不到这里）。
    // 走到这里说明该 slug 确实存在、也下载到了 zip，只是包结构不合约定。
    return { ok: false, stage: 'validate', error: `包根上没有 SKILL.md（slug=${slug} 的包结构不合约定），未改动本地目录`, namespace: ns }
  }
  // 包里写的版本号 —— 它是**内容自己声明的**，用于下面核对「下到的是不是要的那一份」
  const pkgVersion = /^version:\s*(.+)$/m.exec(skillMd.bytes.toString('utf8').slice(0, 2000))?.[1]?.trim() || null
  const version2 = version || pkgVersion

  // 下到的到底是不是要的那一份？调用方指定了 version 时，包内声明必须与之一致。
  // 这道守卫存在的理由：slug 有歧义，服务端可能挑了另一个 namespace；
  // 拿别人的包覆盖本地目录是**不可回滚到用户感知之外**的损失（本地手改会被盖掉，
  // 只剩 .bak-autoupdate 一份）。歧义场景下宁可失败，也不要「装成功但装错人」。
  if (version && pkgVersion && version !== pkgVersion) {
    return {
      ok: false, stage: 'identity', namespace: ns,
      error: `下到的包自己声明 version=${pkgVersion}，与要求的 ${version} 不符 —— ` +
        `该 slug 在市场上有多个身份的版本都是 ${version}？还是服务端回落到别的 namespace？` +
        `（slug=${slug}${ns ? `, namespace=${ns}` : '，未指定 namespace'}）未改动本地目录`,
      requestedVersion: version, packageVersion: pkgVersion,
    }
  }

  // 一份滚动备份：固定名，下一次覆盖安装替换它。
  // 用时间戳会每次留一个新目录，市场装的 skill 反复升级就把磁盘堆满了，
  // 而回滚只需要「上一个版本」，一份就够。
  const backup = `${targetDir}.bak-autoupdate`
  let moved = false
  try {
    if (existsSync(targetDir)) {
      rmSync(backup, { recursive: true, force: true })
      renameSync(targetDir, backup)
      moved = true
    }
    mkdirSync(targetDir, { recursive: true })
    for (const f of files) {
      const dest = join(targetDir, ...f.path.split(posix.sep))
      mkdirSync(dirname(dest), { recursive: true })
      writeFileSync(dest, f.bytes)
    }
    // 保住用户本地的元数据字段（ownerId / installedAt 等），只把 version 换成新的
    let meta = {}
    const metaPath = join(targetDir, '_skillhub_meta.json')
    const oldMetaPath = join(backup, '_skillhub_meta.json')
    for (const p of [oldMetaPath, metaPath]) {
      if (!existsSync(p)) continue
      try { meta = { ...meta, ...JSON.parse(readFileSync(p, 'utf8')) } } catch { /* 坏元数据不致命 */ }
    }
    meta.slug = meta.slug || slug
    // 记下这次装的是哪个身份：下一次审计才有依据按 namespace 精确查版本。
    // 旧 sidecar 一律没有这个字段（实测 19/19），所以这是「以后能修好」的前提。
    if (ns) meta.namespace = ns
    if (version2) meta.version = version2
    meta.updatedAt = Date.now()
    meta.updatedBy = 'dsh-auto-update'
    writeFileSync(metaPath, JSON.stringify(meta, null, 2) + '\n')
    // 成功后**保留**备份而不是删掉：本地对 SKILL.md 的手改在解包那一刻就没了，
    // 唯一还能找回来的地方就是这份旧目录。滚动一份，不按时间戳累积。
    return {
      ok: true, slug, targetDir, version: version2, namespace: ns, packageVersion: pkgVersion,
      files: files.length, skipped: zip.skipped.length,
      backup: moved ? backup : null,
      previousVersion: moved ? readPrevVersion(backup) : null,
    }
  } catch (e) {
    // 回滚：尽力把备份换回去，别留半个目录
    try {
      if (existsSync(targetDir)) rmSync(targetDir, { recursive: true, force: true })
      if (moved) renameSync(backup, targetDir)
    } catch { /* 回滚也失败时把实情写进返回 */ }
    return { ok: false, stage: 'install', error: String(e?.message || e), backup: moved ? backup : null }
  }
}

/** 从备份目录的元数据里读回旧版本号，只为收据里能写「1.4.0 → 1.5.0」。 */
function readPrevVersion(dir) {
  for (const f of ['_skillhub_meta.json', '_meta.json']) {
    const p = join(dir, f)
    if (!existsSync(p)) continue
    try {
      const doc = JSON.parse(readFileSync(p, 'utf8'))
      if (doc?.version) return String(doc.version)
    } catch { /* 坏元数据不致命 */ }
  }
  const md = join(dir, 'SKILL.md')
  if (existsSync(md)) {
    try {
      const v = /^version:\s*(.+)$/m.exec(readFileSync(md, 'utf8').slice(0, 2000))?.[1]?.trim()
      if (v) return v
    } catch { /* ignore */ }
  }
  return null
}

/** 目录大小，仅用于收据里给一个「装了多少」的证据。 */
export function dirSize(dir) {
  let total = 0
  const walk = (d) => {
    let entries
    try { entries = readdirSync(d, { withFileTypes: true }) } catch { return }
    for (const e of entries) {
      const p = join(d, e.name)
      try {
        if (e.isDirectory()) walk(p)
        else if (e.isFile()) total += statSync(p).size
      } catch { /* 单个文件读不到就跳过 */ }
    }
  }
  walk(dir)
  return total
}
