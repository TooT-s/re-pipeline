/**
 * skills.sh 社区检索 —— 给「没有 sidecar、也没有 repo」的本地 skill 找上游仓库。
 *
 * ## 为什么需要这一路
 *
 * 本机 340 条里有 265 条 skill 是 local-only，它们的 sidecar 既没有 slug
 * 也没有 repo，workbuddy 的 market 缓存里 279/299 条也没记 marketplaceSource
 * —— 本地一个字节的元数据都推不出上游。原来的最后档（GitHub code search）
 * 能补一部分，但 code search 认证后每分钟只有 10 次（实测 remaining=0），
 * 265 条一轮必然撞墙。
 *
 * skills.sh 的搜索响应直接带 `source: "owner/repo"`，正是缺的那个字段，
 * 而且不限流、不需要 key（2026-12-11 实测）：
 *
 *   GET https://www.skills.sh/api/search?q=<name>
 *   → {"query":"pdf","searchType":"fuzzy","searchVersion":"algolia",
 *      "skills":[{"id":"anthropics/skills/pdf","source":"anthropics/skills",
 *                 "skillId":"pdf","name":"pdf","installs":248804}, ...]}
 *
 * 注意 `/api/skills` 是 404，`/api/skill/<id>` 是 401，只有 `/api/search` 能用。
 *
 * ## 命中 ≠ 同一个 skill
 *
 * `q` 是 algolia **模糊检索**，不是精确匹配：20 个本地 skill 实测 19 个能拿到
 * skillId 完全相等的行，但 `baseline-audit` 只返回
 * `markoblogo/abvx-agent-skills/delivery-baseline-audit`（名字相近、不是同一份）。
 * 所以这里不按名字下结论，只把结果当「候选仓库生成器」：拿到候选后一律交给
 * `pickByContent` 做正文比对，score >= CONTENT_MATCH_MIN 才算 found。
 *
 * 这一层复用 skill-source.js 的 similarity / pickByContent / fetchCandidateBody，
 * 不另造一套门限 —— 两套门限各自漂移过一次，只留一套才不会自相矛盾。
 *
 * ## 诚实边界
 *
 * - 搜不到不等于这个 skill 不在任何社区里（algolia 索引可能没收录）。
 * - 仓库里取不到 SKILL.md 不等于不在这个仓库：可能是别的布局。两种主流布局都试，
 *   仍取不到才报 unreachable，不报「没有」。
 * - skillsmp.com 实测 403（带浏览器 UA 也 403），不接。
 */

import { pickByContent, CONTENT_MATCH_MIN } from './skill-source.js'

export const SKILLS_SH_BASE = 'https://www.skills.sh'
export const SKILLS_SH_SEARCH = `${SKILLS_SH_BASE}/api/search`

const TIMEOUT_MS = 20_000
const MAX_BYTES = 4 << 20
const UA = { 'user-agent': 'dsh-auto-update/0.2 (skill source lookup)' }

/**
 * 一个仓库里 SKILL.md 可能的相对路径，按「最像正本」排序。
 *
 * 实测 2026-12-11（raw.githubusercontent.com/<repo>/HEAD/<path>）：
 *   elementalsouls/claude-bughunter → skills/triage-validation/SKILL.md = 200
 *                                     triage-validation/SKILL.md       = 404
 *   anthropics/skills               → skills/pdf/SKILL.md             = 200
 *                                     pdf/SKILL.md                    = 404
 * 所以 skills/<name>/SKILL.md 是主流布局，其余作备选。
 */
export function candidatePaths(name) {
  const n = String(name || '').trim()
  if (!n) return []
  return [
    `skills/${n}/SKILL.md`,
    `${n}/SKILL.md`,
    `.claude/skills/${n}/SKILL.md`,
    `plugins/${n}/skills/${n}/SKILL.md`,
  ]
}

async function jget(url, fetchImpl) {
  const ac = new AbortController()
  const t = setTimeout(() => ac.abort(), TIMEOUT_MS)
  try {
    const r = await fetchImpl(url, { headers: UA, signal: ac.signal })
    if (r.status === 404) return { ok: false, status: 404, error: 'not-found' }
    if (r.status === 429) return { ok: false, status: 429, error: 'rate-limited' }
    if (!r.ok) return { ok: false, status: r.status, error: `http-${r.status}` }
    const buf = Buffer.from(await r.arrayBuffer())
    if (buf.length > MAX_BYTES) return { ok: false, error: 'response-too-large' }
    const text = buf.toString('utf8')
    // 站点是 Next.js：端点不存在时回 HTML 而不是 JSON，必须按内容判，
    // 否则 JSON.parse("<!DOCTYPE html>") 会被当成网络故障，看起来像超时。
    if (/^\s*</.test(text)) return { ok: false, error: 'not-json' }
    return { ok: true, body: JSON.parse(text) }
  } catch (e) {
    return { ok: false, error: e?.name === 'AbortError' ? 'timeout' : String(e?.message || e) }
  } finally {
    clearTimeout(t)
  }
}

/**
 * 在 skills.sh 上按名字检索，归一成 {id, source, skillId, name, installs} 行。
 *
 * 不做任何判定 —— 只负责把候选仓库交出去。`exact` 标出 skillId 与名字完全相等
 * 的那几行（仍然不代表同一个 skill，只代表名字一样）。
 *
 * @param {string} name
 * @param {{fetchImpl?:Function, cache?:object, ttlMs?:number, force?:boolean}} [opts]
 * @returns {Promise<{ok:boolean, items:Array, exact:Array, error?:string, status?:number|null, fromCache?:boolean}>}
 */
export async function skillsShSearch(name, opts = {}) {
  const q = String(name || '').trim()
  if (!q) return { ok: false, items: [], exact: [], error: 'no-query' }
  const { cache, ttlMs = 0, force = false } = opts
  const key = `skills-sh:${q}`
  const now = Date.now()
  const hit = cache?.entries?.[key]
  if (!force && ttlMs > 0 && hit?.at && now - hit.at < ttlMs) {
    return { ok: true, items: hit.items || [], exact: hit.exact || [], fromCache: true }
  }
  const r = await jget(`${SKILLS_SH_SEARCH}?q=${encodeURIComponent(q)}`, opts.fetchImpl || fetch)
  if (!r.ok) return { ok: false, items: [], exact: [], error: r.error, status: r.status ?? null }
  const raw = Array.isArray(r.body?.skills) ? r.body.skills : []
  const items = raw
    .map((s) => ({
      id: s.id || null,
      source: s.source || null,
      skillId: s.skillId || null,
      name: s.name || null,
      installs: Number(s.installs) || 0,
    }))
    .filter((x) => x.source)
  const exact = items.filter((x) => x.skillId === q)
  if (cache) {
    cache.entries = cache.entries || {}
    cache.entries[key] = { at: now, items, exact }
  }
  return { ok: true, items, exact, fromCache: false }
}

function candidateList(repos, name) {
  const paths = candidatePaths(name)
  const out = []
  // **先给每个仓库只排一个「最像正本」的路径**，再把备选路径 전체排到后面。
  // 这点很关键：若按「每个仓库 2 条路径」交错排，一个 97 仓库的检索会在
  // 探测上限里只覆盖到 2 个仓库（实测就是这样），而先铺满一轮主路径可以
  // 在上限内覆盖到上限那么多个**不同**仓库。
  for (const repo of repos) {
    if (paths[0]) out.push({ repo, path: paths[0], url: `https://github.com/${repo}/blob/HEAD/${paths[0]}` })
  }
  for (const path of paths.slice(1)) {
    for (const repo of repos) {
      out.push({ repo, path, url: `https://github.com/${repo}/blob/HEAD/${path}` })
    }
  }
  return out
}

/**
 * 用 skills.sh 的候选仓库 + 正文比对，给一个本地 skill 定上游。
 *
 * 判定顺序（每一步都写明依据，不猜）：
 *   1. 检索失败（网络/限流）→ unknown，不报「没有」
 *   2. 一条候选都没有 → none（= 该社区未收录；不等于别处没有）
 *   3. 候选按 repo 去重后做正文比对：
 *      a. picked 且 score >= CONTENT_MATCH_MIN → found
 *      b. 全部取不到正文 → unreachable
 *      c. 本地正文过短 → too-short
 *      d. 读到了但都不够像 → no-match（拿到证据后的否定）
 *
 * @param {{name:string, md?:string}} entry
 * @param {{fetchImpl?:Function, token?:string|null, cache?:object, ttlMs?:number, force?:boolean}} [opts]
 * @returns {Promise<object>}
 */
export async function resolveFromSkillsSh(entry, opts = {}) {
  const name = String(entry?.name || '').trim()
  const none = { repo: null, path: null, url: null, candidates: [], evidence: [] }
  if (!name) {
    return { verdict: 'unknown', reason: '没有名字，无法检索', ...none }
  }

  const search = await skillsShSearch(name, opts)
  if (!search.ok) {
    return {
      verdict: 'unknown',
      reason: `skills.sh 检索失败：${search.error}（没查成，不是没查到）`,
      ...none,
    }
  }
  if (!search.items.length) {
    return {
      verdict: 'none',
      reason: `skills.sh 按名字「${name}」没有任何结果（该社区未收录；不代表别处没有）`,
      ...none,
    }
  }

  // `source` 字段**不保证是 GitHub owner/repo**：实测 `skill-creator` 的 97 条里
  // 混着 `modelscope.cn`、`smithery.ai` 这种注册表域名，它们是 skills.sh 索引的
  // 别的市场，不是仓库坐标。拼成 raw.githubusercontent.com/modelscope.cn/... 永远
  // 404，只会白占探测名额（8 个名额里被吃掉 2 个）。所以按 owner/repo 形状过滤。
  const GITHUB_COORD = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/
  const nonRepo = [...new Set(search.items.map((x) => x.source))].filter((s) => !GITHUB_COORD.test(s))
  // repo 级去重：同一个 owner/repo 下即便有多条同名 skill（不同子目录），
  // 正文比对也会把它们区分开；这里只保证每个 repo 至少给出一个候选路径。
  const repos = [...new Set(search.items.map((x) => x.source))].filter((s) => GITHUB_COORD.test(s))
  if (!repos.length) {
    return {
      verdict: 'none',
      reason:
        `skills.sh 有 ${search.items.length} 条结果，但没有一条是 GitHub owner/repo 坐标`
        + `（其它注册表来源：${nonRepo.slice(0, 4).join('、') || '无'}）—— 拿不到可比对的上游仓库`,
      repo: null, path: null, url: null, candidates: [], evidence: [],
    }
  }
  // 排序依据只有两个，都可解释：
  //   1. skillId 与本地名字完全相等的 repo 优先（名字对上的概率更高）；
  //   2. 其余按 skills.sh 报告的 installs 降序（流行度只是探测顺序，不是身份证据
  //      —— `skill-creator` 实测 installs 最高的 anthropics/skills 并非本地那一份）。
  const exactRepos = new Set(search.exact.map((x) => x.source))
  const installsOf = (repo) => search.items.filter((x) => x.source === repo).reduce((m, x) => Math.max(m, x.installs), 0)
  const orderedRepos = [
    ...repos.filter((r) => exactRepos.has(r)).sort((a, b) => installsOf(b) - installsOf(a)),
    ...repos.filter((r) => !exactRepos.has(r)).sort((a, b) => installsOf(b) - installsOf(a)),
  ]

  const candidates = candidateList(orderedRepos, name)
  // 上限：默认探 8 个**不同仓库**的主路径。一次 8 个请求、每个 15s 超时，
  // 最坏情况仍在可接受范围；而 3 个在 97 仓库的检索里等于没比。
  const picked = await pickByContent(candidates, entry?.md, { ...opts, maxFetch: opts.maxFetch || 8 })
  const cands = candidates.map((c) => ({ repo: c.repo, path: c.path, url: c.url }))

  if (picked.verdict === 'picked') {
    const installs = search.items.filter((x) => x.source === picked.repo).reduce((m, x) => Math.max(m, x.installs), 0)
    // `unread` = 排进探测队列但没读到正文的候选数。**必须报出来**：
    // 实测同一个 skill 连跑三次，胜出者分别是 json-render(0.882)、
    // anthropics/skills(0.73)、apollographql/skills(0.633) —— 差别全部来自
    // 「这一轮谁恰好被读到」，而不是谁真的更像。把 unread 摊开，用户才知道
    // 这个结论的确定性有多高；不报就等于把抽签结果说成身份认定。
    const unread = picked.unreachable || 0
    const bits = [
      `skills.sh 检索到 ${repos.length} 个候选仓库，读到 ${picked.evidence.length} 个正文，其中 ${picked.repo} 最像本地`,
      `（${picked.score} >= 门限 ${CONTENT_MATCH_MIN}${installs ? `，该仓库在 skills.sh 上有 ${installs} 次安装` : ''}`,
      `${picked.tied > 1 ? `，${picked.tied} 个候选同分（镜像）` : ''}）`,
    ]
    if (unread > 0) {
      bits.push(
        `；另有 ${unread} 个候选取不到正文（本机对 raw.githubusercontent.com 有间歇性连接重置）`
        + `—— 未被读到的候选里仍可能有真上游，这一条是「已读到的候选中最像」，不是排他结论`,
      )
    }
    return {
      verdict: 'found',
      reason: bits.join(''),
      repo: picked.repo,
      path: picked.path,
      url: picked.url,
      score: picked.score,
      // `similarity` 与 `score` 同值：find-source 的消费方（面板 / record-source）
      // 用 similarity 命名，而这里的历史字段叫 score。两个都交出去，
      // 免得下游各写一套兼容判断。
      similarity: picked.score,
      // 完整排名（不只是胜者），供 UI 展开查看；unread 一并交出，
      // 让「确定性」变成可读数字而不是一句形容词。
      ranking: picked.evidence,
      unread,
      attempted: picked.attempted,
      candidates: cands,
      evidence: picked.evidence,
    }
  }
  if (picked.verdict === 'unreachable') {
    return {
      verdict: 'unknown',
      reason:
        `skills.sh 检索到 ${repos.length} 个候选仓库，但正文全部取不到`
        + `（${picked.unreachable}/${picked.attempted} 失败，可能是布局不同或网络被重置）—— 没读到，不能断言`,
      ...none,
      candidates: cands,
    }
  }
  if (picked.verdict === 'too-short') {
    return {
      verdict: 'unknown',
      reason: `skills.sh 检索到 ${repos.length} 个候选仓库，但本地 SKILL.md 过短（< 80 字），无法做正文比对`,
      ...none,
      candidates: cands,
    }
  }
  return {
    verdict: 'no-match',
    reason:
      `skills.sh 检索到 ${repos.length} 个候选仓库，读到的正文都不够像`
      + `（最高 ${picked.best} < 门限 ${CONTENT_MATCH_MIN}）—— 同名但不是同一份 skill`,
    ...none,
    candidates: cands,
    evidence: picked.evidence,
  }
}
