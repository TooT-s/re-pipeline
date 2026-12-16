/**
 * 门禁：skill 来源反查的「内容比对档」（skill-source.js 第 3.5 档）。
 *
 * 判据必须**阳性与阴性同场**：
 *   - 阳性：真上游（内容高度相似）必须被选中
 *   - 阳性：内容相同的**镜像仓库**也必须能给出一个确定答案（它们是同一个
 *           skill 的多份副本，选哪个都正确）—— 这条曾经被我写错过，见下
 *   - 阴性：注册表索引桩、全无关内容、取不到内容、本地过短，都必须不给结论
 *
 * ## 一条被实测推翻的判据（写进注释，防止再犯）
 *
 * 初版要求「最高分必须比次高分高 0.15」才算命中。真实数据立刻打脸：
 * `android-emulator-qa` 两个候选分数完全相同（0.717 vs 0.717，同一 skill
 * 的两个镜像仓库）被判 ambiguous；`skill-creator` 0.917 vs 0.882（同一
 * skill 的两个版本副本）也被判 ambiguous。**镜像不是分不出来，是同一个
 * 答案有两个地址。** 现在只在分数相差 < CONTENT_TIE_EPSILON 时做确定性
 * tie-break（路径浅 → repo 字典序），保证可复现。
 *
 * 跑法：node tmp/gate_skill_source.mjs
 */

import { readFileSync, existsSync } from 'node:fs'

const {
  similarity, normalizeSkillBody, pickByContent, fetchCandidateBody, resolveSkillSource,
  CONTENT_MATCH_MIN, CONTENT_TIE_EPSILON,
} = await import('../plugins/dsh-auto-update/lib/skill-source.js')

let pass = 0
let fail = 0
const failures = []

/**
 * 断言。
 * @param {string} name - 用例名。
 * @param {boolean} cond - 是否成立。
 * @param {string} [detail] - 失败时补充。
 */
function ok(name, cond, detail) {
  if (cond) {
    pass += 1
    return
  }
  fail += 1
  failures.push(detail ? `${name} :: ${detail}` : name)
}

/**
 * 造一份「可控相似度」的 stub，让 fetchImpl 按 URL 返回不同内容。
 * 传 null 表示这个 URL 抛传输异常（模拟本机的间歇性连接重置）。
 * @param {Record<string,string|null>} byUrl - key 用于匹配 URL 子串。
 */
function fakeFetch(byUrl) {
  return async (url) => {
    for (const [key, body] of Object.entries(byUrl)) {
      if (String(url).includes(key)) {
        if (body === null) throw new Error('connection reset')
        return {
          ok: true,
          status: 200,
          arrayBuffer: async () => Buffer.from(body, 'utf8'),
        }
      }
    }
    return { ok: false, status: 404, arrayBuffer: async () => Buffer.alloc(0) }
  }
}

/* ── 1. 常量与归一化 ─────────────────────────────────────────── */

ok('常量 CONTENT_MATCH_MIN 是有限数', Number.isFinite(CONTENT_MATCH_MIN), String(CONTENT_MATCH_MIN))
ok('常量 CONTENT_TIE_EPSILON 是有限数', Number.isFinite(CONTENT_TIE_EPSILON), String(CONTENT_TIE_EPSILON))
ok('门限在 (0,1] 之间', CONTENT_MATCH_MIN > 0 && CONTENT_MATCH_MIN <= 1, String(CONTENT_MATCH_MIN))
ok('tie epsilon 在 (0,0.5) 之间', CONTENT_TIE_EPSILON > 0 && CONTENT_TIE_EPSILON < 0.5, String(CONTENT_TIE_EPSILON))

const crlf = '# T\r\n\r\nbody   \r\n\r\n\r\n\r\nmore\r\n'
ok('归一化去掉 CRLF 差异', normalizeSkillBody(crlf) === '# T\n\nbody\n\nmore', JSON.stringify(normalizeSkillBody(crlf)))
ok('归一化去掉 BOM', normalizeSkillBody('\uFEFFabc') === 'abc')
ok('归一化幂等', normalizeSkillBody(normalizeSkillBody(crlf)) === normalizeSkillBody(crlf))

/* ── 2. similarity 的基本性质 ───────────────────────────────── */

const A = '# Skill\n\nThis skill audits Android APKs for hardcoded secrets.\n\n## Steps\n1. decompile\n2. grep\n3. report\n'
ok('相同文本 -> 1', similarity(A, A) === 1)
ok('空串 -> 0', similarity('', A) === 0)
ok('两侧空 -> 0', similarity('', '') === 0)
ok('对称性', similarity(A, A + 'extra text here') === similarity(A + 'extra text here', A))

// 漂移：上游改几处措辞，分数必须仍然高（否则门限会误杀真上游）
const drifted = A.replace('audits', 'scans').replace('grep', 'search').replace('## Steps', '## Procedure')
ok('轻微漂移仍 >= 0.75', similarity(A, drifted) >= 0.75, String(similarity(A, drifted)))

// 无关：分数必须低（否则门限形同虚设）
const unrelated = 'kubernetes cluster autoscaling configuration for production workloads\n' +
  'apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\n'
ok('无关文本 <= 0.20', similarity(A, unrelated) <= 0.20, String(similarity(A, unrelated)))

// 中文：按码元切二元组也必须工作
const cn = '中文技能说明：用于逆向工程分析安卓应用的加固与脱壳流程。'
ok('中文相同 -> 1', similarity(cn, cn) === 1)
ok('中文无关 <= 0.20', similarity(cn, 'weather forecast for tomorrow in shanghai') <= 0.20)

/* ── 3. pickByContent：阳性对照 ─────────────────────────────── */

const localBody = A
const realPick = await pickByContent(
  [
    { repo: 'registry/stub', path: 'skills/x/SKILL.md', url: 'u1' },
    { repo: 'owner/real', path: 'skills/x/SKILL.md', url: 'u2' },
  ],
  localBody,
  { fetchImpl: fakeFetch({ 'registry/stub': 'x', 'owner/real': drifted }) },
)
ok('阳性：选中真上游', realPick?.repo === 'owner/real', JSON.stringify(realPick))
ok('阳性：verdict 为 picked', realPick?.verdict === 'picked')
ok('阳性：evidence 有两条', Array.isArray(realPick?.evidence) && realPick.evidence.length === 2)
ok('阳性：第一名分数 > 门限', (realPick?.evidence?.[0]?.score ?? 0) >= CONTENT_MATCH_MIN)
ok('阳性：tied 为 1（没有同分）', realPick?.tied === 1, String(realPick?.tied))

// 3b. 单候选且分数高 -> 必须命中（不能因为「没有第二名」就放弃）
const single = await pickByContent(
  [{ repo: 'g/only', path: 'skills/x/SKILL.md', url: 'u1' }],
  localBody,
  { fetchImpl: fakeFetch({ 'g/only': drifted }) },
)
ok('阳性：单候选高相似必须命中', single?.repo === 'g/only' && single?.verdict === 'picked', JSON.stringify(single))

/* ── 4. 镜像仓库：必须给出确定答案（这条曾判错）───────────────── */

const mirrors = await pickByContent(
  [
    { repo: 'a/one', path: 'skills/x/SKILL.md', url: 'u1' },
    { repo: 'b/two', path: 'skills/x/SKILL.md', url: 'u2' },
  ],
  localBody,
  { fetchImpl: fakeFetch({ 'a/one': drifted, 'b/two': drifted }) },
)
ok('镜像：必须给确定答案', mirrors?.verdict === 'picked', JSON.stringify(mirrors))
ok('镜像：tied 记录到 2 个同分', mirrors?.tied === 2, String(mirrors?.tied))
ok('镜像：tie-break 取 repo 字典序前者', mirrors?.repo === 'a/one', String(mirrors?.repo))

// tie-break 的第二键：路径更浅者优先（正本布局优于嵌套镜像）
const depthTie = await pickByContent(
  [
    { repo: 'z/deep', path: 'plugins/mirror/skills/x/SKILL.md', url: 'u1' },
    { repo: 'a/shallow', path: 'skills/x/SKILL.md', url: 'u2' },
  ],
  localBody,
  { fetchImpl: fakeFetch({ 'z/deep': drifted, 'a/shallow': drifted }) },
)
ok('镜像：同分时路径浅者优先（不是按 repo 字典序先）', depthTie?.repo === 'a/shallow', String(depthTie?.repo))

// tie-break 的关键用例：让**路径深浅与 repo 字典序相反**。
// 若 depth 键被删成常量，排序会落到第三键 repo 字典序，选中 a/deep —— 与
// 本用例的期望相反，门禁必须变红。（上一版用例两键同向，故杀不掉这个变异。）
const crossedTie = await pickByContent(
  [
    { repo: 'a/deep', path: 'plugins/mirror/skills/x/SKILL.md', url: 'u1' },
    { repo: 'z/shallow', path: 'skills/x/SKILL.md', url: 'u2' },
  ],
  localBody,
  { fetchImpl: fakeFetch({ 'a/deep': drifted, 'z/shallow': drifted }) },
)
ok('镜像：深浅与字典序相反时，路径浅者仍胜（验证第二键真的在起作用）',
  crossedTie?.repo === 'z/shallow', `取了 ${crossedTie?.repo}，期望 z/shallow`)

// 可复现性：同样输入跑两次给出同一个候选
const again = await pickByContent(
  [
    { repo: 'a/one', path: 'skills/x/SKILL.md', url: 'u1' },
    { repo: 'b/two', path: 'skills/x/SKILL.md', url: 'u2' },
  ],
  localBody,
  { fetchImpl: fakeFetch({ 'a/one': drifted, 'b/two': drifted }) },
)
ok('镜像：结果可复现', again?.repo === mirrors?.repo, `${again?.repo} vs ${mirrors?.repo}`)

// 4b. 部分取不到不得否决：一个能读到且足够像，另一个 404/重置 -> 必须 picked。
//     这条咬的是「把 unreachable 混进分母就判失败」这类退化。
const partialFail = await pickByContent(
  [
    { repo: 'ok/good', path: 'skills/x/SKILL.md', url: 'u1' },
    { repo: 'dead/mirror', path: 'skills/x/SKILL.md', url: 'u2' },
  ],
  localBody,
  { fetchImpl: fakeFetch({ 'ok/good': drifted, 'dead/mirror': null }) },
)
ok('部分取不到：仍必须 picked（少数失败不得否决）',
  partialFail?.verdict === 'picked' && partialFail?.repo === 'ok/good', JSON.stringify(partialFail))
ok('部分取不到：unreachable 计数为 1', partialFail?.unreachable === 1, String(partialFail?.unreachable))
ok('部分取不到：attempted 计数为 2', partialFail?.attempted === 2, String(partialFail?.attempted))


/* ── 4d. 双通道取正文（raw → api-contents 兜底）─────────────── */

// 记每次请求的 URL，用来断言「走了哪条通道」。
function recordingFetch(routes) {
  const seen = []
  const impl = async (url) => {
    seen.push(String(url))
    for (const [key, res] of Object.entries(routes)) {
      if (String(url).includes(key)) {
        if (res === null) throw new Error('ECONNRESET')
        return { ok: res.code === 200, status: res.code, arrayBuffer: async () => Buffer.from(res.body ?? '', 'utf8') }
      }
    }
    return { ok: false, status: 404, arrayBuffer: async () => Buffer.alloc(0) }
  }
  impl.seen = seen
  return impl
}

const cand = { repo: 'o/r', path: 'skills/x/SKILL.md', url: 'u' }

// 4d-1. raw 成功 -> 只用 raw，不得浪费 API 配额
{
  const f = recordingFetch({ 'raw.githubusercontent.com': { code: 200, body: A } })
  const body = await fetchCandidateBody(cand, { token: 'tk', fetchImpl: f })
  ok('双通道：raw 成功则正文到手', body === A, String(body).slice(0, 40))
  ok('双通道：raw 成功时不得再打 API（省配额）',
    !f.seen.some((u) => u.includes('api.github.com')), f.seen.join(' | '))
}

// 4d-2. raw 被 ECONNRESET、有 token -> 必须落到 api-contents 并成功
{
  const f = recordingFetch({
    'raw.githubusercontent.com': null,
    'api.github.com': { code: 200, body: A },
  })
  const body = await fetchCandidateBody(cand, { token: 'tk', fetchImpl: f })
  ok('双通道：raw 被重置时 api-contents 兜底成功', body === A, String(body).slice(0, 40))
  ok('双通道：确实打了 api-contents',
    f.seen.some((u) => u.includes('api.github.com')),
    f.seen.join(' | '))
  ok('双通道：api-contents 用 contents 端点而非 raw.githubusercontent',
    f.seen.some((u) => u.includes('/contents/') && u.includes('ref=HEAD')),
    f.seen.join(' | '))
}

// 4d-3. raw 404 是确定事实 -> 立刻 null，不得再浪费 API 配额
{
  const f = recordingFetch({ 'raw.githubusercontent.com': { code: 404, body: '' } })
  const body = await fetchCandidateBody(cand, { token: 'tk', fetchImpl: f })
  ok('双通道：raw 404 必须返回 null', body === null, String(body))
  ok('双通道：raw 404 时不再打 API（404 是确定事实）',
    !f.seen.some((u) => u.includes('api.github.com')), f.seen.join(' | '))
}

// 4d-4. raw 失败且无 token -> 直接 null，不能拿匿名配额去撞墙
{
  const f = recordingFetch({
    'raw.githubusercontent.com': null,
    'api.github.com': { code: 200, body: A },
  })
  const body = await fetchCandidateBody(cand, { token: null, fetchImpl: f })
  ok('双通道：无 token 时不得打 API（匿名配额更易撞墙）', body === null, String(body))
  ok('双通道：无 token 时确实没打 API',
    !f.seen.some((u) => u.includes('api.github.com')), f.seen.join(' | '))
}

// 4d-5. 两条通道都失败 -> null（诚实的不确定，不是「不像」）
{
  const f = recordingFetch({ 'raw.githubusercontent.com': null, 'api.github.com': null })
  const body = await fetchCandidateBody(cand, { token: 'tk', fetchImpl: f })
  ok('双通道：两条都断必须 null', body === null, String(body))
  ok('双通道：两条通道都试过',
    f.seen.some((u) => u.includes('raw.githubusercontent')) && f.seen.some((u) => u.includes('api.github.com')),
    f.seen.join(' | '))
}

// 4d-6. 缺 repo 或 path -> null，不发任何请求
{
  const f = recordingFetch({})
  ok('双通道：缺 repo 直接 null', (await fetchCandidateBody({ path: 'skills/x/SKILL.md' }, { fetchImpl: f })) === null)
  ok('双通道：缺 path 直接 null', (await fetchCandidateBody({ repo: 'o/r' }, { fetchImpl: f })) === null)
  ok('双通道：参数不全时零请求', f.seen.length === 0, String(f.seen.length))
}

/* ── 4e. 「索引里有、实际 404」的死者不得被钉成来源 ───────────── */

/**
 * 构造 code search 响应 + 按 URL 分流的 fetch。
 * @param {Array<{repo:string,path:string}>} items - code search 返回的命中。
 * @param {Record<string,number>} [codes] - raw/API 路径 -> HTTP 码（默认 200）。
 */
function searchFetch(items, codes = {}) {
  const seen = []
  const impl = async (url) => {
    const u = String(url)
    seen.push(u)
    if (u.includes('api.github.com/search/code')) {
      return {
        ok: true, status: 200,
        json: async () => ({
          total_count: items.length,
          items: items.map((it) => ({ repository: { full_name: it.repo }, path: it.path })),
        }),
        arrayBuffer: async () => Buffer.alloc(0),
      }
    }
    // 内容取正文的请求：按 path 关键词查码，默认 200 + 本地同款正文
    const code = Object.entries(codes).find(([k]) => u.includes(k))?.[1] ?? 200
    return {
      ok: code === 200, status: code,
      json: async () => ({}),
      arrayBuffer: async () => Buffer.from(code === 200 ? A : '', 'utf8'),
    }
  }
  impl.seen = seen
  return impl
}

// 4e-1. 唯一命中但 404 -> unknown，绝不是 found（`architecture-analysis` 的真事）
{
  const f = searchFetch(
    [{ repo: 'majiayu000/claude-skill-registry', path: 'skills/architecture-analysis/SKILL.md' }],
    { 'architecture-analysis': 404 },
  )
  const r = await resolveSkillSource(
    { name: 'architecture-analysis', md: A }, { token: 'tk', fetchImpl: f },
  )
  ok('死者：唯一命中但 404 必须 unknown', r.verdict === 'unknown', `${r.verdict} / ${r.repo}`)
  ok('死者：不得把死链仓库写进 repo', r.repo === null, String(r.repo))
  ok('死者：reason 要点明「索引说有、实际没有」',
    /取不到内容|404/.test(String(r.reason)), String(r.reason).slice(0, 80))
}

// 4e-2. 唯一命中且可取 -> found（阳性对照，证明上面那条不是因为「全都不给」）
{
  const f = searchFetch([{ repo: 'o/real', path: 'skills/x/SKILL.md' }])
  const r = await resolveSkillSource({ name: 'x', md: A }, { token: 'tk', fetchImpl: f })
  ok('阳性：唯一命中且可取必须 found', r.verdict === 'found' && r.repo === 'o/real', `${r.verdict} / ${r.repo}`)
}

// 4e-3. exact 恰一条但 404 -> unknown
{
  const f = searchFetch(
    [
      { repo: 'p/dead', path: 'skills/foo-bar/SKILL.md' },
      { repo: 'q/noise', path: 'skills/other/SKILL.md' },
    ],
    { 'p/dead': 404 },
  )
  const r = await resolveSkillSource({ name: 'foo-bar', md: A }, { token: 'tk', fetchImpl: f })
  ok('死者：exact 唯一但 404 必须 unknown', r.verdict === 'unknown', `${r.verdict} / ${r.repo}`)
}

/* ── 4f. 限流不得伪装成「没搜到」──────────────────────────── */

/**
 * 让 code search 直接返回指定 HTTP 码的 fetch。
 * @param {number} code - 搜索端点的状态码。
 */
function searchStatusFetch(code) {
  return async (url) => {
    const u = String(url)
    if (u.includes('search/code')) {
      return {
        ok: code === 200, status: code,
        json: async () => ({ total_count: 0, items: [] }),
        arrayBuffer: async () => Buffer.alloc(0),
      }
    }
    return { ok: false, status: 404, json: async () => ({}), arrayBuffer: async () => Buffer.alloc(0) }
  }
}

// 正文里**故意**引用一个仓库：限流时若代码继续走第 4 档，reason 会变成
// 「GitHub 也没搜到；正文引用了 1 个仓库」—— 那正是被判据污染的句子。
const mdWithRef = A + '\n\nSee also https://github.com/some/tool for details.\n'

// 4f-1. 403 限流 -> reason 必须说「查询失败 / 没查成」，不得说「没搜到」
{
  const r = await resolveSkillSource({ name: 'x', md: mdWithRef }, { token: 'tk', fetchImpl: searchStatusFetch(403) })
  ok('限流：verdict 仍是 unknown（诚实的不确定）', r.verdict === 'unknown', r.verdict)
  ok('限流：reason 必须点明查询失败', /查询失败|限流/.test(String(r.reason)), String(r.reason).slice(0, 90))
  ok('限流：reason 不得声称「没搜到」', !/也没搜到|没有同名的 SKILL\.md/.test(String(r.reason)), String(r.reason).slice(0, 90))
}

// 4f-2. 阳性对照：搜索真的返回 0 条时，才可以说「没搜到」
{
  const r = await resolveSkillSource({ name: 'x', md: mdWithRef }, { token: 'tk', fetchImpl: searchStatusFetch(200) })
  ok('阳性：搜索真的 0 条时才报「没有同名的 SKILL.md」',
    /没有同名的 SKILL\.md/.test(String(r.reason)), String(r.reason).slice(0, 90))
  ok('阴性对照成立：这与限流分支的措辞必须不同',
    !/查询失败|限流/.test(String(r.reason)), String(r.reason).slice(0, 90))
}

/* ── 5. 阴性对照（必须不给结论）────────────────────────────── */

// 5a. 所有候选都无关 -> null
const noneMatch = await pickByContent(
  [
    { repo: 'c/x', path: 'skills/x/SKILL.md', url: 'u1' },
    { repo: 'd/y', path: 'skills/x/SKILL.md', url: 'u2' },
  ],
  localBody,
  { fetchImpl: fakeFetch({ 'c/x': unrelated, 'd/y': unrelated }) },
)
ok('阴性：全无关必须 no-match', noneMatch?.verdict === 'no-match', JSON.stringify(noneMatch))

// 5b. 全部取不到（404/异常）-> null，不能凭空给结论
const allFail = await pickByContent(
  [{ repo: 'e/z', path: 'skills/x/SKILL.md', url: 'u1' }],
  localBody,
  { fetchImpl: fakeFetch({ 'e/z': null }) },
)
ok('阴性：取不到内容必须 unreachable（不是 no-match）', allFail?.verdict === 'unreachable', JSON.stringify(allFail))

// 5c. 本地正文太短 -> 不给结论。刻意让候选与本地**逐字相同**：
//     短路在场时返回 null，短路被删掉就会命中（相似度 1），门禁必然变红。
const tooShort = await pickByContent(
  [{ repo: 'f/w', path: 'skills/x/SKILL.md', url: 'u1' }],
  'short',
  { fetchImpl: fakeFetch({ 'f/w': 'short' }) },
)
ok('阴性：本地过短即使内容完全相同也必须 too-short', tooShort?.verdict === 'too-short', JSON.stringify(tooShort))

// 4c. unreachable 与 no-match 必须真的不同：同样「没有结论」，
//     一个是没有证据（unknown），一个是有证据的否定（no-match）。
//     上一版这里写成比两个常量字符串，是个假绿，已删。
ok('取不到 != 不像：两次真实调用的 verdict 必须不同',
  allFail?.verdict !== noneMatch?.verdict,
  `${allFail?.verdict} vs ${noneMatch?.verdict}`)


/* ── 6. 真实数据（本机实际案例）────────────────────────────── */

const home = process.env.USERPROFILE || process.env.HOME || ''
const realSkill = `${home}/.claude/skills/apk-redteam-pipeline/SKILL.md`
if (existsSync(realSkill)) {
  const realLocal = readFileSync(realSkill, 'utf8')
  ok('真实：本地 SKILL.md 可读且 > 10KB', realLocal.length > 10_000, String(realLocal.length))

  // 「取不到」有两种，判据必须分开，否则把它们并成一个 unknown 会让下游
  // 对一件已成事实的事反复重试：
  //   · 全 404  -> `all-gone`：路径不存在是**事实**（2026-12-12 真机四个猜测路径
  //     全 404，当时被写成 unreachable，于是第 3 档 code search 根本没跑）
  //   · 网络抛错 -> `unreachable`：一个字都没读到，是**未知**
  // 两者都不能是 picked（不能仅凭「没读到」就断言它是来源）。
  const realGone = await pickByContent(
    [{ repo: 'majiayu000/claude-skill-registry', path: 'skills/security/apk-redteam-pipeline/SKILL.md', url: 'u2' }],
    realLocal,
    { fetchImpl: fakeFetch({}) },
  )
  ok('真实：全 404 是事实（all-gone）而不是未知（unreachable）',
    realGone?.verdict === 'all-gone', JSON.stringify(realGone))
  ok('真实：全 404 时不得判成 picked', realGone?.verdict !== 'picked', String(realGone?.verdict))

  // 阳性对照：同一条候选，让 fetch **抛错**（连接被重置）而不是 404 ——
  // 现在必须变成 unreachable。证明上面那条不是因为「什么都报 all-gone」。
  const realNet = await pickByContent(
    [{ repo: 'majiayu000/claude-skill-registry', path: 'skills/security/apk-redteam-pipeline/SKILL.md', url: 'u2' }],
    realLocal,
    { fetchImpl: fakeFetch({ 'majiayu000/claude-skill-registry': null }) },
  )
  ok('真实：网络抛错时不下结论（unreachable 而非 no-match）',
    realNet?.verdict === 'unreachable', JSON.stringify(realNet))
} else {
  console.log('  SKIP  真实数据：本机无 ~/.claude/skills/apk-redteam-pipeline/SKILL.md')
}

/* ── 7. 汇总 ────────────────────────────────────────────────── */

console.log('\n' + '='.repeat(62))
console.log(`SKILL-SOURCE ${fail === 0 ? 'PASS' : 'FAIL'}   pass=${pass} fail=${fail}`)
if (fail > 0) {
  console.log('\n失败项:')
  for (const f of failures) console.log('  - ' + f)
}
console.log('='.repeat(62))
process.exit(fail === 0 ? 0 : 1)
