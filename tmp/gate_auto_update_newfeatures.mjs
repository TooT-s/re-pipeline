/**
 * `tmp/gate_auto_update_newfeatures.mjs` —— 2026-12-14 三项新功能的离线判据。
 *
 * ## 这个文件在证明什么
 *
 * 用户这一轮要的三件事，每件都有一条「最容易被写成恒真断言」的判据：
 *
 *   1. **描述与分类** —— 分类器是纯数据表 + 纯函数，但它的结果要先经过
 *      `judge()`、再经过 `lib/actions.js` 的行投影，才到得了面板。
 *      只断言「categorize() 返回 hunt」会漏掉投影把字段丢掉那一层
 *      （本轮真机缺陷就是这么发生的：探针 `tmp/probe_proj.mjs` 实测
 *      五个字段全是 undefined，而两边源码各自看起来都「有」）。
 *   2. **批量选取** —— `namesOf` / `runEach` 的形状决定了面板能不能说清
 *      「哪几条成功、哪几条失败」。判据必须覆盖「一条失败不许拖垮其它条」
 *      和「空批次必须拒绝」这两头。
 *   3. **面板可见性** —— 复选框、分类行、批量栏、描述行如果不在渲染树里，
 *      后端再对用户也看不见。这一层只能静态断言，但每条都写明它防的是
 *      哪个具体回归。
 *
 * ## 跑法
 *
 *     node tmp/gate_auto_update_newfeatures.mjs          # 全跑
 *     node tmp/gate_auto_update_newfeatures.mjs -v       # 逐条打印
 *
 * 退出码: 0 全 PASS；1 有 FAIL。
 */

import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = join(HERE, '..')
const PLUGIN = join(ROOT, 'plugins', 'dsh-auto-update')

const PASS = []
const FAIL = []
const VERBOSE = process.argv.includes('-v') || process.argv.includes('--verbose')

function ok(name, cond, detail = '') {
  if (cond) {
    PASS.push(name)
    if (VERBOSE) console.log('PASS  ' + name)
  } else {
    FAIL.push([name, detail])
    console.log('FAIL  ' + name + '  ' + detail)
  }
}

function eq(name, got, want) {
  ok(name, got === want, `got=${JSON.stringify(got)} want=${JSON.stringify(want)}`)
}

function section(title) {
  if (VERBOSE) console.log('\n-- ' + title)
}

const C = await import(pathToFileURL(join(PLUGIN, 'lib', 'categorize.js')).href)
const BR = await import(pathToFileURL(join(PLUGIN, 'lib', 'bridge.js')).href)
const INV = await import(pathToFileURL(join(PLUGIN, 'lib', 'inventory.js')).href)
const { createActions } = await import(pathToFileURL(join(PLUGIN, 'lib', 'actions.js')).href)

// ══════════════════════════════════════════════════════════════════════
// 1. 分类器：顺序即优先级，前缀硬于正则
// ══════════════════════════════════════════════════════════════════════

section('分类器')

{
  // 前缀规则（名字自己声明的意图）必须判成 prefix，且压过描述里的关键词。
  // 这条是 `hunt-llm-ai` 的真实形态：描述里满是 AI/LLM，但它是攻击面手册。
  const hunt = C.categorize({ kind: 'skill', name: 'hunt-sqli', description: 'SQL injection testing' })
  eq('分类: hunt- 前缀 → hunt', hunt.id, 'hunt')
  eq('分类: 前缀命中标 by=prefix', hunt.by, 'prefix')
  const llm = C.categorize({
    kind: 'skill', name: 'hunt-llm-ai',
    description: 'LLM prompt injection and agentic AI security',
  })
  eq('分类: 前缀压过描述里的 AI 关键词', llm.id, 'hunt')

  const off = C.categorize({ kind: 'skill', name: 'offensive-wifi', description: 'Wi-Fi recon' })
  eq('分类: offensive- 前缀 → offensive', off.id, 'offensive')

  // 正则规则：名字完全不含关键词，只靠描述命中。
  const cad = C.categorize({
    kind: 'skill', name: 'cad',
    description: 'Designs and edits 3D CAD parts as build123d Python',
  })
  eq('分类: 描述命中正则 → cad', cad.id, 'cad')
  eq('分类: 正则命中标 by=regex', cad.by, 'regex')

  // 阴性对照：两条规则都不沾 → 兜底，且必须明说「没覆盖」而不是硬塞一类。
  const none = C.categorize({ kind: 'skill', name: 'zzz-unmatched-zzz', description: 'nothing relevant here' })
  eq('分类(阴性): 都不命中 → other', none.id, C.FALLBACK_ID)
  eq('分类(阴性): 兜底标 by=fallback', none.by, 'fallback')
  eq('分类(阴性): 兜底的 why 说明没覆盖', none.why, '没有规则覆盖这个名字与描述')

  // ── 真机缺陷回归：args 里的路径词绝不进匹配文本 ────────────────────────
  //
  // 2026-12-14 实测：`antidebug-breaker` 的 args 形如
  // `.../AntiDebug_Breaker/mcp/src/index.js`，`index.js` 让「检索/索引」
  // 规则命中。路径里出现某个词，只说明文件放在了那儿，不说明它干什么。
  //
  // 注意这条用例必须用**中性名字**：`antidebug-breaker` 自己就含 antidebug，
  // 会先命中 re-tooling，于是无论 args 是否入参结果都一样 —— 拿它做用例
  // 是个**不可能失败**的断言（变异自检会当场揭穿）。
  const poisoned = C.categorize({
    kind: 'mcp',
    name: 'zzz-neutral-svc',
    description: 'nothing relevant here',
    command: 'node',
    args: ['C:/x/mcp/src/index.js'],
  })
  eq('分类: args 里的路径词不进匹配文本', poisoned.id, C.FALLBACK_ID)
  eq('分类: 因此仍标 by=fallback', poisoned.by, 'fallback')

  // kind 分流：同一个名字在两类规则下可以落到不同分类（规则表不同）。
  const asMcp = C.categorize({ kind: 'mcp', name: 'xerj', description: 'code search index' })
  eq('分类: kind=mcp 走 MCP_RULES', asMcp.id, 'search')
  const asPlugin = C.categorize({ kind: 'plugin', name: '@deepseek-ai/dsh-auto-update' })
  eq('分类: kind=plugin 官方包 → dsh-official', asPlugin.id, 'dsh-official')
  const tp = C.categorize({ kind: 'plugin', name: 'semble-plugin' })
  eq('分类: kind=plugin 非官方包 → third-party', tp.id, 'third-party')

  // 缺字段不许抛：kind/name/description 都可缺（插件没有 description）。
  let threw = null
  try { C.categorize({}) } catch (e) { threw = e }
  ok('分类(阴性): 空行不抛异常', threw === null, String(threw && threw.message))

  // labels / why 表必须自洽：每条规则的 id 都能查到中文名与解释。
  const labels = C.categoryLabels()
  const allRules = [...C.SKILL_RULES, ...C.MCP_RULES, ...C.PLUGIN_RULES]
  const noLabel = allRules.filter((r) => !labels[r.id]).map((r) => r.id)
  ok('分类: 每条规则都有中文名', noLabel.length === 0, JSON.stringify(noLabel))
  ok('分类: 兜底分类也有中文名', labels[C.FALLBACK_ID] === C.FALLBACK_LABEL)

  // categoryWhy 要能读回规则自己的解释（面板把它挂在角标的 title 上，
  // 用户才可能反驳一次错误分类）。
  const whyKinds = { skill: C.SKILL_RULES, mcp: C.MCP_RULES, plugin: C.PLUGIN_RULES }
  const badWhy = []
  for (const [kind, rules] of Object.entries(whyKinds)) {
    for (const r of rules) {
      const got = C.categoryWhy(kind, r.id)
      if (got !== r.why && !(r.id === C.FALLBACK_ID && got)) badWhy.push(`${kind}/${r.id}`)
    }
  }
  ok('分类: categoryWhy 能读回每条规则自己的解释', badWhy.length === 0, JSON.stringify(badWhy))
  ok('分类: 未知分类的 why 不编造', C.categoryWhy('skill', 'nope') === '没有规则覆盖这个名字与描述')
  ok('分类: 规则数 > 20（不是只剩两三条还能全绿）', allRules.length > 20, 'n=' + allRules.length)

  // 每条规则的 appliesTo 只能是三种 kind（写错一个字会让整类条目掉进兜底）。
  const badKind = allRules.filter((r) => !['skill', 'mcp', 'plugin'].includes(r.appliesTo)).map((r) => r.id)
  ok('分类: 规则的 appliesTo 都是合法 kind', badKind.length === 0, JSON.stringify(badKind))
}

// ══════════════════════════════════════════════════════════════════════
// 2. shortDescription：按字符压，不许把 emoji 劈成孤儿代理项
// ══════════════════════════════════════════════════════════════════════

section('shortDescription')

{
  eq('描述: 空串 → 空串', C.shortDescription(''), '')
  eq('描述: null → 空串', C.shortDescription(null), '')
  eq('描述: 只有空白 → 空串', C.shortDescription('   \n\t '), '')
  eq('描述: 取第一句', C.shortDescription('Short sentence. Second one.'), 'Short sentence.')
  eq('描述: 问号也是句边界', C.shortDescription('Q1? Q2! Q3.'), 'Q1?')
  eq('描述: 中文句号也是句边界', C.shortDescription('第一句。第二句。'), '第一句。')
  eq('描述: 内部换行压成空格',
    C.shortDescription('line one\nline two. tail'), 'line one line two.')

  // 超长中文：按字符截，尾部加省略号。
  const long = '中'.repeat(200)
  const d = C.shortDescription(long, 90)
  eq('描述: 超长按字符截断（90 + 省略号）', Array.from(d).length, 91)
  ok('描述: 截断后以省略号结尾', d.endsWith('…'))

  // ★ 真机缺陷回归（2026-12-14）：旧写法 `Array.from(base.slice(0, max))`
  // 让 slice 作用在**码元**上，emoji 被劈成孤儿代理项。判据不是
  // 「看起来对不对」——必须检查输出里没有未配对的代理项。
  const orphan = (s) => {
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i)
      if (c >= 0xd800 && c <= 0xdbff) {
        const n = s.charCodeAt(i + 1)
        if (!(n >= 0xdc00 && n <= 0xdfff)) return `high@${i}`
        i++
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        return `low@${i}`
      }
    }
    return null
  }
  const emoji = C.shortDescription('emoji😀😀😀'.repeat(30), 90)
  eq('描述: emoji 截断后无孤儿代理项', orphan(emoji), null)
  eq('描述: emoji 截断按字符算长度', Array.from(emoji).length, 91)
  ok('描述: emoji 截断保留完整码位', emoji.includes('😀'))

  // 边界：恰好等于 max 时不加省略号（避免「本来就短却被标成截断」）。
  const exact = '中'.repeat(90)
  eq('描述: 恰好 max 字不加省略号', C.shortDescription(exact, 90), exact)
  eq('描述: max+1 才截断', Array.from(C.shortDescription('中'.repeat(91), 90)).length, 91)

  // 首句极长时仍要截断（先切句、再截长度，两步都得在）。
  const longFirst = 'a'.repeat(300) + '. tail'
  eq('描述: 首句超长时仍截断', Array.from(C.shortDescription(longFirst, 90)).length, 91)
}

// ══════════════════════════════════════════════════════════════════════
// 3. ★ 行投影：judge() 算出来的描述与分类必须真的走到面板
// ══════════════════════════════════════════════════════════════════════

section('行投影（description / category*）')

{
  // 这是本轮的第一个真机缺陷：`judge()` 产出五字段，`lib/actions.js` 的
  // 投影漏了它们，于是 /audit 响应里全是 undefined，面板每行显示「无描述」、
  // 分类筛选行整块不出现 —— 而两份源码各自看起来都「有」这个字段。
  // 所以判据必须是**行为级**：跑一遍投影函数，看输出对象的键。
  const acts = createActions({
    cfg: {}, ctx: null,
    doAudit: async () => ({
      at: 'x', total: 1, tally: {}, deferredByBudget: [],
      sourceLookupsThisRun: 0, sourceLookupBudget: 0,
      rows: [{
        name: 'hunt-sqli', kind: 'skill', state: 'current',
        description: 'SQL injection hunting checklist',
        category: 'hunt', categoryLabel: '漏洞狩猎',
        categoryWhy: '名字以 hunt- 开头', categoryBy: 'prefix',
      }],
    }),
    doApply: async () => ({ applied: [], manual: [], restartRequired: false }),
    summarise: () => 's', loadLastAudit: () => null, pluginManagerOf: () => null,
  })
  const resp = await acts.audit({ force: false, type: 'all' })
  const row = resp.rows[0]
  eq('投影: description 透传', row?.description, 'SQL injection hunting checklist')
  eq('投影: category 透传', row?.category, 'hunt')
  eq('投影: categoryLabel 透传', row?.categoryLabel, '漏洞狩猎')
  eq('投影: categoryWhy 透传', row?.categoryWhy, '名字以 hunt- 开头')
  eq('投影: categoryBy 透传', row?.categoryBy, 'prefix')

  // 缺字段时必须给 null 而不是 undefined：面板写 `row.description ? a : '无描述'`，
  // 两者都为假所以显示一样，但 JSON 序列化会**丢掉 undefined 的键** ——
  // 于是「Host 没给」与「Host 给了空」在协议层分不开，后面的诊断会误判。
  const acts2 = createActions({
    cfg: {}, ctx: null,
    doAudit: async () => ({
      at: 'x', total: 1, tally: {}, deferredByBudget: [],
      sourceLookupsThisRun: 0, sourceLookupBudget: 0,
      // 这一行**故意带满诊断字段**。投影是逐字段白名单，诊断字段不该到面板；
      // 如果哪天有人把投影改成 `...r` 整行展开，这些就会一起漏出去。
      // 行里不带这些字段时，「白名单仍生效」那条断言是废话 —— 没什么可漏的。
      rows: [{
        name: 'bare', kind: 'plugin', state: 'current',
        pushed: 1, size_kb: 2, commit: 'deadbeef',
        behind: 3, ahead: 0, dirty: true, branch: 'main',
      }],
    }),
    doApply: async () => ({ applied: [], manual: [], restartRequired: false }),
    summarise: () => 's', loadLastAudit: () => null, pluginManagerOf: () => null,
  })
  const bare = (await acts2.audit({ force: false, type: 'all' })).rows[0]
  for (const k of ['description', 'category', 'categoryLabel', 'categoryWhy', 'categoryBy']) {
    ok(`投影(阴性): 缺 ${k} 时给 null 而不是缺键`, k in bare && bare[k] === null,
      `${k} in row=${k in bare} val=${JSON.stringify(bare[k])}`)
  }

  // 白名单没被 `...r` 整行展开破坏：诊断字段不得漏到面板。
  //
  // `dir` 不在这张黑名单里 —— 它是白名单内的字段（面板显示安装位置），
  // 把它算作「诊断字段」会造出一条**永远失败**的断言。
  ok('投影: 仍是白名单（诊断字段不漏）',
    bare.pushed === undefined && bare.size_kb === undefined && bare.commit === undefined
      && bare.behind === undefined && bare.ahead === undefined && bare.dirty === undefined
      && bare.branch === undefined,
    Object.keys(bare).join(','))

  // Host 侧 judge() 真的产出了这五个字段（上一条的上游）。
  // 只读源码会把注释里的字段名也算数，所以剥注释后抓赋值本身。
  const updSrc = readFileSync(join(PLUGIN, 'lib', 'update.js'), 'utf8')
  const updCode = updSrc.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')
  ok('judge: 代码里有 description 赋值（剥注释后）',
    /description:\s*shortDescription\(/.test(updCode), 'not found')
  ok('judge: 代码里调用 categorize(',
    /categorize\(\{/.test(updCode), 'not found')
  ok('judge: 不把 command/args 传给 categorize',
    !/categorize\(\{[\s\S]{0,400}?command:/.test(updCode), 'command 出现在 categorize 入参里')
}

// ══════════════════════════════════════════════════════════════════════
// 4. 批量载荷：namesOf 的六种拒绝 + runEach 的逐条独立
// ══════════════════════════════════════════════════════════════════════

section('批量载荷')

{
  const mkDeps = () => {
    const seen = { toggle: [], remove: [] }
    return {
      seen,
      deps: {
        status: async () => ({}),
        audit: async () => ({ rows: [] }),
        apply: async () => ({ applied: [] }),
        toggle: async (o) => { seen.toggle.push(o); return { ok: true } },
        remove: async (o) => { seen.remove.push(o); return { ok: true } },
        findSource: async () => ({}),
        recordSource: async () => ({}),
        trustedHosts: [],
      },
    }
  }
  const post = async (routes, name, body) => {
    const r = routes.find((x) => x.path.endsWith('/' + name))
    const out = { status: null, payload: null }
    const req = {
      method: 'POST',
      socket: { remoteAddress: '127.0.0.1' },
      headers: { host: 'localhost:3000' },
      async *[Symbol.asyncIterator]() { yield Buffer.from(JSON.stringify(body), 'utf8') },
    }
    const res = {
      setHeader() {},
      set statusCode(v) { out.status = v },
      get statusCode() { return out.status },
      end(b) { out.payload = b === undefined ? null : JSON.parse(b) },
    }
    await r.handler(req, res)
    return out.payload
  }

  {
    const { seen, deps } = mkDeps()
    const routes = BR.makeBridgeRoutes(deps)

    // ── 阳性：一批两个名字，两条都真的执行了 ──
    const one = await post(routes, 'toggle', { names: ['a', 'b'], kind: 'skill', enabled: false })
    eq('批量: 一批两条 → 调两次', seen.toggle.length, 2)
    eq('批量: 每条都带 kind', seen.toggle.map((o) => o.kind).join(','), 'skill,skill')
    eq('批量: 每条都带 enabled', seen.toggle.map((o) => o.enabled).join(','), 'false,false')
    eq('批量: 结果带 results 数组', Array.isArray(one?.results), true)
    eq('批量: results 条数', one?.results?.length, 2)
    eq('批量: 全部成功时 ok=true', one?.ok, true)
    eq('批量: 报出 okCount', one?.okCount, 2)
    eq('批量: 报出 failCount', one?.failCount, 0)
    eq('批量: batch 标记为 true', one?.batch, true)

    // ── 单条调用必须保持旧形状（面板的单行按钮依赖顶层 name/enabled）──
    seen.toggle.length = 0
    const solo = await post(routes, 'toggle', { name: 'only', kind: 'mcp', enabled: true })
    eq('批量(单条): 顶层带 name（旧形状不破）', solo?.name, 'only')
    eq('批量(单条): 顶层带 kind', solo?.kind, 'mcp')
    eq('批量(单条): batch=false', solo?.batch, false)
    eq('批量(单条): 仍带 results', solo?.results?.length, 1)

    // ── 去重：同一个名字传两次只执行一次 ──
    seen.toggle.length = 0
    const dup = await post(routes, 'toggle', { names: ['x', 'x', 'y'], kind: 'skill', enabled: false })
    eq('批量: 名字去重后只跑两条', seen.toggle.length, 2)
    eq('批量: 去重后 results 也是两条', dup?.results?.length, 2)

    // ── 六种拒绝：每一条都必须 ok:false 且**一次都不执行** ──
    const rejects = [
      ['name 与 names 同时给', { name: 'a', names: ['b'], kind: 'skill', enabled: true }, /not both/],
      ['names 是空数组', { names: [], kind: 'skill', enabled: true }, /empty array/],
      ['names 元素不是字符串', { names: [null], kind: 'skill', enabled: true }, /names\[0\]/],
      ['names 元素是空串', { names: ['  '], kind: 'skill', enabled: true }, /names\[0\]/],
      ['缺 kind', { names: ['a'] }, /kind is required/],
      ['names 多条时又带 entryId', { names: ['a', 'b'], kind: 'mcp', enabled: true, entryId: 'mcp-a' }, /omit it when passing names/],
    ]
    seen.toggle.length = 0
    for (const [label, body, re] of rejects) {
      const p = await post(routes, 'toggle', body)
      ok(`批量(拒绝): ${label} → ok:false`, p?.ok === false, JSON.stringify(p))
      ok(`批量(拒绝): ${label} 说明原因`, re.test(String(p?.error)), String(p?.error))
    }
    eq('批量(拒绝): 六种情形一次都没执行', seen.toggle.length, 0)

    // ── remove 必须先给 confirm:true ──
    const noConfirm = await post(routes, 'remove', { names: ['a'], kind: 'skill' })
    eq('批量(remove): 没有 confirm → ok:false', noConfirm?.ok, false)
    ok('批量(remove): 说明要 confirm:true', /confirm/.test(String(noConfirm?.error)))
    eq('批量(remove): 没执行', seen.remove.length, 0)

    const withConfirm = await post(routes, 'remove', { names: ['a', 'b'], kind: 'skill', confirm: true })
    eq('批量(remove): 带 confirm 才执行', seen.remove.length, 2)
    eq('批量(remove): 结果 ok', withConfirm?.ok, true)
  }

  // ── 一条失败不许拖垮同组其它条 ──
  //
  // 这是 runEach 存在的理由：批量关 5 条 skill 时第 3 条可能因 frontmatter
  // 用了旧键而失败（真实的待人工状态）。中止会让前 2 条已关、后 2 条没关，
  // 而用户只拿到一个 error 字符串，分不清到底动了谁。
  {
    const { deps } = mkDeps()
    const order = []
    deps.toggle = async ({ name }) => {
      order.push(name)
      if (name === 'bad') throw new Error('frontmatter 用了旧键')
      return { ok: true }
    }
    const routes = BR.makeBridgeRoutes(deps)
    const p = await post(routes, 'toggle', { names: ['a', 'bad', 'c'], kind: 'skill', enabled: false })
    eq('批量(容错): 三条都跑了（失败不中止）', order.join(','), 'a,bad,c')
    eq('批量(容错): results 三条都在', p?.results?.length, 3)
    eq('批量(容错): 有失败时 ok=false（面板据此标红）', p?.ok, false)
    eq('批量(容错): okCount 如实', p?.okCount, 2)
    eq('批量(容错): failCount 如实', p?.failCount, 1)
    const bad = (p?.results || []).find((x) => x.name === 'bad')
    ok('批量(容错): 失败那条自己的 error 被捕获',
      /frontmatter/.test(String(bad?.error)), String(bad?.error))
    const goodRows = (p?.results || []).filter((x) => x.ok === true).map((x) => x.name)
    eq('批量(容错): 成功的那两条仍标成功', goodRows.join(','), 'a,c')
  }

  // 返回非对象也不许抛：`return null` 这种实现要在结果里显形。
  {
    const { deps } = mkDeps()
    deps.toggle = async () => null
    const routes = BR.makeBridgeRoutes(deps)
    const p = await post(routes, 'toggle', { name: 'n', kind: 'skill', enabled: true })
    eq('批量(阴性): 返回 null 时判 ok:false 而不是假成功', p?.ok, false)
  }
}

// ══════════════════════════════════════════════════════════════════════
// 5. 面板可见性：复选框 / 分类行 / 批量栏 / 描述行
// ══════════════════════════════════════════════════════════════════════

section('面板可见性')

{
  const src = readFileSync(join(PLUGIN, 'client.js'), 'utf8')

  // ── 复选框：key 必须是 kind:name ──
  //
  // 只用 name 做 key 会让同名的 MCP 与 skill 一起被选中（本机实测存在：
  // `xerj` 既是 MCP 也是 skill 名的一部分）。判据取的是**拼接表达式**。
  ok('面板: 行首有 checkbox', /type:\s*'checkbox'/.test(src), 'not found')
  ok('面板: 选中键是 kind:name（不是裸 name）',
    /r\.kind \+ ':' \+ r\.name/.test(src), 'not found')
  ok('面板: 选中集合用 Set',
    /const \[selected, setSelected\] = useState\(\(\) => new Set\(\)\)/.test(src))
  ok('面板: 复选框受控于 selected', /checked:\s*selected\.has\(/.test(src))
  ok('面板: 点复选框切换选中', /setSelected\(/.test(src))

  // ── 分类行：只在真的有多类时出现 ──
  ok('面板: 分类清单从 visible 聚合',
    /const catList = useMemo\(\(\) => \{[\s\S]{0,400}?for \(const r of visible\)/.test(src))
  ok('面板: 分类按条数降序', /\.sort\(\(a, b\) => \(b\.n - a\.n\)/.test(src))
  ok('面板: 分类消失时自动退回不过滤',
    /catFilter !== null && catIds\.has\(catFilter\) \? catFilter : null/.test(src))
  ok('面板: 分类行只在超过一类时渲染', /catList\.length > 1/.test(src))
  ok('面板: 点分类切换', /setCatFilter\(/.test(src))
  ok('面板: 分组渲染用 shown（分类筛选后的行）而不是 visible',
    /for \(const r of shown\)/.test(src) && /\[shown\]\)/.test(src))
  ok('面板: 全选只作用于 shown', /shown\.every\(/.test(src))

  // ── 批量栏：必须有二次确认与 MCP 排除 ──
  ok('面板: 批量栏存在', /css\.batchBar/.test(src))
  ok('面板: 批量栏显示已选条数', /已选 \$\{selectedRows\.length\}/.test(src))
  ok('面板: 批量更新只收能代跑的行', /selectedRows\.filter\(canAutoOf\)/.test(src))
  ok('面板: 批量卸载要二次确认', /setConfirming\('__batch__'\)/.test(src))
  ok('面板: 批量卸载排除 mcp',
    /selectedRows\.filter\(\(r\) => r\.kind !== 'mcp'\)/.test(src),
    'MCP 只能停用不能卸载')
  ok('面板: 批量动作按 kind 分组', /for \(const \[kind, names\] of groups\)/.test(src))
  ok('面板: 分组请求带 names[]', /callBridge\(action, \{ names, kind, \.\.\.extra \}\)/.test(src))

  // ── 描述行：两条文案都要能区分「作者没写」与「没取到」──
  ok('面板: 渲染描述行', /css\.desc/.test(src))
  ok('面板: 无描述时有专门文案', /无描述/.test(src))
  ok('面板: 描述封顶两行', /WebkitLineClamp:\s*2/.test(src))
  ok('面板: 描述挂 title（悬停看全文）', /title:\s*row\.description/.test(src))

  // ── 分类角标 ──
  ok('面板: 行上显示分类角标', /row\.categoryLabel/.test(src))
  ok('面板: 分类角标挂 why 解释（用户能反驳分类）', /row\.categoryWhy/.test(src))

  // ── 静态护栏 ──
  ok('面板: checkbox 用 accentColor', /accentColor/.test(src))
  ok('面板: 批量栏是 flex 且可换行', /batchBar:\s*\{[\s\S]{0,300}?flexWrap/.test(src))

  // 服务声明：`apply` 里用到的 ctx.* 都必须在 inject 里（新加的分类/批量
  // 逻辑不该引入新服务，这条防的是「悄悄 require 了个没声明的服务」）。
  const a = src.indexOf('apply(ctx) {')
  const body = a < 0 ? '' : src.slice(a, a + 24000)
  const used = [...new Set([...body.matchAll(/ctx\.([A-Za-z_][A-Za-z0-9_]*)/g)].map((m) => m[1]))]
  const decl = (src.match(/inject: \[([^\]]*)\]/) || [, ''])[1]
    .split(',').map((x) => x.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean)
  const missing = used.filter((u) => u !== 'effect' && !decl.includes(u))
  ok('面板: 没有新增未声明的服务', missing.length === 0, 'missing=' + JSON.stringify(missing))
}

// ══════════════════════════════════════════════════════════════════════
// 6. 本机安装目录取描述：三道闸与它们的**阳性对照**
// ══════════════════════════════════════════════════════════════════════

section('本机安装目录取描述')

{
  const L = INV.localToolDescription

  // ── 阳性：真文件系统上真能挖到 ──
  const chrome = L('cmd', ['/c', 'node',
    'C:/Users/20484/tools/mcp-chrome-bridge/node_modules/mcp-chrome-bridge/dist/mcp/mcp-server-stdio.js'])
  ok('local: chrome-mcp 从包根挖到描述', !!chrome, 'null')
  ok('local: 命中包根而不是 dist/mcp 层',
    !!chrome && !/[\\/]dist[\\/]/.test(chrome.from), String(chrome && chrome.from))

  // ── 阴性：只有 README 的不算 ──
  // README 首行常是 `# Title` 或项目自述，当描述比留空更糟。
  eq('local: 只有 README 的目录不给描述',
    L('C:/Users/20484/tools/jdk-21.0.12.1+1/bin/java.exe',
      ['-jar', 'C:/Users/20484/tools/burp-mcp-server/libs/mcp-proxy-all.jar']), null)
  eq('local: 通用层 launcher 不给描述',
    L('cmd', ['/c', 'node', 'C:/Users/20484/tools/rmcp/chrome-devtools-mcp-launcher.js']), null)

  // ── 家目录闸：只有注入读取器才可证伪 ──
  //
  // 真文件系统上 `C:\Users\20484` 与 `C:\Users` 都没有 package.json，
  // 把 `isHome` 整条删掉，上面所有断言依然全绿（2026-12-14 变异体实测
  // SURVIVED）。所以这一节的每一条都靠 `readDescription` 注入。
  const allDirs = { readDescription: () => '到处都有描述' }

  eq('local: 家目录本身不产生描述',
    L('C:/Users/20484/thing.exe', [], allDirs), null)
  eq('local: 家目录的祖先 C:/Users 不当包根',
    L('C:/Users/thing.exe', [], allDirs), null)
  eq('local: 盘根 C:/ 不当包根',
    L('C:/thing.exe', [], allDirs), null)

  // 阳性对照 1：注入确实接上了，否则上面三条只是恒真。
  const inj = L('node', ['C:/opt/vendor/some-mcp/dist/index.js'], allDirs)
  eq('local: 注入读取器在非家目录路径上生效且跳过 dist',
    inj && inj.from, 'C:/opt/vendor/some-mcp')

  // 阳性对照 2：家目录的**后代**必须仍能命中。否则「挡住家目录」会退化成
  // 「挡住家目录下的一切」，把 `~/.dsh/profiles/.../node_modules/<pkg>`
  // 这类真实安装位置一起误杀。
  const child = L('node',
    ['C:/Users/20484/.dsh/profiles/desktop/node_modules/some-pkg/index.js'], allDirs)
  eq('local: 家目录的后代仍可命中（不能退化成一律拒绝）',
    child && child.from, 'C:/Users/20484/.dsh/profiles/desktop/node_modules/some-pkg')

  // ── 边界输入 ──
  eq('local: 空命令返回 null', L('', []), null)
  eq('local: null 命令返回 null', L(null, []), null)
  eq('local: 裸命令名（无绝对路径）返回 null', L('npx', ['-y', 'some-mcp@latest']), null)

  // ── 静态护栏：README 不得成为来源 ──
  const invSrc = readFileSync(join(PLUGIN, 'lib', 'inventory.js'), 'utf8')
  const fn = invSrc.slice(invSrc.indexOf('export function localToolDescription'))
  const body = fn.slice(0, fn.indexOf('\n}\n'))
  ok('local: 实现里不读 README', !/README/i.test(body), 'README found in body')
  ok('local: 家目录闸真的存在', /isHome/.test(body), 'isHome missing')
  ok('local: 读取器可注入（否则闸门无法被证伪）',
    /deps\?\.readDescription/.test(body), 'not injectable')
}

// ══════════════════════════════════════════════════════════════════════
// 7. 描述兜底链的顺序：Host 给的 → 本机包元数据 → 人工表
// ══════════════════════════════════════════════════════════════════════

section('描述兜底链顺序')

{
  const { mergeMcp } = INV
  const row = (name, extra) => ({
    name, kind: 'mcp', managed: 'panel', source: 'manual', transport: 'stdio',
    command: null, args: [], url: null, enabled: true, entryId: null,
    toolCount: null, ...extra,
  })

  // 第一档：Host 自己给了描述 → 必须原样透传，人工表不许覆盖。
  // 用 jadx-mcp（人工表里有）就是为了让「覆盖」这种错误可见。
  const host = mergeMcp([], [row('jadx-mcp', {
    description: 'Host 给的原文', aboutSource: 'server',
  })])[0]
  eq('兜底链: Host 的描述优先', host.description, 'Host 给的原文')
  eq('兜底链: Host 的描述保留 aboutSource', host.aboutSource, 'server')

  // 第二档：本机包元数据压过人工表。
  // chrome-mcp 两档都可命中（真包 + 人工表），必须赢的是 local-package。
  const local = mergeMcp([], [row('chrome-mcp', {
    command: 'cmd',
    args: ['/c', 'node',
      'C:/Users/20484/tools/mcp-chrome-bridge/node_modules/mcp-chrome-bridge/dist/mcp/mcp-server-stdio.js'],
  })])[0]
  eq('兜底链: 本机包元数据压过人工表', local.aboutSource, 'local-package')
  ok('兜底链: 拿到的是包里的描述而不是人工写的',
    /Native-Messaging host/.test(String(local.description)),
    String(local.description))

  // 第三档：前两档都没有 → 人工表兜底。
  const curated = mergeMcp([], [row('jeb', { url: 'http://127.0.0.1:18425/mcp' })])[0]
  eq('兜底链: 前两档都没有时用人工表', curated.aboutSource, 'curated')
  ok('兜底链: 人工描述非空', !!curated.description)

  // 三档全落空 → null，且不得编造。
  const none = mergeMcp([], [row('some-unknown-mcp', { url: 'http://127.0.0.1:1/mcp' })])[0]
  eq('兜底链: 三档全落空给 null', none.description, null)

  // 人工表的收录纪律（静态 + 行为双查）：
  // 只许收 AGENTS.md §0.2/§3 点名过的工具，别把表变成「想写什么写什么」。
  const invSrc = readFileSync(join(PLUGIN, 'lib', 'inventory.js'), 'utf8')
  const block = invSrc.slice(invSrc.indexOf('const CURATED_MCP_DESCRIPTIONS'),
    invSrc.indexOf('export function collectNativeMcp'))
  const names = [...block.matchAll(/^\s*'?([a-z][a-z0-9-]*)'?:\s*'/gm)].map((m) => m[1])
  ok('人工表: 条目数克制（<= 12）', names.length > 0 && names.length <= 12, 'n=' + names.length)
  ok('人工表: 不含端口号（端口会变）', !/:\d{2,5}/.test(block), 'port found')
  ok('人工表: 不含版本号', !/\bv?\d+\.\d+\.\d+/.test(block), 'version found')
  for (const n of names) {
    ok('人工表: ' + n + ' 的描述非空且不长于 60 字', (() => {
      const r = mergeMcp([], [row(n, { url: 'http://127.0.0.1:1/mcp' })])[0]
      const d = String(r.description || '')
      return d.length > 0 && d.length <= 60
    })())
  }
}

// ══════════════════════════════════════════════════════════════════════

console.log('\n' + '='.repeat(62))
console.log(`PASS ${PASS.length}   FAIL ${FAIL.length}`)
if (FAIL.length) {
  console.log('\n失败项:')
  for (const [n, d] of FAIL) console.log('  - ' + n + '  ' + d)
}
console.log('='.repeat(62))
// 用 exitCode 而不是 process.exit()：与另外两个门禁同一理由 ——
// Windows 上 process.exit() 会在句柄回收中途掐进程，导致判据全绿而退出码为 1。
process.exitCode = FAIL.length ? 1 : 0
