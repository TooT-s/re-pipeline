/**
 * `tmp/gate_auto_update_ui.mjs` —— 可视化半区（bridge + actions + skill-source）的离线判据。
 *
 * ## 这个门禁在证明什么
 *
 * 新加的三层里，**bridge 的每个 handler 都是纯函数形状**（吃 body、吐对象），
 * 所以可以拿人造 deps 把每条分支跑到，不必启动真 HTTP 服务、不必碰真文件系统。
 * 这正是 AGENTS.md §0.4 的要求：网络挂了和实现坏了在证据上长得一样，除非
 * 判据能离线复现。
 *
 * ## 每条阳性断言都配一条阴性对照
 *
 * 最容易被写成「恒真」的四条，各自的反例：
 *   1. **remove 必须拒绝没有 confirm 的请求** —— 反例：带 confirm 才放行。
 *   2. **toggle 分支真的按 kind 分流** —— 反例：拿 plugin 走 mcp 路径应报错。
 *   3. **skill 来源判定区分「本地自有」与「找不到」** —— 反例：`source.type='local'`
 *      必须判 local，而不是因为没 repo 就判 unknown。
 *   4. **sidecar 必须合并而不是首命中即停** —— 反例：只有 `_meta.json`（无 source）
 *      时不能当成「有 sidecar 就够了」，`_skill_meta.json` 里的 type 必须能覆盖。
 *
 * ## 怎么跑
 *
 *     node tmp/gate_auto_update_ui.mjs        # 全跑
 *     node tmp/gate_auto_update_ui.mjs -v     # 逐条打印
 *
 * 退出码: 0 全 PASS；1 有 FAIL。
 */

import { mkdtempSync, mkdirSync, writeFileSync, existsSync, readFileSync, rmSync, readdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnSync } from 'node:child_process'
// 去注释/遮字面量走真词法器（tmp/strip_comments.mjs，自带 15 条自检）。
// 正则做不到这件事，2026-12-15 已经用一次 FAIL 3 的代价证明过。
import { stripComments as stripCommentsCode, codeOnly, hostInjectionSites } from './strip_comments.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = join(HERE, '..')
const PLUGIN = join(HERE, '..', 'plugins', 'dsh-auto-update')
/**
 * 从 client.js 里抽出「srcSim 判据」可求值块。
 *
 * **为什么要有这个共享 helper（2026-12-17）**：这段抽取在本文件里出现过**两次**
 * （第 13 节 srcSim 真值表、第 15 节 auditSrc 可见性），两处都写死了
 * `src.indexOf('const bareRepo = (v) => {')` 到 `src.indexOf('const pinShaky')` 的
 * 连续切片。`bareRepo` 被提到模块级之后，这个切片从 362 行跨到 1365 行、
 * 括号不平衡，`new Function` 抛 SyntaxError —— 门禁以 rc=0xFFFFFFFF 整体崩掉，
 * 连一句 PASS/FAIL 都没留下。修一处不改另一处，下次还会崩，所以抽成一份。
 *
 * 返回可直接交给 new Function 的源码片段（含 bareRepo、auditSrc..srcSim、pinShaky），
 * 或者 null（锚点缺失 —— 那时断言必须变红，判据消失比判据变红更危险）。
 */
function extractSrcSimBlock(clientSrc) {
  // ① bareRepo：按花括号配对截取，不依赖它在哪个作用域、也不依赖行号。
  const grabFn = (name) => {
    const start = clientSrc.indexOf(`const ${name} = (v) => {`)
    if (start < 0) return null
    let k = clientSrc.indexOf('{', start), depth = 0
    for (; k < clientSrc.length; k++) {
      if (clientSrc[k] === '{') depth++
      else if (clientSrc[k] === '}') { depth--; if (depth === 0) return clientSrc.slice(start, k + 1) }
    }
    return null
  }
  const bareSrc = grabFn('bareRepo')
  // ② auditSrc..srcSim：从 auditSrc 的 IIFE 起头（srcSim 依赖它），
  //    到 pinShaky 那段注释之前收尾（否则 pinShaky 会被声明两次）。
  const pinStart = clientSrc.indexOf('// 低于「同一份正文」门限才算灰区')
  const pinLineAt = pinStart < 0 ? -1 : clientSrc.indexOf('const pinShaky = typeof srcSim === ', pinStart)
  const pinEnd = pinLineAt < 0 ? -1 : clientSrc.indexOf('\n', pinLineAt)
  const simStart = clientSrc.indexOf('        const auditSrc = (() => {')
  if (pinStart < 0 || pinEnd <= pinStart || simStart < 0) return null
  const pinSrc = clientSrc.slice(pinStart, pinEnd)
  const simSrc = clientSrc.slice(simStart, pinStart)
  // ★ 每一段都必须**单独**确认存在，不能靠字符串拼接兜底。
  // 变异自检抓到的真缺陷（2026-12-17）：把 `bareSrc` 改成 null（模拟锚点取不到）
  // 时，`null + '\nconst sources…'` 在 JS 里是**合法拼接**，得到 "null\nconst…"，
  // 于是 new Function 照样构造成功、helper 返回一个函数；错误被推迟到**调用**时
  // 才以 ReferenceError 抛出，而那时已经脱离任何断言 —— 门禁直接崩掉，
  // 连一句 PASS/FAIL 都没留下（rc=0xFFFFFFFF），正是本文件要消灭的那种失败形态。
  // 所以这里逐段判空：取不到就返回 null，让调用方把断言判红。
  if (!bareSrc || !simSrc || !pinSrc) return null
  // simSrc 必须真的**用到** bareRepo，否则「有声明没使用」会让这条判据失去意义。
  if (!simSrc.includes('bareRepo(')) return null
  return bareSrc + '\nconst sources = { [row.name]: srcIn };\n' + simSrc + '\n' + pinSrc
}

/** 造一个 evaluate 过的 srcSim 判据环境；锚点缺失时返回 null（调用方据此判红）。 */
function makeSrcSimEnv(clientSrc, extraReturn) {
  const block = extractSrcSimBlock(clientSrc)
  if (!block) return null
  try {
    return new Function('srcIn', 'row', 'CONTENT_SAME_MIN',
      block + '\nreturn ' + extraReturn)
  } catch (e) {
    return { __error: e.message }
  }
}


const PASS = []
const FAIL = []
/**
 * 第三态：SKIP。
 *
 * 门禁里有些断言要走真网络（skill-raw 端到端那条）。网络慢到跑不完时，
 * 「被外层超时掐死」与「判定为坏」在证据上完全等价 —— 而它们该是两种结论。
 * 所以显式留一个 SKIP 桶，汇总时单独计数，**不混进 PASS 也不混进 FAIL**。
 * 这是 AGENTS.md §0.4 第 1 条（阴性结论的价值上限 = 判据的阳性验证强度）的落地：
 * 分不清「工具坏了」与「工具说不是」，那这条判据就等于不存在。
 */
const SKIP = []
const VERBOSE = process.argv.includes('-v') || process.argv.includes('--verbose')

function check(name, cond, detail = '') {
  if (cond) {
    PASS.push(name)
    if (VERBOSE) console.log('PASS  ' + name)
  } else {
    FAIL.push([name, detail])
    console.log('FAIL  ' + name + '  ' + detail)
  }
}

function eq(name, got, want) {
  check(name, got === want, `got=${JSON.stringify(got)} want=${JSON.stringify(want)}`)
}

function section(title) {
  if (VERBOSE) console.log('\n-- ' + title)
}

const { makeBridgeRoutes, BRIDGE_PATH } = await import(pathToFileURL(join(PLUGIN, 'lib', 'bridge.js')).href)
const { createActions } = await import(pathToFileURL(join(PLUGIN, 'lib', 'actions.js')).href)
const SS = await import(pathToFileURL(join(PLUGIN, 'lib', 'skill-source.js')).href)

// ══════════════════════════════════════════════════════════════════════
// 1. bridge 路由表：形状与命名
// ══════════════════════════════════════════════════════════════════════

section('bridge 路由表')

const seen = {}
let lastDeps = null
const makeFakeDeps = () => {
  seen.status = 0; seen.audit = 0; seen.apply = []; seen.toggle = []; seen.remove = []; seen.findSource = []
  seen.recordSource = []
  const deps = {
    status: async () => { seen.status += 1; return { audited: true, at: '2026-12-11T00:00:00Z', total: 3, tally: { outdated: 1 } } },
    audit: async (opts) => { seen.audit += 1; seen.auditOpts = opts; return { at: 'now', total: 1, tally: { outdated: 1 }, rows: [{ name: 'a', state: 'outdated' }] } },
    apply: async (opts) => { seen.apply.push(opts); return { applied: [{ name: 'a', ok: true }] } },
    toggle: async (opts) => { seen.toggle.push(opts); return { ok: true, via: 'fake' } },
    remove: async (opts) => { seen.remove.push(opts); return { ok: true, via: 'fake' } },
    findSource: async (opts) => { seen.findSource.push(opts); return { verdict: 'found', repo: 'o/r' } },
    recordSource: async (opts) => { seen.recordSource.push(opts); return { written: true, name: opts.name, reason: 'fake', servers: 1 } },
    // 中止审计（2026-12-18）。默认假实现返回「请求已发出」，
    // 具体语义由下面 cancel 那一节逐条判。
    cancel: async (opts) => { seen.cancel = (seen.cancel || []); seen.cancel.push(opts); return { ok: true, aborted: true, already: false, reason: '已请求中止（fake）' } },
    readConfig: async () => { seen.readConfig = (seen.readConfig || 0) + 1; return { source: 'configEditor', entryId: 'auto-update', config: { autoApply: false, noteOnly: true, intervalMinutes: 360, autoApplyMax: 3, autoApplyKinds: ['skill'] } } },
    writeConfig: async (patch) => { seen.writeConfig = (seen.writeConfig || 0) + 1; seen.writePatch = patch; return { ok: true, source: 'configEditor', wrote: patch, derived: {}, config: { autoApply: patch.autoApply === true, noteOnly: patch.autoApply === true ? false : true, intervalMinutes: 360, autoApplyMax: 3, autoApplyKinds: ['skill'] } } },
    trustedHosts: [],
  }
  lastDeps = deps
  return deps
}

const routes = makeBridgeRoutes(makeFakeDeps())
const byName = new Map(routes.map((r) => [r.path.split('/').pop(), r]))

eq('bridge: 十个端点齐备', routes.length, 10)
for (const name of ['status', 'audit', 'apply', 'toggle', 'remove', 'find-source', 'record-source', 'config', 'set-config']) {
  check(`bridge: 有 ${name}`, byName.has(name), `实际=${[...byName.keys()].join(',')}`)
}
eq('bridge: 路径前缀与 BRIDGE_PATH 一致', routes[0].path, `${BRIDGE_PATH}/status`)
check('bridge: 全部是 exact kind', routes.every((r) => r.kind === 'exact'))
check('bridge: 每条都有 handler', routes.every((r) => typeof r.handler === 'function'))

// ══════════════════════════════════════════════════════════════════════
// 2. 门卫：来源 / 方法
// ══════════════════════════════════════════════════════════════════════

section('bridge 门卫')

/** 造一个假 req/res，记录写出的状态码与 JSON。 */
function fakeReqRes({ method = 'POST', remoteAddress = '127.0.0.1', host = 'localhost:3000', body = '{}' } = {}) {
  const out = { status: null, payload: null, ended: false }
  const req = {
    method,
    socket: { remoteAddress },
    headers: { host },
    async *[Symbol.asyncIterator]() {
      if (body !== null && body !== '') yield Buffer.from(body, 'utf8')
    },
  }
  const res = {
    setHeader() {},
    set statusCode(v) { out.status = v },
    get statusCode() { return out.status },
    end(b) { out.payload = b === undefined ? null : JSON.parse(b); out.ended = true },
  }
  return { req, res, out }
}

// 非 loopback + 不在 trustedHosts → 403
{
  const d = makeFakeDeps()
  const r = makeBridgeRoutes({ ...d, trustedHosts: [] }).find((x) => x.path.endsWith('/status'))
  const { req, res, out } = fakeReqRes({ remoteAddress: '10.1.2.3', host: 'evil.example' })
  await r.handler(req, res)
  eq('门卫: 非本机来源 → 403', out.status, 403)
  check('门卫: 403 带 error', typeof out.payload?.error === 'string')
}
// trustedHosts 命中 → 放行
{
  const d = makeFakeDeps()
  const r = makeBridgeRoutes({ ...d, trustedHosts: ['ok.example'] }).find((x) => x.path.endsWith('/status'))
  const { req, res, out } = fakeReqRes({ remoteAddress: '10.1.2.3', host: 'ok.example' })
  await r.handler(req, res)
  eq('门卫: trustedHosts 命中 → 200（阴性对照的反面）', out.status, 200)
}
// GET → 405
{
  const d = makeFakeDeps()
  const r = makeBridgeRoutes({ ...d }).find((x) => x.path.endsWith('/status'))
  const { req, res, out } = fakeReqRes({ method: 'GET' })
  await r.handler(req, res)
  eq('门卫: 非 POST → 405', out.status, 405)
}
// 坏 body → 400
{
  const d = makeFakeDeps()
  const r = makeBridgeRoutes({ ...d }).find((x) => x.path.endsWith('/audit'))
  const { req, res, out } = fakeReqRes({ body: 'not json' })
  await r.handler(req, res)
  eq('门卫: 坏 JSON → 400', out.status, 400)
}
// handler 抛错 → 200 + ok:false（不是 500，也不是挂住）
{
  const d = makeFakeDeps()
  d.audit = async () => { throw new Error('boom') }
  const r = makeBridgeRoutes(d).find((x) => x.path.endsWith('/audit'))
  const { req, res, out } = fakeReqRes()
  await r.handler(req, res)
  eq('门卫: handler 抛错仍是 200', out.status, 200)
  eq('门卫: 抛错翻成 ok:false', out.payload.ok, false)
  eq('门卫: 抛错保留原因', out.payload.error, 'boom')
}

// ══════════════════════════════════════════════════════════════════════
// 3. apply：空数组必须被拒（最容易误伤的写法）
// ══════════════════════════════════════════════════════════════════════

section('bridge apply 语义')

{
  const d = makeFakeDeps()
  const r = makeBridgeRoutes(d).find((x) => x.path.endsWith('/apply'))
  // 空数组：不能当成「全部」
  const a = fakeReqRes({ body: JSON.stringify({ names: [] }) })
  await r.handler(a.req, a.res)
  eq('apply: names=[] → ok:false', a.out.payload.ok, false)
  check('apply: names=[] 说明原因', /empty array/.test(String(a.out.payload.error)))
  eq('apply: names=[] 没有调到底层', seen.apply.length, 0)

  // 不传 names = 全部
  const b = fakeReqRes({ body: '{}' })
  await r.handler(b.req, b.res)
  eq('apply: 不传 names → 调一次', seen.apply.length, 1)
  eq('apply: 不传 names → names=null', seen.apply[0].names, null)

  // 指定名字
  const c = fakeReqRes({ body: JSON.stringify({ names: ['x'] }) })
  await r.handler(c.req, c.res)
  eq('apply: 指定名字透传', JSON.stringify(seen.apply[1].names), JSON.stringify(['x']))

  // ── dryRun 必须真的透传（真机事故：自称 dry-run 的调用升级了三个插件）──
  const before = seen.apply.length
  const dry = fakeReqRes({ body: JSON.stringify({ dryRun: true }) })
  await r.handler(dry.req, dry.res)
  eq('apply: dryRun 透传到底层', seen.apply[before]?.dryRun, true)
  eq('apply: dryRun 回包标了 dryRun', dry.out.payload.dryRun, true)
  const wet = fakeReqRes({ body: '{}' })
  await r.handler(wet.req, wet.res)
  eq('apply: 不带 dryRun 时是 false（不是 undefined）', seen.apply[before + 1]?.dryRun, false)

  // ── 未知字段必须 400 式拒绝，不能静默忽略 ──
  // 原实现只读 names/type，于是 `only`/`confirm` 被丢掉，
  // `{only:['a']}` 等于「升级全部」。这条断言就是为了钉死这一点。
  const n0 = seen.apply.length
  const unk = fakeReqRes({ body: JSON.stringify({ only: ['a'] }) })
  await r.handler(unk.req, unk.res)
  eq('apply: 未知字段 only → ok:false', unk.out.payload.ok, false)
  check('apply: 未知字段报出字段名', /only/.test(String(unk.out.payload.error)))
  check('apply: 提示 only 已改名 names', /names/.test(String(unk.out.payload.error)))
  eq('apply: 未知字段没有调到底层（不会误升级）', seen.apply.length, n0)

  const cf = fakeReqRes({ body: JSON.stringify({ confirm: false, names: ['a'] }) })
  await r.handler(cf.req, cf.res)
  eq('apply: confirm 也是未知字段（确认由 UI 语义决定，不接受客户端自述）', cf.out.payload.ok, false)
  eq('apply: confirm 同样没有调到底层', seen.apply.length, n0)

  // ── 真 doApply 的 dryRun 语义（假 deps 验不到这一层）──
  // actions.apply 若写死 confirm:true，真 doApply 就会跳过 wouldRun 分支、
  // 直接开始跑包管理器。这里直接调真 doApply，钉住两个方向：
  //   dryRun:true          → 必须走 wouldRun，且绝不出现 applied
  //   dryRun:true+confirm 缺 → 同上（confirm:false 也是试运行）
  const { _internal } = await import(pathToFileURL(join(PLUGIN, 'index.js')).href)
  const fakeResult = {
    rows: [{
      name: 'zzpkg', kind: 'plugin', state: 'outdated', local: '1.0.0', latest: '1.1.0',
      remedy: { auto: 'plugin-manager', command: 'plugin-manager:zzpkg@1.1.0', risk: 'low', caveat: null },
    }],
  }
  const cfg0 = { autoApplyAllow: [], autoApplyKinds: ['skill', 'mcp', 'plugin'], autoApplyMax: 3 }
  const dryOut = await _internal.doApply(fakeResult, cfg0, {
    confirm: false, only: null, dryRun: true, kinds: null, host: { pluginManager: null },
  })
  check('doApply: dryRun 走 wouldRun 分支', Array.isArray(dryOut.wouldRun) && dryOut.wouldRun.length === 1)
  eq('doApply: dryRun 不产生 applied', dryOut.applied, undefined)
  eq('doApply: dryRun 自报 dryRun:true', dryOut.dryRun, true)
  const noConfirm = await _internal.doApply(fakeResult, cfg0, {
    confirm: false, only: null, dryRun: false, kinds: null, host: { pluginManager: null },
  })
  eq('doApply: confirm:false 也是试运行（不落盘）', noConfirm.dryRun, true)
  eq('doApply: confirm:false 也不产生 applied', noConfirm.applied, undefined)
}

// ══════════════════════════════════════════════════════════════════════
// 3b. actions.apply 的接线：dryRun 必须一路传到 doApply
// ══════════════════════════════════════════════════════════════════════
//
// 上一节验的是 doApply 自己的语义；这里验的是 actions.apply 有没有把
// dryRun 传下去。两者缺一，M11/M12（写死 confirm:true / dryRun:false）
// 都不会被发现 —— 因为真 doApply 只被告知 confirm:true，它当然就动手了。

section('actions.apply 接线')

{
  const calls = []
  const fakeDoApply = async (result, cfg, opts) => {
    calls.push(opts)
    // 复刻真 doApply 的两个分支，只是不碰盘。
    if (opts.dryRun || !opts.confirm) {
      return { dryRun: true, wouldRun: [{ name: 'zz', kind: 'plugin', from: '1.0.0', to: '1.0.1', how: 'plugin-manager' }], manual: [], hint: '试运行' }
    }
    return { applied: [{ name: 'zz', kind: 'plugin', from: '1.0.0', to: '1.0.1', ok: true }], manual: [], restartRequired: true }
  }
  const acts = createActions({
    cfg: { autoApplyAllow: [], autoApplyKinds: [], autoApplyMax: 3 },
    doAudit: async () => ({ rows: [] }),
    doApply: fakeDoApply,
    summarise: () => '',
    loadLastAudit: () => null,
    pluginManagerOf: () => null,
    ctx: null,
  })

  const dry = await acts.apply({ names: null, type: 'all', dryRun: true })
  eq('actions: dryRun:true → doApply 收到 dryRun:true', calls[0]?.dryRun, true)
  eq('actions: dryRun:true → doApply 收到 confirm:false', calls[0]?.confirm, false)
  eq('actions: dryRun 回包标 dryRun', dry.dryRun, true)
  eq('actions: dryRun 的 wouldRun 被单独回（不塞进 applied）', dry.wouldRun?.length, 1)
  eq('actions: dryRun 的 applied 是空数组', dry.applied?.length, 0)
  eq('actions: dryRun 不宣称需要重启', dry.restartRequired, false)

  const wet = await acts.apply({ names: ['zz'], type: 'all', dryRun: false })
  eq('actions: 非 dryRun → doApply 收到 dryRun:false', calls[1]?.dryRun, false)
  eq('actions: 非 dryRun → doApply 收到 confirm:true', calls[1]?.confirm, true)
  eq('actions: 非 dryRun → 只传指定名字', JSON.stringify(calls[1]?.only), JSON.stringify(['zz']))
  eq('actions: 非 dryRun 回包 dryRun:false', wet.dryRun, false)
  eq('actions: 非 dryRun 回包带 applied', wet.applied?.length, 1)

  // names=null 必须是 null 而不是空数组（空数组在 doApply 里等于「全部」以外的东西）
  await acts.apply({ names: null, dryRun: false })
  eq('actions: names=null 传成 only:null', calls[2]?.only, null)
  await acts.apply({ names: [], dryRun: false })
  eq('actions: names=[] 也传成 only:null（空数组不放行成「全部」以外的语义）', calls[3]?.only, null)
}

// ══════════════════════════════════════════════════════════════════════
// 4. remove：没有 confirm 必须拒绝
// ══════════════════════════════════════════════════════════════════════

section('bridge remove 二次确认')

{
  const d = makeFakeDeps()
  const r = makeBridgeRoutes(d).find((x) => x.path.endsWith('/remove'))
  const a = fakeReqRes({ body: JSON.stringify({ name: 'x', kind: 'skill' }) })
  await r.handler(a.req, a.res)
  eq('remove: 缺 confirm → ok:false', a.out.payload.ok, false)
  check('remove: 说明要 confirm', /confirm/.test(String(a.out.payload.error)))
  eq('remove: 缺 confirm 没有调到底层', seen.remove.length, 0)

  const b = fakeReqRes({ body: JSON.stringify({ name: 'x', kind: 'skill', confirm: true }) })
  await r.handler(b.req, b.res)
  eq('remove: 带 confirm → 放行', seen.remove.length, 1)

  // 缺 name / kind 各自报错
  const c = fakeReqRes({ body: JSON.stringify({ kind: 'skill', confirm: true }) })
  await r.handler(c.req, c.res)
  eq('remove: 缺 name → ok:false', c.out.payload.ok, false)
  const e = fakeReqRes({ body: JSON.stringify({ name: 'x', confirm: true }) })
  await r.handler(e.req, e.res)
  eq('remove: 缺 kind → ok:false', e.out.payload.ok, false)
}

// ══════════════════════════════════════════════════════════════════════
// 5. toggle：按 kind 分流
// ══════════════════════════════════════════════════════════════════════

section('bridge toggle 分流')

{
  const d = makeFakeDeps()
  const r = makeBridgeRoutes(d).find((x) => x.path.endsWith('/toggle'))
  const a = fakeReqRes({ body: JSON.stringify({ name: 'p', kind: 'plugin', enabled: false }) })
  await r.handler(a.req, a.res)
  eq('toggle: plugin 透传 kind', seen.toggle[0].kind, 'plugin')
  eq('toggle: plugin 透传 enabled', seen.toggle[0].enabled, false)
  const b = fakeReqRes({ body: JSON.stringify({ name: 'm', kind: 'mcp', enabled: true }) })
  await r.handler(b.req, b.res)
  eq('toggle: mcp 透传 kind', seen.toggle[1].kind, 'mcp')
  const c = fakeReqRes({ body: JSON.stringify({ name: 'x' }) })
  await r.handler(c.req, c.res)
  eq('toggle: 缺 kind → ok:false', c.out.payload.ok, false)

  // 面板回传的 entryId 必须原样到达 deps.toggle —— 它决定 Host 侧能不能把
  // patchId 换成 loader entryId。丢了它，真机上「关闭」只会返回 unknown-plugin。
  const e = fakeReqRes({ body: JSON.stringify({ name: 'm', kind: 'mcp', enabled: false, entryId: 'mcp-xerj' }) })
  await r.handler(e.req, e.res)
  eq('toggle: 回传 entryId 透传到 deps.toggle', seen.toggle[seen.toggle.length - 1].entryId, 'mcp-xerj')
  const f = fakeReqRes({ body: JSON.stringify({ name: 'm', kind: 'mcp', enabled: true }) })
  await r.handler(f.req, f.res)
  eq('toggle: 没回传 entryId → null（由 Host 自己查）', seen.toggle[seen.toggle.length - 1].entryId, null)
}

// ══════════════════════════════════════════════════════════════════════
// 5a. config / set-config：自动更新开关的读写面
//
// 背景（这一节存在的理由）：定时轮每 6h 跑一次审计，然后在
// `if (!(cfg.autoApply && !cfg.noteOnly)) return` 提前返回 —— 而 profile 里
// autoApply 写死 false，且面板没有任何通道改它。于是「自动检查并更新」这条
// 需求被一个写死的默认值永久否决，用户只能看到「有更新」而永远等不到自动升级。
// 下面每个用例都对应那个链条上的一环，缺任何一环都可能让它静默退回原状。
// ══════════════════════════════════════════════════════════════════════

section('config 读写（自动更新开关）')

{
  // ── 读：必须回传 configEditor 的值，而不是闭包快照 ──
  const d = makeFakeDeps()
  seen.readConfig = 0
  const rc = makeBridgeRoutes(d).find((x) => x.path.endsWith('/config'))
  const a = fakeReqRes({ body: '{}' })
  await rc.handler(a.req, a.res)
  eq('config: 调到了 deps.readConfig', seen.readConfig, 1)
  eq('config: 透传 source', a.out.payload.source, 'configEditor')
  check('config: 带回 autoApply', 'autoApply' in (a.out.payload.config || {}),
    JSON.stringify(a.out.payload.config))
  check('config: 带回 noteOnly', 'noteOnly' in (a.out.payload.config || {}),
    '缺了它面板就没法解释「开关开了为什么还不升级」')

  // ── 写：只接受白名单键 ──
  const w = makeBridgeRoutes(d).find((x) => x.path.endsWith('/set-config'))
  seen.writeConfig = 0
  const bad = fakeReqRes({ body: JSON.stringify({ autoApply: true, evil: 1 }) })
  await w.handler(bad.req, bad.res)
  eq('set-config: 未知键 → ok:false', bad.out.payload.ok, false)
  eq('set-config: 未知键不得落到 deps.writeConfig', seen.writeConfig, 0)
  check('set-config: 报出未知键名', /evil/.test(String(bad.out.payload.error)),
    String(bad.out.payload.error))

  // ── 写：空 patch 必须拒绝（否则「什么都没改」被读成成功） ──
  const empty = fakeReqRes({ body: '{}' })
  await w.handler(empty.req, empty.res)
  eq('set-config: 空 patch → ok:false', empty.out.payload.ok, false)
  eq('set-config: 空 patch 不落地', seen.writeConfig, 0)

  // ── 写：autoApply 走真值归一，不接受真值串 ──
  // `"false"` 这种字符串是真值陷阱：`body.autoApply === true` 是严格比较，
  // 写成 !!body.autoApply 就会把字符串 "false" 当成开启。
  const truthy = fakeReqRes({ body: JSON.stringify({ autoApply: 'yes' }) })
  await w.handler(truthy.req, truthy.res)
  eq('set-config: 非 true 的 autoApply 归一成 false', seen.writePatch?.autoApply, false)

  const before = seen.writeConfig
  const good = fakeReqRes({ body: JSON.stringify({ autoApply: true }) })
  await w.handler(good.req, good.res)
  // 注意：上面那条 `'yes'` 用例**也会**写一次（它被归一成 false 后仍是合法 patch）。
  // 所以这里比的是「又写了一次」，不是绝对值 —— 拿绝对值 1 断言会在自己加用例时误红。
  eq('set-config: 正常写入放行', seen.writeConfig, before + 1)
  eq('set-config: 透传 autoApply:true', seen.writePatch?.autoApply, true)

  // intervalMinutes 必须是有限非负数：`-1` 会让定时器 setInterval(-60000)
  // 立即连发，`NaN` 会让 setTimeout 变成 0 —— 两者都会把 6 小时审计变成忙循环。
  const negIv = fakeReqRes({ body: JSON.stringify({ intervalMinutes: -1 }) })
  await w.handler(negIv.req, negIv.res)
  eq('set-config: 负数 intervalMinutes → ok:false', negIv.out.payload.ok, false)
  const nanIv = fakeReqRes({ body: JSON.stringify({ intervalMinutes: 'abc' }) })
  await w.handler(nanIv.req, nanIv.res)
  eq('set-config: 非数字 intervalMinutes → ok:false', nanIv.out.payload.ok, false)

  // autoApplyMax 是「每轮自动升几条」的上限，必须正整数
  const zeroMax = fakeReqRes({ body: JSON.stringify({ autoApplyMax: 0 }) })
  await w.handler(zeroMax.req, zeroMax.res)
  eq('set-config: autoApplyMax=0 → ok:false（上限不能为零）', zeroMax.out.payload.ok, false)

  // autoApplyKinds 是闭集合：类别名打错会「开关开着但永不匹配」，
  // 面板上却显示已启用 —— 必须当场拒绝而不是静默存下。
  const badKind = fakeReqRes({ body: JSON.stringify({ autoApplyKinds: ['skill', 'skillz'] }) })
  await w.handler(badKind.req, badKind.res)
  eq('set-config: 未知 kind → ok:false', badKind.out.payload.ok, false)
  check('set-config: 指出未知 kind', /skillz/.test(String(badKind.out.payload.error)),
    String(badKind.out.payload.error))
  const notArr = fakeReqRes({ body: JSON.stringify({ autoApplyKinds: 'skill' }) })
  await w.handler(notArr.req, notArr.res)
  eq('set-config: autoApplyKinds 非数组 → ok:false', notArr.out.payload.ok, false)

  // ── 白名单漂移：bridge 与 lib/config.js 必须是同一份 ──────────────
  // 2026-12-16：bridge 曾自己又写了一遍白名单，且**少了** enabled /
  // allowSkillOverwrite —— 于是面板打开总开关会被判成「不认识的键」。
  // 校验写两遍必然漂移，表现是「某个开关永远打不开」，不是崩溃，很难发现。
  {
    const CCw = await import(pathToFileURL(join(PLUGIN, 'lib', 'config.js')).href)
    const wsrc = readFileSync(join(PLUGIN, 'lib', 'bridge.js'), 'utf8')
    check('set-config: bridge 委托 validateConfigPatch（不再自己写一份）',
      wsrc.includes('validateConfigPatch(body'), 'bridge 仍在自建校验')
    check('set-config: bridge 不再硬编码 kind 闭集合',
      !wsrc.includes("const allowed = ['skill', 'mcp', 'plugin']"), '闭集合写了两份')
    // 这两个键曾经只能存在于 config.js 里，走 bridge 会被拒。
    for (const k of ['enabled', 'allowSkillOverwrite']) {
      const r = fakeReqRes({ body: JSON.stringify({ [k]: true }) })
      const w2 = makeBridgeRoutes(makeFakeDeps()).find((x) => x.path.endsWith('/set-config'))
      await w2.handler(r.req, r.res)
      eq(`set-config: ${k} 可写（不得再判成未知键）`, r.out.payload.ok, true)
    }
    eq('set-config: 白名单仍拒绝真未知键', CCw.validateConfigPatch({ nope: 1 }).ok, false)
  }

  // ── 行为级：直接驱动 lib/config.js ────────────────────────────────
  //
  // 这一节原本全是源码文本匹配（`idxSrc.includes('…')`），2026-12-16 的变异自检
  // 证明那是假判据：把 `if (patch.autoApply === true && !(…))` 改成 `if (false)`，
  // 断言依然全绿 —— 文案还在源码里。改成行为级后每个用例都由假 ctx 驱动真函数。
  const CC = await import(pathToFileURL(join(PLUGIN, 'lib', 'config.js')).href)

  /** 造一个假 ctx：edit 写进 cells，configuration 按 cells 反应。 */
  const mkCtx = ({ inherited = {}, override = {}, editThrows = null, readBack = null, noEditor = false, entry = { options: { id: 'auto-update', name: 'dsh-auto-update' } } } = {}) => {
    const state = { cells: { ...override }, edits: [] }
    const editor = {
      configuration: () => [{ entry, inherited: { ...inherited }, override: { ...state.cells } }],
      edit: async (e, fn) => {
        if (editThrows) throw editThrows
        const next = fn({ ...state.cells }, { ...inherited })
        state.edits.push(next)
        state.cells = { ...next }
        // readBack：模拟「edit 成功但读回仍是旧值」（home patch / --config 覆盖）
        if (readBack) state.cells = { ...readBack }
      },
    }
    return {
      ctx: {
        get: (n) => (n === 'configEditor' && !noEditor ? editor : null),
        fiber: { entry },
        snapshot: { autoApply: false, noteOnly: true, intervalMinutes: 360 },
        defaults: { autoApply: false, noteOnly: true, intervalMinutes: 360, autoApplyMax: 3, autoApplyKinds: ['skill'] },
        log: { info: () => {} },
      },
      state,
    }
  }

  // ── 读：走 configEditor，且 source 标注正确 ──
  {
    const { ctx: c } = mkCtx({ inherited: { autoApply: false, noteOnly: true }, override: { autoApply: true } })
    const r = await CC.readAutoUpdateConfig(c)
    eq('config(read): source=configEditor', r.source, 'configEditor')
    eq('config(read): override 盖过 inherited', r.config.autoApply, true)
    eq('config(read): 只回传白名单键', Object.keys(r.config).every((k) => CC.CONFIG_KEYS.includes(k)), true)
    eq('config(read): 不带白名单外的键', 'concurrency' in r.config, false)

    // 没有 configEditor 时必须退快照并**说明来源**，而不是假装读到了
    const { ctx: c2 } = mkCtx({ noEditor: true })
    const r2 = await CC.readAutoUpdateConfig(c2)
    eq('config(read): 无编辑器 → source=snapshot', r2.source, 'snapshot')
    check('config(read): 无编辑器要说明原因', /configEditor 未挂载/.test(String(r2.reason)), String(r2.reason))

    // 定位不到 entry 也要退快照并说明（否则会静默返回全默认值）
    const { ctx: c3 } = mkCtx({})
    const r3 = await CC.readAutoUpdateConfig({ ...c3, fiber: { entry: null } })
    eq('config(read): 无 entry → source=snapshot', r3.source, 'snapshot')
    check('config(read): 无 entry 要说明原因', /config entry/.test(String(r3.reason)), String(r3.reason))
  }

  // ── 读：HMR 重建 fiber 后仍能按 options.id 找回同一行 ──
  // 这正是 findConfigRow 兜底分支存在的理由：写完配置后旧 entry 对象已释放。
  {
    const oldEntry = { options: { id: 'auto-update', name: 'dsh-auto-update' } }
    const newEntry = { options: { id: 'auto-update', name: 'dsh-auto-update' } }
    const rows = [{ entry: newEntry, inherited: {}, override: { autoApply: true, noteOnly: false } }]
    eq('config(findConfigRow): 身份不同时按 options.id 兜底',
      CC.findConfigRow(rows, oldEntry)?.override?.autoApply, true)
    // 不同 id 的插件不能被误认成自己
    const other = { options: { id: 'someone-else', name: 'x' } }
    eq('config(findConfigRow): 不同 id 不匹配', CC.findConfigRow(rows, other), null)
    eq('config(findConfigRow): 空行表不抛', CC.findConfigRow(null, oldEntry), null)
  }

  // ── 写：noteOnly 推导只在继承值为 true 时发生 ──
  {
    // 情形 A：noteOnly 实际是 true → 必须一起解掉，并回报 derived
    const a = mkCtx({ inherited: { autoApply: false, noteOnly: true } })
    const ra = await CC.writeAutoUpdateConfig(a.ctx, { autoApply: true })
    eq('config(write): noteOnly=true 时被推导关掉', a.state.cells.noteOnly, false)
    eq('config(write): 回报 derived.noteOnly', ra.derived?.noteOnly, false)
    check('config(write): 说明这是推导的', /只写 autoApply 一行都不会升/.test(String(ra.derivedReason)), String(ra.derivedReason))
    eq('config(write): 推导后读回应是开启', ra.config.autoApply === true && ra.config.noteOnly === false, true)

    // 情形 B：noteOnly 实际已是 false → 不得再写这个键（不钉死别人的默认值）
    const b = mkCtx({ inherited: { autoApply: false, noteOnly: false } })
    const rb = await CC.writeAutoUpdateConfig(b.ctx, { autoApply: true })
    eq('config(write): noteOnly 已是 false 时不写该键', 'noteOnly' in (b.state.edits[0] || {}), false)
    eq('config(write): 不回报 derived', rb.derived, undefined)

    // 情形 C：用户显式传了 noteOnly → 尊重用户，不推导
    const cc = mkCtx({ inherited: { autoApply: false, noteOnly: true } })
    await CC.writeAutoUpdateConfig(cc.ctx, { autoApply: true, noteOnly: true })
    eq('config(write): 显式 noteOnly 不被覆盖', cc.state.cells.noteOnly, true)
  }

  // ── 写：最小化落盘，不把默认值一起钉住 ──
  {
    const d = mkCtx({ inherited: { autoApply: false, noteOnly: false, intervalMinutes: 360, autoApplyMax: 3 } })
    await CC.writeAutoUpdateConfig(d.ctx, { autoApply: true })
    const wrote = d.state.edits[0] || {}
    eq('config(write): 只写被改的键', Object.keys(wrote).join(','), 'autoApply')
    eq('config(write): 不把 intervalMinutes 抄进 profile', 'intervalMinutes' in wrote, false)
  }

  // ── 写：写完必须读回复验；读回仍关闭要报 ok:false ──
  // 这是变异 3 存活的那条。readBack 模拟 home patch / --config 覆盖。
  {
    const e = mkCtx({ inherited: { autoApply: false, noteOnly: false }, readBack: { autoApply: false, noteOnly: true } })
    const re = await CC.writeAutoUpdateConfig(e.ctx, { autoApply: true })
    eq('config(write): 写后读回仍关闭 → ok:false', re.ok, false)
    check('config(write): 说明是「写了但没生效」',
      /配置已写入，但读回后自动升级仍是关的/.test(String(re.error)), String(re.error))
    check('config(write): 带出读回的实际值', /autoApply=false/.test(String(re.error)), String(re.error))

    // 阴性对照：读回确实生效 → 不得误报失败
    const okc = mkCtx({ inherited: { autoApply: false, noteOnly: false } })
    const rok = await CC.writeAutoUpdateConfig(okc.ctx, { autoApply: true })
    eq('config(write): 读回生效时 ok 不为 false', rok.ok === false, false)
  }

  // ── 写：edit 抛错要原样带出，不能吞成「成功」 ──
  {
    const f = mkCtx({ editThrows: new Error('HMR transactions cannot be nested') })
    const rf = await CC.writeAutoUpdateConfig(f.ctx, { autoApply: true })
    eq('config(write): edit 抛错 → ok:false', rf.ok, false)
    check('config(write): 带出原始错误', /HMR transactions cannot be nested/.test(String(rf.error)), String(rf.error))
  }

  // ── 校验：validateConfigPatch 的每条拒绝都要点名 ──
  {
    eq('config(validate): 非对象 → 拒绝', CC.validateConfigPatch('x').ok, false)
    eq('config(validate): 数组 → 拒绝', CC.validateConfigPatch([]).ok, false)
    eq('config(validate): 空对象 → 拒绝', CC.validateConfigPatch({}).ok, false)
    check('config(validate): 未知键点名', /evil/.test(String(CC.validateConfigPatch({ evil: 1 }).error)),
      String(CC.validateConfigPatch({ evil: 1 }).error))
    eq('config(validate): 合法 patch 通过', CC.validateConfigPatch({ autoApply: true }).ok, true)
    eq('config(validate): 字符串 true 不当真值', CC.validateConfigPatch({ autoApply: 'true' }).patch.autoApply, false)
    eq('config(validate): 负数 intervalMinutes 拒绝', CC.validateConfigPatch({ intervalMinutes: -1 }).ok, false)
    eq('config(validate): NaN intervalMinutes 拒绝', CC.validateConfigPatch({ intervalMinutes: 'abc' }).ok, false)
    eq('config(validate): intervalMinutes=0 允许（=关定时）', CC.validateConfigPatch({ intervalMinutes: 0 }).ok, true)
    eq('config(validate): autoApplyMax=0 拒绝', CC.validateConfigPatch({ autoApplyMax: 0 }).ok, false)
    eq('config(validate): autoApplyKinds 非数组拒绝', CC.validateConfigPatch({ autoApplyKinds: 'skill' }).ok, false)
    eq('config(validate): 未知 kind 点名', /skillz/.test(String(CC.validateConfigPatch({ autoApplyKinds: ['skillz'] }).error)), true)
    eq('config(validate): 合法 kind 去重', CC.validateConfigPatch({ autoApplyKinds: ['skill', 'skill'] }).patch.autoApplyKinds.join(','), 'skill')
  }

  // ── 源码护栏：唯一剩下的一条文本检查 ──
  // 别的都可以用行为证伪；这一条不行 ——「不自己写 profile patch」的正确行为
  // 是**不发生**，无法从返回值观察到，只能查源码。它不替代上面任何用例。
  {
    const idxSrc = readFileSync(join(PLUGIN, 'index.js'), 'utf8')
    const cfgSrc = readFileSync(join(PLUGIN, 'lib', 'config.js'), 'utf8')
    check('config: 不直接写 cordis.patch.yml',
      !/writeFile(Sync)?\([^)]*cordis\.patch\.yml/.test(idxSrc + cfgSrc), '发现直接写 profile patch 的代码')
    check('config: 定时轮用 configCtx 现读（不是裸 cfg）',
      idxSrc.includes('readAutoUpdateConfig(configCtx)'), '定时轮若读闭包，改配置后行为不会变')
  }
}

// ══════════════════════════════════════════════════════════════════════
// 5b. record-source：把人工确认的来源钉进 upstreams.json
// 5c. 内容指纹：record-source 记下 sha 后，judge 必须按指纹判而不是猜
// ══════════════════════════════════════════════════════════════════════

section('内容指纹判定（四分支）')

{
  // 这一节必须跑在**隔离的 DSH_HOME** 里：recordManualSource 的落点是
  //   join(DSH_HOME, 'auto-update', 'upstreams.json')
  // 而 DSH_HOME 在模块加载时就求值（`process.env.DSH_HOME || homedir()/.dsh`）。
  // 上一版没隔离，门禁往用户真实账本写了一条 `__gate_fp__`（已清理）。env 只能在
  // spawn 前设置，而 probe.js 在本进程里早已 import 过 —— 所以放进子进程跑。
  const dir = join(tmpdir(), 'au-gate-fp-' + process.pid)
  const home = join(dir, 'home')
  mkdirSync(join(home, 'auto-update'), { recursive: true })
  mkdirSync(join(dir, 'skill'), { recursive: true })
  const BODY = '---\nname: gate-probe\n---\n\n# gate probe\n\n固定正文，供指纹比对。\n'
  writeFileSync(join(dir, 'skill', 'SKILL.md'), BODY, 'utf8')

  const script = join(dir, 'probe.mjs')
  const libUrl = pathToFileURL(join(PLUGIN, 'lib')).href
  writeFileSync(script, `
const P = ${JSON.stringify(libUrl)} + '/'
const { recordManualSource, loadOverrides } = await import(P + 'probe.js')
const { judge } = await import(P + 'update.js')
const { normalizeSkillBody } = await import(P + 'skill-source.js')
const { createHash } = await import('node:crypto')
const { readFileSync } = await import('node:fs')

const h = (t) => createHash('sha256').update(t, 'utf8').digest('hex')
const NL = String.fromCharCode(10)

// judge 在算 sha 之前会先 normalizeSkillBody —— 记进账本的 sha 也必须是**归一后**
// 的正文，否则 recordedUpSha 永远对不上 normalize(upNow)，每一行都误报「上游变了」。
// 这正是第一次跑这节时的真实失败：bothSame 被报成 outdated。
const SKILL_RAW = readFileSync(process.argv[2] + '/skill/SKILL.md', 'utf8')
const LOCAL = normalizeSkillBody(SKILL_RAW)
const UP_RAW = ('上游正文，与本地不同' + NL).repeat(30)
const UP = normalizeSkillBody(UP_RAW)
const NAME = '__gate_fp__'

// 每个 case 都把 ledger 重置成「确认时两侧 = (localSha, upSha)」，
// 再让此后的上游正文是 upNow —— 于是四种组合可以精确构造。
const setup = (localSha, upSha) => recordManualSource(NAME, {
  repo: 'o/r', path: 'p/SKILL.md', localSha, upSha, ackAt: '2026-12-11T00:00:00Z' })
const ctx = (upNow) => ({ overrides: loadOverrides().map, cache: null, ttlMs: 0,
  force: true, profile: 'desktop', sourceBudget: { max: 0, used: 0 },
  deps: { fetchCandidateBody: async () => upNow } })

const entry = { name: NAME, kind: 'skill', dir: process.argv[2] + '/skill' }
const rows = {}
const go = async (label, localSha, upSha, upNow) => {
  setup(localSha, upSha)
  const r = await judge(entry, ctx(upNow))
  rows[label] = { state: r.state, basis: r.basis || null, note: String(r.note || '') }
}

await go('bothSame',   h(LOCAL), h(LOCAL), LOCAL)      // 确认为「与上游一致」，两侧都没变
await go('forkSame',   h(LOCAL), h(UP), UP_RAW)        // 确认时本来就不同（本地改过），此后两侧都没变
await go('upChanged',  h(LOCAL), h(UP), UP_RAW + 'x')   // 本地没变、上游变了
await go('locChanged', h(UP),    h(UP), UP_RAW)         // 本地变了、上游没变
await go('bothChanged',h(UP),    h(UP), UP_RAW + 'y')   // 两侧都变
await go('noBody',     h(LOCAL), h(UP), null)           // 上游取不到

// 旧条目没有指纹：必须退回相似度判据而不是崩。
recordManualSource(NAME, { repo: 'o/r', path: 'p/SKILL.md', localSha: null, upSha: null })
const legacy = await judge(entry, ctx(LOCAL))
rows.legacy = { state: legacy.state, basis: legacy.basis || null }

process.stdout.write(JSON.stringify(rows))
`, 'utf8')

  const { execFileSync } = await import('node:child_process')
  let rows = {}
  try {
    rows = JSON.parse(execFileSync(process.execPath, [script, dir], {
      env: { ...process.env, DSH_HOME: home }, encoding: 'utf8', timeout: 120000,
    }))
  } catch (e) {
    check('指纹: 子进程跑通', false, String(e.stderr || e.message).slice(0, 300))
  }

  eq('指纹/两侧都没变 → current', rows.bothSame?.state, 'current')
  eq('指纹/两侧都没变 → basis=content', rows.bothSame?.basis, 'content')
  eq('指纹/确认时就不一致 → 仍是 current', rows.forkSame?.state, 'current')
  // 「确认后没变」不等于「与上游一致」：这条必须说清，否则用户以为跑的是原版。
  eq('指纹/确认时就不一致 → note 点明本地是改过的', /本来就不一致|自有分支/.test(rows.forkSame?.note || ''), true)
  eq('指纹/与上游一致时 → note 说逐字相同', /逐字相同/.test(rows.bothSame?.note || ''), true)
  eq('指纹/上游变了 → outdated', rows.upChanged?.state, 'outdated')
  eq('指纹/上游变了 → 原因说清「本地未改」', /本地未改|本地没有改过/.test(rows.upChanged?.note || ''), true)
  eq('指纹/本地变了 → current（不覆盖用户改动）', rows.locChanged?.state, 'current')
  eq('指纹/本地变了 → 原因点明是本地手改', /你自己的改动|不会被覆盖/.test(rows.locChanged?.note || ''), true)
  eq('指纹/两侧都变 → unknown（交人工）', rows.bothChanged?.state, 'unknown')
  eq('指纹/两侧都变 → risk=high', rows.bothChanged?.note?.includes('diff'), true)
  eq('指纹/上游取不到 → 不谎报 current', rows.noBody?.state !== 'current', true)
  eq('指纹/旧条目无指纹 → 退回相似度判据（不崩）', ['current', 'unknown', 'outdated'].includes(rows.legacy?.state), true)

  // 回归守卫：门禁绝不能写用户真实账本（上一版就是在这里出的事）。
  const realLedger = join(process.env.USERPROFILE || process.env.HOME || '', '.dsh', 'auto-update', 'upstreams.json')
  let realKeys = []
  try { realKeys = Object.keys((JSON.parse(readFileSync(realLedger, 'utf8')) || {}).servers || {}) } catch {}
  const leaked = realKeys.filter((k) => k.startsWith('__gate'))
  // 数组相等不能用 ===（每次都是新数组）—— 比成字符串。
  eq('指纹: 门禁不写用户真实账本', leaked.join(','), '')

  rmSync(dir, { recursive: true, force: true })
}

// ══════════════════════════════════════════════════════════════════════
// ══════════════════════════════════════════════════════════════════════
// 5d. audit() 必须是纯计算：不能用子集调用改写用户可见的 last-audit.json
// ══════════════════════════════════════════════════════════════════════

section('audit() 不写用户状态')

{
  // 2026-12-11 的真实事故：我用 4 条样本跑探针，audit() 内部无条件
  // saveLastAudit(result)，把用户的 last-audit.json 从 342 行覆盖成 4 行。
  // 判据：源码里 audit() 函数体内不得出现 saveLastAudit 调用。
  const src = readFileSync(join(PLUGIN, 'lib', 'update.js'), 'utf8')
  const fnStart = src.indexOf('export async function audit(')
  check('pure: 找到 audit() 定义', fnStart > 0, String(fnStart))
  // 函数体到文件末尾之间找 saveLastAudit —— audit 是最后一个导出函数。
  const body = src.slice(fnStart)
  // 允许出现的是「定义与导出」那一处（在文件前部），函数体内不得有调用。
  const callInBody = /\bsaveLastAudit\s*\(/.test(body)
  eq('pure: audit() 内不落盘', callInBody, false)
  // 但落盘能力必须还在（真实路径 doAudit → finaliseAudit 用它）。
  check('pure: saveLastAudit 仍被导出', /export const saveLastAudit/.test(src), true)
  // 并且真实路径确实还在写 —— 否则「不落盘」会变成「永远不落盘」。
  const idx = readFileSync(join(PLUGIN, 'index.js'), 'utf8')
  check('pure: finaliseAudit 仍然落盘', /saveLastAudit\(result\)/.test(idx), true)
}

// ══════════════════════════════════════════════════════════════════════
// 6. sidecar 合并（不能首命中即停）
// ══════════════════════════════════════════════════════════════════════

section('skill sidecar 合并')

{
  const root = mkdtempSync(join(tmpdir(), 'gate-sidecar-'))
  try {
    // 复刻 binary-analysis 的真实形态：_meta.json 在前但没有 source，
    // _skill_meta.json 才有 source.type='local'。首命中即停会丢掉后者。
    writeFileSync(join(root, '_meta.json'), JSON.stringify({ slug: 'sk', version: '1.0.0', ownerId: 'x' }))
    writeFileSync(join(root, '_skill_meta.json'), JSON.stringify({
      name: 'sk', version: '1.0.0',
      source: { type: 'local', path: 'C:/x', repo: '' },
      installedVia: 'local-copy',
    }))
    const { meta, files } = SS.readSkillSidecars(root, (p) => existsSync(p), (p) => readFileSync(p, 'utf8'))
    eq('sidecar: 两个文件都读到了', files.length, 2)
    eq('sidecar: slug 来自 _meta.json', meta.slug, 'sk')
    eq('sidecar: source.type 来自 _skill_meta.json（后写覆盖）', meta.source?.type, 'local')
    eq('sidecar: installedVia 也在', meta.installedVia, 'local-copy')

    // 阴性对照：只有一个文件时不能凭空造出 source
    const only = mkdtempSync(join(tmpdir(), 'gate-sidecar2-'))
    try {
      writeFileSync(join(only, '_meta.json'), JSON.stringify({ slug: 'z' }))
      const r2 = SS.readSkillSidecars(only, (p) => existsSync(p), (p) => readFileSync(p, 'utf8'))
      eq('sidecar: 只有 _meta.json 时没有 source', r2.meta.source, undefined)
      eq('sidecar: 只记了一个文件', r2.files.length, 1)
    } finally { rmSync(only, { recursive: true, force: true }) }
  } finally { rmSync(root, { recursive: true, force: true }) }
}

// ══════════════════════════════════════════════════════════════════════
// 7. frontmatter / 正文引用提取
// ══════════════════════════════════════════════════════════════════════

section('skill-source 文本提取')

{
  eq('frontmatter: repository 取 owner/repo',
    SS.repoFromFrontmatter('---\nname: x\nrepository: https://github.com/foo/bar.git\n---\nbody'),
    'foo/bar')
  eq('frontmatter: 短形式也认',
    SS.repoFromFrontmatter('---\nhomepage: owner/name\n---\n'), 'owner/name')
  eq('frontmatter: 没有则 null', SS.repoFromFrontmatter('# no frontmatter'), null)
  // 阴性对照：frontmatter 里无关的 github 链接不该被当成 repository
  eq('frontmatter: 无关行不误取',
    SS.repoFromFrontmatter('---\nname: x\n---\nsee https://github.com/a/b'), null)

  const refs = SS.reposReferencedIn('uses https://github.com/a/b and https://github.com/c/d.git and https://github.com/a/b again')
  eq('正文引用: 去重', refs.length, 2)
  check('正文引用: 剥 .git', refs.includes('c/d'), JSON.stringify(refs))
}

// ══════════════════════════════════════════════════════════════════════
// 8. skill 来源判定四档（阳性 + 阴性对照）
// ══════════════════════════════════════════════════════════════════════
// 8.5 第 2.7 档：网页搜索（用户 2026-12-11：「找不到来源就用浏览器搜」）
// ══════════════════════════════════════════════════════════════════════

section('skill 来源：第 2.7 档网页搜索')

{
  const WEB = await import(pathToFileURL(join(PLUGIN, 'lib', 'web-source.js')).href)
  const longMd = '# Skill\n\n' + 'This paragraph exists so the local body is long enough to compare. '.repeat(4) + '\n'
  const alienMd = '# Different\n\n' + 'Completely unrelated text about kubernetes autoscaling and helm charts. '.repeat(4) + '\n'

  // ── repoFromUrl：URL → 仓库坐标 ───────────────────────────────────
  eq('web: blob URL 取到文件路径',
    JSON.stringify(WEB.repoFromUrl('https://github.com/o/r/blob/main/skills/x/SKILL.md')),
    JSON.stringify({ repo: 'o/r', path: 'skills/x/SKILL.md' }))

  // `/tree/<ref>` 是**目录**，不是文件。2026-12-12 我把它当文件路径，
  // 于是去下载一个必然 404 的 URL，把「路径不存在」污染成「仓库不是上游」。
  const treeHit = WEB.repoFromUrl('https://github.com/o/r/tree/main/skills')
  eq('web: tree URL 只取仓库，不取路径', treeHit.path, null)
  eq('web: tree URL 仍取到仓库', treeHit.repo, 'o/r')

  eq('web: raw.githubusercontent 解析',
    JSON.stringify(WEB.repoFromUrl('https://raw.githubusercontent.com/o/r/HEAD/skills/x/SKILL.md')),
    JSON.stringify({ repo: 'o/r', path: 'skills/x/SKILL.md' }))

  // 非仓库页：trending / topics / 搜索结果页都不是 DSL 里的来源。
  // 不排掉它们，「搜到了 8 条」会变成「搜到了 8 个候选」，全是噪声。
  for (const u of [
    'https://github.com/trending',
    'https://github.com/topics/skills',
    'https://github.com/search?q=skill',
    'https://example.com/o/r',
  ]) {
    eq('web: 非仓库页不解析 ' + u, WEB.repoFromUrl(u), null)
  }

  // .git 尾巴与查询串都要剥掉 —— 否则拼出来的 raw 地址必然 404。
  eq('web: .git 尾巴被剥掉',
    JSON.stringify(WEB.repoFromUrl('https://github.com/o/r.git')),
    JSON.stringify({ repo: 'o/r', path: null }))
  eq('web: 查询串被剥掉',
    JSON.stringify(WEB.repoFromUrl('https://github.com/o/r/blob/main/a.md?plain=1')),
    JSON.stringify({ repo: 'o/r', path: 'a.md' }))

  // ── candidatesFromSources：去重 + 不重复展开 ────────────────────────
  const withExact = WEB.candidatesFromSources([
    { url: 'https://github.com/o/r/blob/main/skills/x/SKILL.md', title: '' },
    { url: 'https://github.com/o/r/tree/main', title: '' },
    { url: 'https://github.com/p/q', title: '' },
  ], 'x')
  check('web: 候选去重后含 o/r 与 p/q',
    withExact.some((c) => c.repo === 'o/r') && withExact.some((c) => c.repo === 'p/q'),
    JSON.stringify(withExact.map((c) => c.repo + ':' + c.path)))

  // 确切路径已经给出时不该再猜路径：同仓库猜 3 条只多 3 次必然 404 的请求
  // （这条在 2026-12-12 首跑就是 FAIL —— 拿到 8 条而不是 5 条）。
  const orCandidates = withExact.filter((c) => c.repo === 'o/r')
  eq('web: 已给确切路径的仓库不再展开', orCandidates.length, 1)

  // ── searchSkillOnWeb 三态必须可区分 ───────────────────────────────
  // 没有注入 = 这条路没接上，不是「搜了没有」。
  const noSvc = await WEB.searchSkillOnWeb({ name: 'x' }, {})
  eq('web: 没注入搜索服务 → unreachable', noSvc.unreachable, true)
  eq('web: 没注入搜索服务 → 无候选', noSvc.candidates.length, 0)

  const boom = await WEB.searchSkillOnWeb({ name: 'x' }, { webSearch: async () => { throw new Error('boom') } })
  eq('web: 搜索抛错 → unreachable', boom.unreachable, true)
  check('web: 搜索抛错的原因里带原文', /boom/.test(boom.reason), boom.reason)

  // 搜到了、解析不出仓库：这是**查过后**的否定，不能记成 unreachable。
  const noise = await WEB.searchSkillOnWeb({ name: 'x' }, {
    webSearch: async () => ({ sources: [{ url: 'https://example.com/a', title: '' }] }),
  })
  eq('web: 有结果但无仓库 → 不是 unreachable', noise.unreachable, false)
  eq('web: 有结果但无仓库 → 无候选', noise.candidates.length, 0)

  // 查询词必须带引号：实测 `cad` 这类短词不加引号会返回一堆 CAD 软件官网。
  // **不能带 `site:`**：2026-12-12 实测本机 ddg provider 不识别该操作符，
  // `"audit-loop" SKILL.md site:github.com` 返回的全是词典与百科页（cambridge /
  // iciba / 百度百科 / 知乎），一个仓库都没有；同样的词去掉 `site:` 换成 `github`
  // 就能返回真实仓库，甚至精确到 blob URL。
  let seenQuery = ''
  let calls = 0
  const ok = await WEB.searchSkillOnWeb({ name: 'my-skill' }, {
    webSearch: async (q) => {
      calls += 1
      seenQuery = q
      return { sources: [{ url: 'https://github.com/o/r/blob/main/my-skill/SKILL.md' }] }
    },
  })
  check('web: 查询词带引号强制精确匹配', /"my-skill"/.test(seenQuery), seenQuery)
  check('web: 查询词不带 site: 操作符', !/site:/.test(seenQuery), seenQuery)
  check('web: 首查词用 github 而不用 site:', /\bgithub\b/.test(seenQuery), seenQuery)
  eq('web: 首查命中就不再发第二次搜索', calls, 1)
  eq('web: 正常命中 → 有候选', ok.candidates.length, 1)
  eq('web: 正常命中 → 不是 unreachable', ok.unreachable, false)

  // 首查没命中时的第二级措辞：必须真的再查一次（否则「降级」是空话）。
  const tried = []
  const ladder = await WEB.searchSkillOnWeb({ name: 'ladder-skill' }, {
    webSearch: async (q) => {
      tried.push(q)
      if (tried.length === 1) return { sources: [{ url: 'https://example.com/a', title: '' }] }
      return { sources: [{ url: 'https://github.com/lad/der/blob/main/skills/ladder-skill/SKILL.md' }] }
    },
  })
  eq('web: 首查无命中会再查一次', tried.length, 2)
  eq('web: 两级查询措辞不同', tried[0] === tried[1] ? 'same' : 'differ', 'differ')
  eq('web: 二次查询也能命中', ladder.candidates.length, 1)
  eq('web: 二次命中取到仓库', ladder.candidates[0]?.repo, 'lad/der')

  // 两级都没结果时最多只查两次 —— 不能无限降级烧请求。
  const pointless = []
  const noneAtAll = await WEB.searchSkillOnWeb({ name: 'nowhere-xyz' }, {
    webSearch: async (q) => { pointless.push(q); return { sources: [] } },
  })
  eq('web: 全无结果时最多查两次', pointless.length, 2)
  eq('web: 全无结果 → 不是 unreachable', noneAtAll.unreachable, false)

  // ── repoCoordInTitle：标题里蹭到的坐标不能被整串当仓库名 ─────────
  // 实测 markdownregistry.com 的标题是
  // `audit-loop (wolverin0/claude-skills): SKILL.md skill`，把整串拼进
  // `https://github.com/<title>` 会得到一条必然 404 的 URL。
  eq('web: 裸 owner/repo 标题被采用', WEB.repoCoordInTitle('blader/humanizer'), 'blader/humanizer')
  eq('web: 括号里的 owner/repo 被取出',
    WEB.repoCoordInTitle('audit-loop (wolverin0/claude-skills): SKILL.md skill'), 'wolverin0/claude-skills')
  eq('web: 散文标题不产出坐标', WEB.repoCoordInTitle('Humanize AI text with #1 AI humanizer'), '')
  // 空格分隔的真实标题形态必须**采用**：`GitHub - blader/humanizer: ...`
  // 与 `blader/humanizer` 是同一回事。所以「a b/c d 里的 b/c」被取出来不是缺陷，
  // 而是这条启发式必须付的代价 —— 取错了也是去 fetch 一个 404 路径，
  // 成本是三次请求，收益是真实标题能被采用。
  eq('web: 被空格包围的 owner/repo 也要采用', WEB.repoCoordInTitle('a b/c d'), 'b/c')
  eq('web: 真实 GitHub 标题形态', WEB.repoCoordInTitle('GitHub - blader/humanizer: Agent skill'), 'blader/humanizer')
  // 但**不能**把一个带空格的多段散文凑成坐标：斜杠两侧必须是单段。
  eq('web: 多段散文不产出坐标', WEB.repoCoordInTitle('see https://example.com/a for details'), '')
  eq('web: 空标题不产出坐标', WEB.repoCoordInTitle(''), '')
  const badTitle = WEB.candidatesFromSources([
    { url: 'https://markdownregistry.com/a/art_x', title: 'audit-loop (wolverin0/claude-skills): SKILL.md skill' },
  ], 'audit-loop')
  eq('web: 聚合站标题只取真实仓库坐标', badTitle.length > 0 ? badTitle[0].repo : '', 'wolverin0/claude-skills')
  const proseOnly = WEB.candidatesFromSources([
    { url: 'https://example.com/x', title: 'Humanize AI text with #1 AI humanizer' },
  ], 'humanizer')
  eq('web: 散文标题不造出候选', proseOnly.length, 0)

  // ── 接进 resolveSkillSource 后：命中 / 不像 两条分支 ────────────────
  const webFetch = (bodies) => async (url) => {
    const u = String(url)
    const hit = Object.entries(bodies).find(([k]) => u.includes(k))
    const body = hit ? hit[1] : ''
    return hit
      ? { ok: true, status: 200, json: async () => ({}), arrayBuffer: async () => Buffer.from(body, 'utf8') }
      : { ok: false, status: 404, json: async () => ({}), arrayBuffer: async () => Buffer.alloc(0) }
  }

  // 网页搜到唯一候选，正文与本地一致 → found，且 registry 标成 web-search
  // （面板据此把「网页搜来的」与「sidecar 声明的」分开显示）。
  const webHit = await SS.resolveSkillSource({ name: 'uniq-web', meta: null, md: longMd }, {
    token: null,
    fetchImpl: webFetch({ 'uniq-web/SKILL.md': longMd }),
    webSearchFn: async () => ({ sources: [{ url: 'https://github.com/o/web/blob/main/skills/uniq-web/SKILL.md' }] }),
  })
  eq('web: 正文一致 → found', webHit.verdict, 'found')
  eq('web: 命中的 repo', webHit.repo, 'o/web')
  eq('web: registry 标成 web-search', webHit.registry, 'web-search')

  // 网页搜到候选但正文完全不像 → 不能钉成来源。
  // 这条是阴性对照：如果第 2.7 档「只要搜到就算命中」，它会立刻变成 found。
  const webMiss = await SS.resolveSkillSource({ name: 'uniq-web', meta: null, md: longMd }, {
    token: null,
    fetchImpl: webFetch({ 'uniq-web/SKILL.md': alienMd }),
    webSearchFn: async () => ({ sources: [{ url: 'https://github.com/o/web/blob/main/skills/uniq-web/SKILL.md' }] }),
  })
  check('web: 正文不像 → 不判 found', webMiss.verdict !== 'found', `verdict=${webMiss.verdict} reason=${webMiss.reason}`)
  eq('web: 正文不像 → 不写 repo', webMiss.repo, null)

  // 候选正文全部取不到 → unknown，且理由必须说「没读到」而不是「不像」。
  // 这两种说法在证据上完全不同：一个是网络，一个是判定。
  const webUnreach = await SS.resolveSkillSource({ name: 'uniq-web', meta: null, md: longMd }, {
    token: null,
    fetchImpl: async () => ({ ok: false, status: 500, json: async () => ({}), arrayBuffer: async () => Buffer.alloc(0) }),
    webSearchFn: async () => ({ sources: [{ url: 'https://github.com/o/web/blob/main/skills/uniq-web/SKILL.md' }] }),
  })
  eq('web: 正文全取不到 → unknown', webUnreach.verdict, 'unknown')
  check('web: 全取不到的理由说「取不到」不说「不像」',
    /取不到/.test(webUnreach.reason) && !/不够像/.test(webUnreach.reason), webUnreach.reason)

  // 网页搜索没命中时，理由要保留到最终 unknown 里 —— 否则用户永远看不到
  // 「浏览器也搜过了」，会以为程序根本没试过这条路。
  const webNone = await SS.resolveSkillSource({ name: 'nowhere', meta: null, md: 'no links here' }, {
    token: 't',
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ items: [] }), arrayBuffer: async () => Buffer.alloc(0) }),
    webSearchFn: async () => ({ sources: [] }),
  })
  eq('web: 全都没命中 → unknown', webNone.verdict, 'unknown')
  check('web: 最终理由里带网页搜索那一路', /网页搜索/.test(webNone.reason), webNone.reason)

  // ── 猌测路径全 404：是事实，不能把链路捶断 ─────────
  // 2026-12-12 真机：网页搜索从 8 条来源里解析出 4 个候选（同一仓库的
  // 四条猜测路径），全部 404，结果直接返回 unknown，**第 3 档
  // GitHub code search 根本没跑** —— 而那一档才是唯一能给出真实路径的。
  // 猜测路径本来就该大量 404，不能让它把整条链路捶断。
  const allGoneFetch = (url) => {
    const u = String(url)
    if (u.includes('/search/code')) {
      return { ok: true, status: 200, json: async () => ({ items: [{ repository: { full_name: 'real/upstream' }, path: 'skills/allgone/SKILL.md' }] }), arrayBuffer: async () => Buffer.alloc(0) }
    }
    // 真实上游的正文：必须能取到。否则第 3 档自己也被 404 挡住，
    // 这条用例就不是在测「全 404 后继续往下走」，而是在测「404 传播」。
    if (u.includes('real/upstream')) {
      return { ok: true, status: 200, json: async () => ({}), arrayBuffer: async () => Buffer.from(longMd, 'utf8') }
    }
    // 网页搜索给出的猜测路径：一律 404。
    return { ok: false, status: 404, json: async () => ({}), arrayBuffer: async () => Buffer.alloc(0) }
  }
  const allGone = await SS.resolveSkillSource({ name: 'allgone', meta: null, md: longMd }, {
    token: 't',
    fetchImpl: allGoneFetch,
    webSearchFn: async () => ({
      sources: [
        { url: 'https://github.com/fake/one/blob/main/skills/allgone/SKILL.md' },
        { url: 'https://github.com/fake/two/blob/main/allgone/SKILL.md' },
      ],
    }),
  })
  eq('web: 猜测路径全 404 时仍要走到第 3 档（不能直接 unknown）',
    allGone.verdict, 'found')
  eq('web: 全 404 后由第 3 档钉出真实上游', allGone.repo, 'real/upstream')
  // 全 404 的**事实**必须在最终否定结论里可见。
  // 注意：`_webNote` 只拼进 unknown 分支，成功分支不带它 ——
  // 所以这里必须造一个「第 3 档也没命中」的场景。
  const allGoneUnknownFetch = (url) => {
    const u = String(url)
    if (u.includes('/search/code')) {
      // 第 3 档被限流：不是 404，也不是命中。
      return { ok: false, status: 403, json: async () => ({}), arrayBuffer: async () => Buffer.alloc(0) }
    }
    return { ok: false, status: 404, json: async () => ({}), arrayBuffer: async () => Buffer.alloc(0) }
  }
  const allGoneUnknown = await SS.resolveSkillSource({ name: 'allgone', meta: null, md: longMd }, {
    token: 't',
    fetchImpl: allGoneUnknownFetch,
    webSearchFn: async () => ({
      sources: [{ url: 'https://github.com/fake/one/blob/main/skills/allgone/SKILL.md' }],
    }),
  })
  eq('web: 第 3 档也没命中时结论仍是 unknown', allGoneUnknown.verdict, 'unknown')
  check('web: 全 404 的事实留在最终理由里',
    /404/.test(String(allGoneUnknown.reason)), allGoneUnknown.reason)
  check('web: 全 404 的理由不说「本机网络重置」',
    !/网络间歇性重置|ECONNRESET/.test(String(allGoneUnknown.reason)), allGoneUnknown.reason)

  // 阴性对照：网页搜索抛错（不是 404）时仍应当继续往下走，
  // 但不能把「报错」说成「404」。
  const boomWeb = await SS.resolveSkillSource({ name: 'allgone', meta: null, md: longMd }, {
    token: 't',
    fetchImpl: allGoneFetch,
    webSearchFn: async () => { throw new Error('provider down') },
  })
  eq('web: 网页搜索抛错也不能挡住第 3 档', boomWeb.verdict, 'found')
  check('web: 搜索抛错的原因不被写成 404', !/404/.test(String(boomWeb.reason)), boomWeb.reason)

  // 阴性对照：不注入 webSearchFn 时，这块逻辑必须完全不参与。
  const noWeb = await SS.resolveSkillSource({ name: 'nowhere', meta: null, md: 'no links here' }, {
    token: 't',
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ items: [] }), arrayBuffer: async () => Buffer.alloc(0) }),
  })
  check('web: 没注入时理由里不提网页搜索', !/网页搜索/.test(noWeb.reason), noWeb.reason)
}

// ══════════════════════════════════════════════════════════════════════

section('skill 来源判定')

{
  // 第 1 档：sidecar 说 local → 必须是 local（不是 unknown）
  const local = await SS.resolveSkillSource({
    name: 'x', meta: { source: { type: 'local', path: 'C:/x' }, installedVia: 'local-copy' }, md: '',
  }, { token: null, fetchImpl: async () => { throw new Error('不该联网') } })
  // 真机教训（2026-12-11）：`_skillhub_meta.json` 写的是 `"source": "skillhub"`
  // —— **字符串**不是对象。原实现只认对象，于是 20 个市场来源的 skill 被当成
  // 「没有 sidecar」继续去 GitHub 反查（`aihot` 因此被判成 ambiguous）。
  // 这条断言锁住「市场来源必须先于 GitHub 反查被认出来」。
  const mk = await SS.resolveSkillSource(
    { name: 'aihot', meta: { slug: 'aihot', version: '0.1.1', source: 'skillhub' }, md: '' },
    { token: null })
  eq('来源: sidecar source 是字符串 skillhub → market', mk.verdict, 'market')
  eq('来源: market 带上 registry', mk.registry, 'skillhub')
  check('来源: market 给出可点开的 URL', typeof mk.url === 'string' && mk.url.includes('/skills/aihot'), 'url=' + mk.url)
  check('来源: market 不把 registry 当 repo', mk.repo === null)

  // 阴性对照：字符串 source 但值是未知 registry 时，仍报 market 却不编 URL。
  const mkUnknown = await SS.resolveSkillSource(
    { name: 'x', meta: { source: 'some-local-thing' }, md: '' }, { token: null })
  eq('来源: 已知市场之外仍报 market', mkUnknown.verdict, 'market')
  eq('来源: 未知 registry 不编 URL', mkUnknown.url, null)

  // 阴性对照：source 是对象时不得被字符串分支截走。
  const objSrc = await SS.resolveSkillSource(
    { name: 'y', meta: { source: { type: 'local', path: 'C:/x' } }, md: '' }, { token: null })
  eq('来源: source 是对象仍走 local 档', objSrc.verdict, 'local')

  eq('来源: sidecar local → local', local.verdict, 'local')
  check('来源: local 的 reason 提到 installedVia', /local-copy/.test(local.reason), local.reason)

  // 第 1 档变体：sidecar 带 repo → found
  const found = await SS.resolveSkillSource({
    name: 'x', meta: { source: { type: 'github', repo: 'o/r', branch: 'main' } }, md: '',
  }, { token: null, fetchImpl: async () => { throw new Error('不该联网') } })
  eq('来源: sidecar repo → found', found.verdict, 'found')
  eq('来源: sidecar repo 取出来', found.repo, 'o/r')

  // 第 2 档：frontmatter
  const fm = await SS.resolveSkillSource({
    name: 'x', meta: null, md: '---\nrepository: a/b\n---\n',
  }, { token: null, fetchImpl: async () => { throw new Error('不该联网') } })
  eq('来源: frontmatter → found', fm.verdict, 'found')
  eq('来源: frontmatter 的 repo', fm.repo, 'a/b')

  // 第 3 档的夹具：搜索返回命中列表，内容通道按 URL 返回**真实正文**。
  //
  // ⚠ 这个夹具必须同时提供 `json` 和 `arrayBuffer`：来源反查现在对**每一个**
  // 候选都要验正文可取（`architecture-analysis` 的唯一命中的是一条 404 死链，
  // 不验就把它钉成来源）。只给 `json` 的老夹具会让内容通道抛错、判定降级成
  // unknown —— 曾经让这份门禁冒出 5 条假红。
  const searchStub = (items, bodies = {}) => async (url) => {
    const u = String(url)
    if (u.includes('search/code')) {
      return { ok: true, status: 200, json: async () => ({ items, arrayBuffer: async () => Buffer.alloc(0) }) }
    }
    const hit = Object.entries(bodies).find(([k]) => u.includes(k))
    const body = hit ? hit[1] : ''
    return { ok: true, status: 200, json: async () => ({}), arrayBuffer: async () => Buffer.from(body, 'utf8') }
  }

  // A body long enough for content comparison (pickByContent needs >= 80 chars).
  const localMd = '# Skill\n\n' + 'This paragraph exists so the local body is long enough to compare. '.repeat(4) + '\n'
  const otherMd = '# Different\n\n' + 'Completely unrelated text about kubernetes autoscaling and helm charts. '.repeat(4) + '\n'

  // 第 3 档：GitHub 唯一命中，且正文可取
  const gh = await SS.resolveSkillSource({ name: 'uniq-skill', meta: null, md: localMd }, {
    token: 't',
    fetchImpl: searchStub(
      [{ repository: { full_name: 'o/r' }, path: 'skills/uniq-skill/SKILL.md' }],
      { 'skills/uniq-skill/SKILL.md': localMd },
    ),
  })
  eq('来源: GitHub 唯一命中 → found', gh.verdict, 'found')
  eq('来源: GitHub 命中的 repo', gh.repo, 'o/r')

  // 第 3 档：唯一命中但正文取不到 → unknown（索引里有、实际没有，不能钉）
  const gh404 = await SS.resolveSkillSource({ name: 'dead-skill', meta: null, md: localMd }, {
    token: 't',
    fetchImpl: async (url) => (String(url).includes('search/code')
      ? { ok: true, status: 200, json: async () => ({ items: [{ repository: { full_name: 'o/dead' }, path: 'skills/dead-skill/SKILL.md' }] }) }
      : { ok: false, status: 404, json: async () => ({}), arrayBuffer: async () => Buffer.alloc(0) }),
  })
  eq('来源: 唯一命中但 404 → unknown', gh404.verdict, 'unknown')
  eq('来源: 死链不写进 repo', gh404.repo, null)

  // 第 3 档：多个仓库、内容都不像 → ambiguous，且必须把候选列出来
  const amb = await SS.resolveSkillSource({ name: 'dup', meta: null, md: localMd }, {
    token: 't',
    fetchImpl: searchStub(
      [
        { repository: { full_name: 'o/one' }, path: 'skills/dup/SKILL.md' },
        { repository: { full_name: 'o/two' }, path: 'skills/dup/SKILL.md' },
      ],
      { 'skills/dup/SKILL.md': otherMd },
    ),
  })
  eq('来源: 两个仓库内容都不像 → ambiguous', amb.verdict, 'ambiguous')
  eq('来源: ambiguous 带候选', amb.candidates.length, 2)

  // 同一个仓库的多份镜像 → 收敛成一条（不是 ambiguous）
  const mirror = await SS.resolveSkillSource({ name: 'mir', meta: null, md: localMd }, {
    token: 't',
    fetchImpl: searchStub(
      [
        { repository: { full_name: 'o/one' }, path: 'skills/mir/SKILL.md' },
        { repository: { full_name: 'o/one' }, path: 'plugins/foo/skills/mir/SKILL.md' },
      ],
      { 'skills/mir/SKILL.md': localMd },
    ),
  })
  eq('来源: 同仓库多镜像 → found', mirror.verdict, 'found')
  eq('来源: 取路径最浅的那条', mirror.path, 'skills/mir/SKILL.md')

  // 第 4 档：401（没 token）必须说「限流/凭证」而不是「没搜到」
  const denied = await SS.resolveSkillSource({ name: 'q', meta: null, md: 'no links here' }, {
    token: null,
    fetchImpl: async () => ({ ok: false, status: 401, json: async () => ({}) }),
  })
  eq('来源: 401 → unknown', denied.verdict, 'unknown')
  check('来源: 401 的 reason 说明是 HTTP 失败', /HTTP 401/.test(denied.reason), denied.reason)

  // 第 4 档：正文有引用但搜不到 → unknown + 弱候选
  const weak = await SS.resolveSkillSource({ name: 'w', meta: null, md: 'see https://github.com/u/v' }, {
    token: 't',
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ items: [] }) }),
  })
  eq('来源: 只有正文引用 → unknown', weak.verdict, 'unknown')
  eq('来源: 弱候选被标 weak', weak.weak, true)
  eq('来源: 弱候选有 1 条', weak.candidates.length, 1)
}

// ══════════════════════════════════════════════════════════════════════
// 9. token 解析：三处来源都试，且不把空串当真
// ══════════════════════════════════════════════════════════════════════

section('GitHub token 解析')

{
  const home = mkdtempSync(join(tmpdir(), 'gate-token-'))
  try {
    const exists = (p) => existsSync(p)
    const readText = (p) => readFileSync(p, 'utf8')

    // 三处都没有 → null
    eq('token: 全都没有 → null', SS.findGithubToken(home, exists, readText), null)

    // 只有 auth.json
    mkdirSync(join(home, '.dsh', 'overall-mcp'), { recursive: true })
    writeFileSync(join(home, '.dsh', 'overall-mcp', 'github-auth.json'), JSON.stringify({ token: 'from-auth-json' }))
    eq('token: 从 github-auth.json 取', SS.findGithubToken(home, exists, readText), 'from-auth-json')

    // credentials.yaml 也能取（auth.json 删掉后）
    rmSync(join(home, '.dsh', 'overall-mcp', 'github-auth.json'))
    writeFileSync(join(home, '.dsh', '.credentials.yaml'), 'GITHUB_TOKEN: "from-yaml"\nOTHER: x\n')
    eq('token: 从 .credentials.yaml 取', SS.findGithubToken(home, exists, readText), 'from-yaml')

    // 空值不能当真
    writeFileSync(join(home, '.dsh', '.credentials.yaml'), 'GITHUB_TOKEN: ""\n')
    eq('token: 空串 → null（阴性对照）', SS.findGithubToken(home, exists, readText), null)
  } finally { rmSync(home, { recursive: true, force: true }) }
}

// ══════════════════════════════════════════════════════════════════════
// 10. actions：status / toggle / remove 的行为
// ══════════════════════════════════════════════════════════════════════

section('actions 行为')

{
  const root = mkdtempSync(join(tmpdir(), 'gate-actions-'))
  try {
    const skillDir = join(root, 'myskill')
    mkdirSync(skillDir, { recursive: true })
    writeFileSync(join(skillDir, 'SKILL.md'), '# x')

    const calls = { apply: 0, audit: 0 }
    const actions = createActions({
      cfg: {},
      ctx: {},
      // 第三个行带 enabled:false，第四个行**没有** enabled 字段 —— 两者必须能区分：
      // 前者是「宿主说它已停用」，后者是「读不到权威来源」。合并成同一个值，
      // 面板就会对着一条真停用的 MCP 显示「在跑」。
      doAudit: async () => { calls.audit += 1; return { at: 'now', total: 4, tally: { outdated: 1 }, rows: [{ name: 'a', kind: 'mcp', state: 'outdated', local: '1', latest: '2', remedy: { auto: 'npm-global', command: 'npm i -g a' }, enabled: true }, { name: 'b', kind: 'skill', state: 'local-only', local: null, latest: null, remedy: null }, { name: 'c', kind: 'mcp', state: 'current', local: '1', latest: '1', remedy: null, enabled: false }, { name: 'd', kind: 'mcp', state: 'unknown', local: null, latest: null, remedy: null }] } },
      doApply: async () => { calls.apply += 1; return { applied: [{ name: 'a', ok: true }], manual: [], heldByBlocked: [], restartRequired: true, note: 'done' } },
      summarise: () => 'summary-text',
      loadLastAudit: () => ({ at: '2026-12-11T00:00:00Z', total: 2, tally: { outdated: 1 }, rows: [{ state: 'outdated' }, { state: 'local-only' }] }),
      pluginManagerOf: () => null,
      skillRoots: () => [root],
    })

    // status：只读盘上快照
    const st = actions.status()
    eq('status: audited', st.audited, true)
    eq('status: outdated 计数', st.outdated, 1)
    eq('status: 不联网（doAudit 没被调）', calls.audit, 0)

    // audit：会把行裁成面板需要的形状
    const audit = await actions.audit({ force: false, type: 'all' })
    eq('audit: 调了一次 doAudit', calls.audit, 1)
    eq('audit: 带 summary', audit.summary, 'summary-text')
    const row0 = audit.rows[0]
    eq('audit: autoKind 透传', row0.autoKind, 'npm-global')
    eq('audit: command 透传', row0.command, 'npm i -g a')
    check('audit: 不带 upstream 之外的诊断字段',
      row0.pushed === undefined && row0.size_kb === undefined)

    // enabled 三态：true / false / 缺失→null。2026-12-11 真机发现的缺陷：
    // last-audit.json 原始行有 29 条带 enabled，但经过这里投影后一条都不剩，
    // 面板的 `row.enabled === false` 恒假 —— 已停用的 MCP 永远显示成「在跑」。
    eq('audit: enabled:true 透传', audit.rows[0]?.enabled, true)
    eq('audit: enabled:false 透传（面板据此显示「已停用」）', audit.rows[2]?.enabled, false)
    eq('audit: 缺少 enabled → null（读不到权威来源的诚实降级）', audit.rows[3]?.enabled, null)
    check('audit: 不会把缺失的 enabled 伪造为 true',
      audit.rows[3]?.enabled !== true)

    // apply：手动路径不受 kinds 过滤
    const ap = await actions.apply({ names: null, type: 'all' })
    eq('apply: 调了一次 doApply', calls.apply, 1)
    eq('apply: restartRequired 透传', ap.restartRequired, true)

    // toggle：没有 pluginManager 时必须报错而不是静默成功
    const tg = await actions.toggle({ name: 'p', kind: 'plugin', enabled: true })
    eq('toggle: 没有 PluginManager → ok:false', tg.ok, false)
    check('toggle: 说明缺服务', /PluginManager/.test(String(tg.error)))

    // toggle：不支持的 kind
    const tg2 = await actions.toggle({ name: 'p', kind: 'weird', enabled: true })
    eq('toggle: 不支持 kind → ok:false', tg2.ok, false)

    // remove skill：归档 SKILL.md，**不是**改目录名、也不是删除。
    //
    // 这里曾是三条错判据（via='rename' / 原目录已不在 / 留下改名后的目录），
    // 它们描述的是旧实现 —— 而旧实现根本不生效：宿主的 `discoverRoot` 对目录
    // 条目把 locator 写死成 `join(entry.path,'SKILL.md')`，skill 名字又取自
    // frontmatter，改目录名之后 `<新名>/SKILL.md` 照样被扫到、照样按原名注册。
    // 现在改判据去盯真正让 skill 消失的那一个动作。
    const rm1 = await actions.remove({ name: 'myskill', kind: 'skill' })
    eq('remove: skill 成功', rm1.ok, true)
    eq('remove: via=archive-skill-md', rm1.via, 'archive-skill-md')
    check('remove: 目录本身还在（归档，不是删目录）', existsSync(skillDir))
    check('remove: 原名下的 SKILL.md 已不在（宿主扫不到 = 真的消失）',
      !existsSync(join(skillDir, 'SKILL.md')))
    const left = readdirSync(skillDir).filter((n) => n.startsWith('SKILL.md.removed-'))
    eq('remove: 原目录里留下可恢复的归档文件', left.length, 1)

    // 阴性对照：不存在的 skill
    const rm2 = await actions.remove({ name: 'nope', kind: 'skill' })
    eq('remove: 不存在的 skill → ok:false', rm2.ok, false)

    // 阴性对照：plugin 但没有 PluginManager
    const rm3 = await actions.remove({ name: 'p', kind: 'plugin' })
    eq('remove: 没有 PluginManager 的 plugin → ok:false', rm3.ok, false)
  } finally { rmSync(root, { recursive: true, force: true }) }
}

// ══════════════════════════════════════════════════════════════════════
// 11. 客户端源码约束（静态检查，但每条都有反例意义）
// ══════════════════════════════════════════════════════════════════════

section('client.js 约束')

{
  const src = readFileSync(join(PLUGIN, 'client.js'), 'utf8')
  const bridgeSrc = readFileSync(join(PLUGIN, 'lib', 'bridge.js'), 'utf8')

  check('client: 用 __ModuleLoader__.load 注册',
    src.includes('window.__ModuleLoader__.load'))
  check('client: id 等于包名',
    src.includes("id: '@local/dsh-auto-update'"))
  // **每个 state 都必须有标签。** 状态词表是「结论」这唯一的对外表达，
  // 少一格就会让面板显示原始英文标识（如裸 `diverged`）而不是人话。
  //
  // 2026-12-15：`diverged` 是新加的（原先这批行被报成 `local-only`，「本地自有」，
  // 与同一行里的 `source.repo` 自相矛盾）。加状态时最容易漏的就是这一格 ——
  // 漏了不会报错，面板只是把英文标识直接印给用户，所以必须有断言盯着。
  for (const st of ['outdated', 'current', 'broken', 'local-only', 'diverged', 'market', 'delegated', 'blocked', 'unknown']) {
    check(`client: STATE_LABEL 有 ${st}`, new RegExp(`'${st}':\\s*'[^']+'`).test(src))
    check(`client: STATE_COLOR 有 ${st}`, new RegExp(`'${st}':\\s*'var\\(--dsw`).test(src))
  }
  // 新 state 必须同时出现在计数初始对象与筛选按钮里，否则要么计数漏、要么筛不出来。
  check('client: counts 初始对象含 diverged',
    /'local-only': 0, diverged: 0,/.test(src))
  check('client: 筛选按钮含 diverged',
    /\['diverged', `本地领先 \$\{counts\.diverged\}`\]/.test(src))
  // 「标为自研」按钮不得出现在有上游坐标的行上 —— 点了会把假事实写进 sidecar。
  // 这条断言原来盯的是一个**内联表达式**（`SELF_MADE_VERDICTS.has(src.verdict) &&
  // !src.repo && !src.path`）。判据被抽成 `canMarkSelfMade()` 之后，那段文本不再存在，
  // 断言就恒红 —— 但真正的约束（没有上游坐标才可标为自研）仍然成立，只是换了形态。
  // 判据要跟着**行为**走，不跟着文本走：这里断言函数存在、内部仍同时判 repo 与 path。
  check('client: 有 canMarkSelfMade 单一判据入口',
    /const canMarkSelfMade = \(src, row\) => \{/.test(src))
  check('client: 标为自研受「有无上游坐标」约束（函数体同时判 repo 与 path）',
    (() => {
      const i = src.indexOf('const canMarkSelfMade = (src, row) => {')
      if (i < 0) return false
      const body = src.slice(i, i + 600)
      return /hasRepo/.test(body) && /hasPath/.test(body) && /return !hasRepo && !hasPath/.test(body)
    })(), 'body check')
  check('client: 没有 require 任何 @deepseek-ai 客户端包',
    !/require\(['"]@deepseek-ai\//.test(src))
  check('client: 没有写 document.body',
    !src.includes('document.body'))
  check('client: 没有用 iframe',
    !/<iframe/i.test(src))
  check('client: BRIDGE_PATH 与 host 侧逐字一致',
    src.includes("const BRIDGE_PATH = '/api/dsh-auto-update'") &&
    bridgeSrc.includes("export const BRIDGE_PATH = '/api/dsh-auto-update'"))

  // 真机教训（2026-12-11）：`webServer.register` 的 path 是与 url.pathname 逐字
  // 比较的，pathname 恒以 `/` 开头。少了前导斜杠 → 注册不抛错、探针 ok:true，
  // 但**永远不会命中**，面板请求一律落到宿主兜底 401。所以这条必须有独立断言：
  // 光比对两份常量字符串是否相等，两边一起写错就一起过。
  // 真机教训（2026-12-11）：`apply` 里用到的每个 ctx.<service> 都必须在
  // factory 返回的 `inject` 里声明，否则服务不注入、apply 抛错、整块面板空白。
  // 这类不匹配 `node --check` 查不出来（语法完全合法），只能静态比对。
  {
    const a = src.indexOf('apply(ctx) {')
    const body = a < 0 ? '' : src.slice(a, a + 12000)
    const used = [...new Set([...body.matchAll(/ctx\.([A-Za-z_][A-Za-z0-9_]*)/g)].map((m) => m[1]))]
    const decl = (src.match(/inject: \[([^\]]*)\]/) || [, ''])[1]
      .split(',').map((x) => x.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean)
    const missing = used.filter((u) => u !== 'effect' && !decl.includes(u))
    check('client: apply 用到的服务都在 inject 里声明', missing.length === 0,
      'missing=' + JSON.stringify(missing) + ' declared=' + JSON.stringify(decl))
    check('client: 声明了 sidebarRight（openTab 用）', decl.includes('sidebarRight'))

    // ── 自动更新开关：这一块必须真的存在且接在正确的地方 ─────────────
    //
    // 背景（这是本插件最初「没有自动更新功能」的完整原因）：内核会按 intervalMinutes
    // 定时跑审计，闸是 `autoApply && !noteOnly`，而 profile 里 autoApply 恒为 false
    // ——**面板上没有任何入口能改它**。于是功能在内核里通、在界面上不存在，用户只能
    // 看到「有更新」而永远等不到自动升级。下面每条都盯着这条链上的一环。
    check('client: 有自动更新开关组件', src.includes('function AutoUpdateSwitch('))
    check('client: 开关挂在面板页头', /h\(AutoUpdateSwitch,\s*\{/.test(src))
    check('client: 挂了 onToggleAutoUpdate', src.includes('onToggle: onToggleAutoUpdate'))
    check('client: 开面板时读配置（callBridge config）',
      src.includes("callBridge('config', {})"), '不读就不知道当前是开还是关')
    check('client: 开关写 set-config 且只发 autoApply',
      /callBridge\('set-config',\s*\{\s*autoApply:/.test(src),
      '应只发 autoApply，别把 panel 的本地推测一起写盘')

    // 三条「不能骗人」的显示纪律 —— 每条都对应一个用户已经见过的症状。
    check('client: 开关按 autoApply && !noteOnly 判开（两个闸一起看）',
      /const on = cfg\.config\?\.autoApply === true && cfg\.config\?\.noteOnly !== true/.test(src),
      '只看 autoApply 会把「开关开了却不升级」显示成已开启')
    check('client: source!=configEditor 时禁用开关',
      /const readOnly = cfg\.source !== 'configEditor'/.test(src) && /disabled: cfgBusy \|\| readOnly/.test(src),
      '只读源上让用户点开关＝点一个不会生效的按钮')
    check('client: 推导出的 noteOnly 要显示出来', src.includes('cfg.derived'),
      'Host 会顺手关掉 noteOnly，不说出来用户会以为被谁改过')
    check('client: 写后未生效要显示原因', /r\.ok === false/.test(src) && src.includes('cfgError'),
      '写完不生效必须当场说，不能等用户下次来看「怎么没反应」')

    // 开关样式必须带 token 兜底 —— 宿主的按钮底座已调过，自绘色块要在深浅
    // 两主题都能看见。2026-12-11 用户报「白色的按钮」就是漏兜底导致的。
    check('client: 开关样式用 business-primary 且带兜底',
      /cfgSwitchOn:[\s\S]{0,320}state-business-primary, #4176e6\)/.test(src),
      '缺兜底会让声明失效，浏览器套用原生白底')

    // 阴性对照：**开关自己**不得用原生 checkbox（宿主按钮底座已统一，自绘方块要在
    // 深浅两主题各调一遍）。判据只取 AutoUpdateSwitch 的函数体 —— client.js:1216
    // 另有一个合法的筛选 checkbox，全局扫会把它当成本开关的违规（第一次就这么假红了一回）。
    {
      const a = src.indexOf('function AutoUpdateSwitch(props)')
      const b2 = a < 0 ? -1 : src.indexOf('function AutoUpdatePanel(props)', a)
      const body = a < 0 ? '' : src.slice(a, b2 < 0 ? a + 4000 : b2)
      check('client: 开关自己不用原生 checkbox',
        body.length > 0 && !/type:\s*'checkbox'/.test(body),
        body.length === 0 ? '找不到 AutoUpdateSwitch 函数体' : '开关函数体里出现 checkbox')
      // 正向：开关必须是 button（有 disabled 语义），不是 span/div 伪按钮 ——
      // 伪按钮拿不到键盘焦点，也没法用 disabled 表达只读态。
      // 别用「h('button', {…disabled: 之间不超过 N 字符」这种距离判据 —— 中间隔着
      // 注释与 style，窗口定小了就会假红（第一次定 200 字符就是这么红的）。
      // 判据只关心两件独立的事：是 button，且 body 里出现 disabled。
      check('client: 开关是 button 不是伪按钮',
        body.includes("h('button'") && body.includes('disabled:'),
        'button=' + body.includes("h('button'") + ' disabled=' + body.includes('disabled:'))
      // 只读态必须真的落到 DOM 上，不能只算一次变量。
      check('client: 只读态落到 disabled 属性', /disabled:\s*cfgBusy\s*\|\|\s*readOnly/.test(body))
    }
    check('client: 声明了 sidebarRightTabs（register 用）', decl.includes('sidebarRightTabs'))
  }

  check('bridge: 每条路由 path 都以 / 开头（否则永不命中）',
    routes.every((r) => typeof r.path === 'string' && r.path.startsWith('/')),
    'paths=' + JSON.stringify(routes.map((r) => r.path)))
  check('client: 注册了 sidebar.right.pane.tab',
    src.includes("'sidebar.right.pane.tab'"))
  check('client: 用 sidebarRightTabs.register 声明 tab 类型',
    src.includes('sidebarRightTabs.register'))
  check('client: 有错误边界（否则崩了整个槽位空白）',
    src.includes('getDerivedStateFromError'))
  // 样式只用 token，不写死颜色（#fff 用于品牌底上的白字，属例外且已注释）
  const literalColors = [...src.matchAll(/['"](?:#[0-9a-fA-F]{3,8}|rgb\(|hsl\()/g)]
  check('client: 几乎没有写死颜色', literalColors.length <= 2, `找到 ${literalColors.length} 处`)

  // ── 声明先于使用（TDZ 护栏）─────────────────────────────────────────────
  //
  // `node --check` 只查语法，查不出 TDZ：它是运行期错误，只在真实渲染时抛。
  //
  // 第一例（2026-12-12）：往 `runApply` 里插「复验证据」块时把 `parts.push(...)`
  // 插在 `const parts = []` 之前 → 点「更新」立刻
  // `ReferenceError: Cannot access 'parts' before initialization`。
  //
  // 第二例（2026-12-15，整个面板白屏）：`selectShown` 的依赖数组写成
  // `}, [shown])`，而 `const shown` 在它 **213 行之后**才声明。依赖数组是
  // **每次渲染都立即求值**的实参（不是回调体，不等到点击才跑），所以不是
  // 「点了才崩」，而是**面板一挂载就崩**，报
  // `Cannot access 'shown' before initialization`，整块 UI 变成错误页。
  // 上一版护栏只认 `X.push(` 一种形态，对这种形状完全瞎 —— 这条回归就是这么漏的。
  //
  // 现在的判据覆盖两类，且只认**代码里的真实引用**（注释/字符串里的裸词不算）：
  //   A. `const X = []` 之后的 `X.push(`
  //   B. 任意 `const X = ...` 在**更早**的 hook 依赖数组 `}, [..X..])` 里被引用
  {
    const bad = []

    // A. 累计器
    for (const decl of src.matchAll(/const ([A-Za-z_$][\w$]*)\s*=\s*\[\]/g)) {
      const name = decl[1]
      const pushRe = new RegExp('\\b' + name + '\\.push\\(', 'g')
      for (const use of src.matchAll(pushRe)) {
        if (use.index < decl.index) bad.push('push:' + name)
      }
    }

    // B. 依赖数组里的前向引用
    //
    // 只取「同缩进层的 const」当声明表：组件内的局部量统一 6 空格缩进，
    // 写进依赖数组的也正是这些名字。更深缩进的块内局部量不可能出现在
    // 外层的依赖数组里，纳入反而会制造假阳性。
    const declAt = new Map()
    for (const d of src.matchAll(/^      const ([A-Za-z_$][\w$]*)\s*=/gm)) {
      if (!declAt.has(d[1])) declAt.set(d[1], d.index)
    }
    // 依赖数组：`}, [a, b])` / `], [a])` 两种收尾写法都覆盖。
    for (const dep of src.matchAll(/\}[,)]?\s*\[([^\]\n]*)\]\)/g)) {
      const names = dep[1].split(',').map((x) => x.trim()).filter(Boolean)
      for (const n of names) {
        if (!declAt.has(n)) continue
        if (declAt.get(n) > dep.index) bad.push('dep:' + n)
      }
    }
    check('client: 先声明后使用（无 TDZ：累计器与依赖数组）',
      bad.length === 0, JSON.stringify([...new Set(bad)]))
  }

  // ── 行为级：两个分支都透传 needsManualStep / heldByKind（2026-12-12）──────
  //
  // 30 条可更新项全进了 needsManualStep（`auto === 'never'` 且 `command === null`，
  // 本地 git checkout / 裸二进制）。`index.js` 收好了它们，但 `lib/actions.js` 的
  // **两个** return 分支原本都没透传：dry-run 只给一句「见 needsManualStep」而那个
  // 键不存在；真执行连提都不提。第一次修只改 dry-run，探针立刻抓到 real 分支 FAIL。
  //
  // ⚠ 上一版判据是「源码里出现 >= 4 次」+「正则匹配 heldByKind ? {...}」——
  // 变异自检（删掉真执行分支的透传）后门禁仍 PASS 292 / FAIL 0，**两条全瞎**。
  // 注释里出现也算数、dry-run 一处写了就满足。所以改成**行为级**：注入假
  // doApply，看两个分支的**响应对象**里到底有没有这些键。
  {
    const probe = join(HERE, 'probe_needsmanual2.mjs')
    const { execFileSync } = await import('node:child_process')
    let probeOk = false
    let probeOut = ''
    try {
      probeOut = execFileSync(process.execPath, [probe], {
        cwd: PLUGIN, encoding: 'utf8', timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'],
      })
      probeOk = /ALL PASS/.test(probeOut)
    } catch (e) {
      probeOut = String((e && (e.stdout || e.message)) || e)
    }
    check('actions: 两个分支都透传 needsManualStep（行为级探针）', probeOk,
      probeOk ? '' : probeOut.slice(-400))
  }

  // ── skill 必须存在可执行的自动更新形态（2026-12-12 真机事故）─────────────
  //
  // 用户原话「目前没有自动更新功能」。真机：339 行里 outdated=30，
  // 而这 30 条**一条也执行不了** —— 25 条 skill 全被判 auto='never'，
  // 连 repo+path 都拿到了却硬编码成不可执行。修法是新增 auto:'skill-raw'。
  //
  // ⚠ 上一版判据只查源码里有没有 `auto: 'skill-raw'` 字面量，被变异自检杀死：
  // 把 `canRaw = Boolean(...)` 改成 `canRaw = false` 后，字面量还在、
  // 三元结构也没动，判据照样绿。所以现在跑两个探针：
  //   · probe_skill_raw.mjs      —— 静态 + **canRaw 的取值来源**必须真的是 repo+path
  //   · probe_skill_raw_e2e.mjs  —— 真网络端到端（本机对 raw.githubusercontent.com
  //                                 按时间窗口掐线，所以没读到正文时按 SKIP 处理，
  //                                 只有「读到正文却仍给 never」才算 FAIL）
  {
    const { execFileSync } = await import('node:child_process')
    const runProbe = (file, timeoutMs = 120000) => {
      const p = join(HERE, file)
      if (!existsSync(p)) return { ok: false, out: '缺文件 ' + file }
      try {
        const out = execFileSync(process.execPath, [p], {
          cwd: PLUGIN, encoding: 'utf8', timeout: timeoutMs, stdio: ['ignore', 'pipe', 'pipe'],
        })
        return { ok: /ALL PASS/.test(out), out }
      } catch (e) {
        const out = String((e && (e.stdout || e.message)) || e)
        // e2e 探针在网络没通时会打 SKIP 并 exit 0；能走到这里的都是真失败。
        return { ok: /ALL PASS/.test(out), out }
      }
    }

    const staticProbe = runProbe('probe_skill_raw.mjs', 60000)
    check('skill-raw: 判定侧与执行侧都接上了（静态探针）', staticProbe.ok,
      staticProbe.ok ? '' : staticProbe.out.slice(-400))

    const e2e = runProbe('probe_skill_raw_e2e.mjs', 180000)
    // 「网络没取得正文」不等于代码错：探针会打 SKIP 字样后正常退出。
    // 只有真的读到正文、却仍然给 auto=never 才算回归。
    const skipped = /SKIP /.test(e2e.out)
    const NAME = 'skill-raw: 真机审计能给出可执行的 remedy（端到端）'
    // 三态而不是二态：SKIP 既不能算 PASS（那是在没取证的情况下宣布通过），
    // 也不能算 FAIL（那是把网络抖动判成代码回归）。单独记账，汇总里明写。
    if (skipped) SKIP.push([NAME, (e2e.out.match(/SKIP[^\n]*/) || ['网络未取到正文'])[0]])
    else check(NAME, e2e.ok, e2e.ok ? '' : e2e.out.slice(-400))
  }

  // ── 两端白名单必须一致（2026-12-12 真机事故）────────────────────────────
  //
  // `client.js` 的 LEGACY_AUTO_SHAPED 注释亲口承诺「必须与 lib/update.js 的
  // isAutoShaped 逐字一致，gate 会比对两边」—— 但事实上 gate 没做这件事。
  // 后果：给 isAutoShaped 加了 skill-raw 却忘了同步白名单，gate 全绿，
  // 而真实后果是「刷新页面但没重启 DSH」时 25 条 skill 的更新按钮全部消失
  // （走 staleHost 回退分支 → canAuto=false → 按钮不渲染）。
  //
  // 判定方式必须是**解析出集合再逐项比**，不能查字面量：
  // 「一边有、另一边没有」恰恰是字面量检查漏掉的情形。
  {
    const updSrc = readFileSync(join(PLUGIN, 'lib', 'update.js'), 'utf8')
    const cliSrc = readFileSync(join(PLUGIN, 'client.js'), 'utf8')

    // isAutoShaped 的函数体：抓所有 `auto === '...'`
    const shapedBody = /export function isAutoShaped\(auto\)\s*\{([\s\S]*?)\n\}/.exec(updSrc)
    const shaped = new Set([...(shapedBody ? shapedBody[1] : '').matchAll(/auto\s*===\s*'([^']+)'/g)].map((m) => m[1]))
    check('isAutoShaped 解析出非空集合', shaped.size > 0, 'n=' + shaped.size + ' ' + [...shaped].join(','))

    // LEGACY_AUTO_SHAPED 的 new Set([...]) 内容：先去注释行，再取所有引号串。
    // 上一版我写成三层 filter/join/match 嵌套，其中一处把原串与过滤后的字符串
    // 混用 —— 判据代码必须一眼看得懂，否则下次改它的人会改错。
    const legacyBody = /const LEGACY_AUTO_SHAPED = new Set\(\[([\s\S]*?)\]\)/.exec(cliSrc)
    const legacyNoComment = (legacyBody ? legacyBody[1] : '')
      .split('\n')
      .filter((ln) => !/^\s*\/\//.test(ln))
      .join('\n')
    const legacy = new Set([...legacyNoComment.matchAll(/'([^']+)'/g)].map((m) => m[1]))
    check('LEGACY_AUTO_SHAPED 解析出非空集合', legacy.size > 0, 'n=' + legacy.size + ' [' + [...legacy].join(',') + ']')

    const onlyHost = [...shaped].filter((x) => !legacy.has(x))
    const onlyClient = [...legacy].filter((x) => !shaped.has(x))
    check('两端形态一致（Host 有的 Client 也有）', onlyHost.length === 0, 'client 缺: ' + onlyHost.join(',') || '')
    check('两端形态一致（Client 有的 Host 也有）', onlyClient.length === 0, 'host 缺: ' + onlyClient.join(',') || '')
  }

  // ── overflow 必须显示（2026-12-12 真机事故）──────────────────────────────
  //
  // Host 一次只跑 autoApplyMax 条（默认 3），其余进 payload.overflow。
  // 旧 client.js 里 `overflow` 只出现在 CSS（overflowY / overflow:hidden），
  // 业务字段零命中 —— 用户点「更新」看到「成功 3 条」，而屏幕上另外 20 行
  // 还是「可更新」，他会以为插件坏了。
  //
  // 判据不能只查「源码里有 overflow 字样」：CSS 里就有三处，任何变异都杀不死。
  // 必须按分支取片段，断言片段里是 `r.overflow`（业务字段）且文案表达「没做完」。
  {
    const cliSrc = readFileSync(join(PLUGIN, 'client.js'), 'utf8')

    // ① dry-run 分支：从 `if (dryRun)` 到 `return` 之间
    const drySeg = (/if \(dryRun\) \{([\s\S]*?)return\b/.exec(cliSrc) || [])[1] || ''
    check('dry-run 分支可定位', drySeg.length > 100, 'len=' + drySeg.length)
    check('dry-run 分支报 r.overflow', /r\.overflow/.test(drySeg),
      '片段里没找到 r.overflow')
    check('dry-run 的 overflow 文案说明本次不动', /超出每轮上限/.test(drySeg),
      '需要写明「本次不动」，只说「另有 N 条」会被读成排队中')
    // 阴性对照：CSS 的 overflowY 不得被误判成业务字段
    check('dry-run 分支没有把 CSS overflowY 当业务字段',
      !/overflowY/.test(drySeg), '片段里出现 overflowY 说明取错位置了')

    // ② 真执行分支：从 `const parts = []` 到 `setNotice(` 之间
    const realSeg = (/const parts = \[\]([\s\S]*?)setNotice\(/.exec(cliSrc) || [])[1] || ''
    check('真执行分支可定位', realSeg.length > 200, 'len=' + realSeg.length)
    check('真执行分支报 r.overflow', /r\.overflow/.test(realSeg),
      '片段里没找到 r.overflow')
    check('真执行的 overflow 文案说明未处理完',
      /超出每轮上限未处理/.test(realSeg),
      '必须明确「未处理」，否则「另有 N 条」会被读成已完成')
    check('真执行的 overflow 文案给出继续操作',
      /再点一次/.test(realSeg),
      '要告诉用户怎么继续，否则他只能反复点同一行')

    // ③ 两个分支各自有独立的 sprintf 形态（防止只改一处）
    const dryPush = (drySeg.match(/r\.overflow \|\| \[\]\)\.length/g) || []).length
    const realPush = (realSeg.match(/r\.overflow \|\| \[\]\)\.length/g) || []).length
    check('dry-run 有 overflow 守卫', dryPush === 1, 'n=' + dryPush + ' want=1')
    check('真执行有 overflow 守卫', realPush === 1, 'n=' + realPush + ' want=1')
  }

  // ── doApply 不得引用作用域外符号（2026-12-12 真机事故）──────────────────
  //
  // `skill-raw` 执行体里写了 `actions.findSkillDir(...)`，而 `actions` 是
  // apply() 里的局部量、`doApply` 是顶层函数 → 真点按钮才炸
  // `ReferenceError: actions is not defined`。dryRun 在
  // `if (dryRun || !confirm) return` 就返回，永远走不到那一行 ——
  // 试运行、静态检查、此前所有 gate 全绿。
  //
  // 判据只抓「裸标识符 + 点」的成员访问（`X.foo`）：
  //   · 对象字面量键名是 `X:`，不匹配；
  //   · 属性链 a.b.c 只取链头 a；
  //   · 先剥注释与字符串（本次事故的注释里正写着 actions.findSkillDir）。
  // 第一版我抽「所有裸标识符」，报出 42 个假阳性（键名 + 注解英文词），
  // 噪声大过信号，已废弃。
  {
    const src = readFileSync(join(PLUGIN, 'index.js'), 'utf8')
    const lines = src.split('\n')

    const defIdx = lines.findIndex((l) => /^async function doApply\s*\(/.test(l))
    check('doApply 定义可定位', defIdx >= 0, 'line=' + (defIdx + 1))

    // 形参（跨行签名，取到第一个 { 为止）
    const sigText = lines.slice(defIdx, defIdx + 3).join('\n')
    const sig = /^async function doApply\s*\(([\s\S]*?)\)\s*\{/.exec(sigText)
    const params = new Set(((sig ? sig[1] : '').match(/[A-Za-z_$][\w$]*/g) || []))
    check('doApply 形参解析成功', params.size >= 2, '[' + [...params].join(',') + ']')

    // 花括号配平取函数体
    let depth = 0, start = -1, end = -1
    for (let i = defIdx; i < lines.length; i++) {
      if (start < 0) {
        if (lines[i].indexOf('{') < 0) continue
        start = i
      }
      for (const ch of lines[i]) {
        if (ch === '{') depth++
        else if (ch === '}') depth--
      }
      if (depth === 0 && start >= 0) { end = i; break }
    }
    check('doApply 函数体配平', end > start, 'start=' + start + ' end=' + end)
    const body = lines.slice(start, end + 1).join('\n')

    // 剥注释与字符串
    const clean = body
      .replace(/\/\*[\s\S]*?\*\//g, ' ')
      .replace(/\/\/[^\n]*/g, ' ')
      .replace(/`(?:\\.|[^`\\])*`/g, '""')
      .replace(/'(?:\\.|[^'\\])*'/g, '""')
      .replace(/"(?:\\.|[^"\\])*"/g, '""')
      // 正则字面量也必须剥掉：`/HMR is disposed/i.test(...)` 里的 `i` 是标志位，
      // 不剥的话它会被当成「裸标识符 i 的成员访问」，报一条假阳性。
      // 只在不可能是除法的位置（( = , : [ ! && || return ? { ; 行首）才识别，
      // 避免把 `a / b / c` 这种除法误伤成正则而漏掉真问题。
      .replace(/(^|[(=,:\[!&|?{};]|\breturn)\s*\/(?![*/])(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\\n])+\/[gimsuy]*/g, '$1')

    // 只取「链头」：裸标识符紧跟点
    const heads = new Set()
    for (const m of clean.matchAll(/(?:^|[^.\w$])([A-Za-z_$][\w$]*)\s*\./g)) {
      heads.add(m[1])
    }

    // 函数体内自己声明的局部量（任意缩进）
    const localDecls = new Set()
    for (const m of clean.matchAll(/\b(?:const|let|var|function|class)\s+([A-Za-z_$][\w$]*)/g)) {
      localDecls.add(m[1])
    }
    for (const m of clean.matchAll(/\b(?:const|let|var)\s*[\{\[]([^\}\]]*)[\}\]]/g)) {
      for (const n of (m[1].match(/[A-Za-z_$][\w$]*/g) || [])) localDecls.add(n)
    }
    for (const m of clean.matchAll(/\bcatch\s*\(\s*([A-Za-z_$][\w$]*)/g)) localDecls.add(m[1])
    for (const m of clean.matchAll(/\(([^()]*)\)\s*=>/g)) {
      for (const n of (m[1].match(/[A-Za-z_$][\w$]*/g) || [])) localDecls.add(n)
    }
    for (const m of clean.matchAll(/\bfunction\s*[A-Za-z_$]*\s*\(([^()]*)\)/g)) {
      for (const n of (m[1].match(/[A-Za-z_$][\w$]*/g) || [])) localDecls.add(n)
    }
    for (const m of clean.matchAll(/\bfor\s*\(\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)/g)) {
      localDecls.add(m[1])
    }

    // 模块顶层：import 名 + 0 缩进声明
    const topLevel = new Set()
    for (const m of src.matchAll(/^import\s*\{([^}]*)\}\s*from/gm)) {
      for (const n of (m[1].match(/[A-Za-z_$][\w$]*/g) || [])) topLevel.add(n)
    }
    for (const m of src.matchAll(/^import\s+([A-Za-z_$][\w$]*)\s+from/gm)) {
      topLevel.add(m[1])
    }
    for (const m of src.matchAll(/^(?:const|let|var|function|class)\s+([A-Za-z_$][\w$]*)/gm)) {
      topLevel.add(m[1])
    }

    const BUILTINS = new Set([
      'Object', 'Array', 'String', 'Number', 'Boolean', 'JSON', 'Math', 'Date',
      'RegExp', 'Error', 'TypeError', 'RangeError', 'Promise', 'Map', 'Set',
      'WeakMap', 'WeakSet', 'Symbol', 'BigInt', 'Buffer', 'console', 'process',
      'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'URL',
      'URLSearchParams', 'TextEncoder', 'TextDecoder', 'fetch', 'globalThis',
      'require', 'module', 'exports', '__dirname', '__filename',
      'Number', 'String', 'Array', 'Object',
    ])

    const known = new Set([...params, ...localDecls, ...topLevel, ...BUILTINS])
    const unknown = [...heads].filter((n) => !known.has(n)).sort()
    check('doApply 不引用作用域外符号', unknown.length === 0,
      '未声明: ' + unknown.join(','))

    // 阴性对照：拿**注释原文**单独跑一遍抽取，证明剥注释真的生效。
    // 之前的写法 `!unknown.includes('actions')` 是错的：doApply 的注释里正写着
    // 「直接写 actions.findSkillDir 会 ReferenceError」，如果剥注释没生效，
    // 这条断言会跟着主判据一起红——它就不是对照，只是同一条判据的复读。
    // 真正的对照必须是独立输入：把那段注释喂进去，期望抽出空集。
    const commentProbe = '// 直接写 actions.findSkillDir 会 ReferenceError\n'
    const probeStripped = commentProbe.replace(/\/\/[^\n]*/g, ' ')
    const probeHeads2 = new Set()
    for (const m of probeStripped.matchAll(/(?:^|[^.\w$])([A-Za-z_$][\w$]*)\s*\./g)) {
      probeHeads2.add(m[1])
    }
    check('剥注释生效：注释里的 actions 抽不出来', probeHeads2.size === 0,
      '抽出 [' + [...probeHeads2].join(',') + ']')

    // 阳性对照：把裸调用真写进函数体时必须能抓到（用一条人造文本自证判据有判别力）
    const probe = 'const x = actions.findSkillDir(n)'
    const probeClean = probe.replace(/\/\/[^\n]*/g, ' ')
    const probeHeads = new Set()
    for (const m of probeClean.matchAll(/(?:^|[^.\w$])([A-Za-z_$][\w$]*)\s*\./g)) {
      probeHeads.add(m[1])
    }
    check('判据对裸 actions 有判别力',
      probeHeads.has('actions') && !known.has('actions'),
      'probe heads=[' + [...probeHeads].join(',') + ']')

    // 注入链路：host.findSkillDir 必须由两个调用点都传入。
    //
    // 为什么不能只去注释：2026-12-15 这里原先用两条 `.replace()` 手工去注释，结果
    // 在 index.js 上块注释正则删除 **0 个字符**（文件里有多行块注释与单行空块注释），
    // 而另一条把真代码吃掉，让三处注入点全被认成 n=1 —— 门禁从 FAIL 2 变成 FAIL 3。
    // 去注释是**词法问题**，只有 tokenizer 能做对，所以走 tmp/strip_comments.mjs
    // （它自带 15 条自检，含两条阳性对照）。
    // 先跑帮助库自己的自检：它 15 条断言里有 2 条阳性对照和 1 条语法错误用例。
    // 这一步不能省 —— 帮助库坏了会让上面「两处注入点」这条判据**变绿而错**，
    // 2026-12-15 已经发生过一次（正则去注释把真代码删掉，注入点全认成 n=1）。
    {
      const st = spawnSync(process.execPath, [join(ROOT, 'tmp', 'strip_comments.mjs'), '--self-test'], { encoding: 'utf8', timeout: 60000 })
      check('strip_comments.mjs 自检通过', st.status === 0,
        String(st.stdout || '').split('\n').filter((l) => l.startsWith('FAIL')).join(' | ') || String(st.stderr || '').slice(-200))
    }
    const { code: srcCode, comments } = stripCommentsCode(src)
    check('去注释用的是词法器（不是正则）', Array.isArray(comments) && comments.length > 50,
      'comments=' + (comments ? comments.length : 'n/a'))
    // 遮掉字符串/模板/正则：`"host: { fake }"` 是数据不是代码。
    const { code: srcMasked } = codeOnly(src)
    const hosts = hostInjectionSites(srcMasked)
    check('找到两处 doApply host 注入', hosts.length === 2, 'n=' + hosts.length)
    const withFind = hosts.filter((h) => /findSkillDir:/.test(h)).length
    check('两处 host 都注入了 findSkillDir', withFind === 2, 'n=' + withFind + ' want=2')
    check('执行体从 host 取 findSkillDir', /host\?\.findSkillDir/.test(src),
      '缺 host?.findSkillDir')
    // 阳性对照：真注入一句话，必须变成 3 —— 证明 n===2 不是写死的。
    {
      const injected = srcMasked.replace(
        'return finaliseAudit(result)',
        'doApply(result, cfg, { host: { findSkillDir: findSkillDirSafe } }); return finaliseAudit(result)',
      )
      check('（对照）多一处注入必须变成 3',
        injected !== srcMasked && hostInjectionSites(injected).length === 3,
        'n=' + hostInjectionSites(injected).length)
    }
    // 阴性对照：注释里再写一句假注入，必须仍只有 2 处。
    {
      const poisoned = src + '\n// 注释里的假注入 host: { findSkillDir: x }\n'
      check('注释里的 host 字面量不计入注入点',
        hostInjectionSites(codeOnly(poisoned).code).length === 2,
        'n=' + hostInjectionSites(codeOnly(poisoned).code).length)
    }
  }

  // ── doApply skill-raw 真执行单测（2026-12-12 真机事故）──────────────────
  //
  // `actions is not defined` 是运行期 ReferenceError：dryRun 在
  // `if (dryRun || !confirm) return` 就返回，永远走不到执行体，所以试运行、
  // 静态检查、此前所有 gate 全绿，只有真点按钮才炸。
  //
  // 静态作用域判据能抓「裸引用」，但抓不到「host 注入了却没真被调用」。
  // 这条判据把 doApply 真跑一遍（子进程，不碰网络与磁盘），并断言：
  //   ① 给了 host.findSkillDir → 确实被调用；
  //   ② 没给 → 返回明确错误，而不是抛 ReferenceError。
  {
    const unit = join(ROOT, 'tmp', 'test_doapply_skillraw.mjs')
    check('skill-raw 单测文件存在', existsSync(unit), unit)

    if (existsSync(unit)) {
      const r = spawnSync(process.execPath, [unit], {
        cwd: ROOT, encoding: 'utf8', timeout: 60_000,
      })
      const out = (r.stdout || '') + (r.stderr || '')

      // 非零退出 = 单测自己判定失败
      check('skill-raw 单测退出码为 0', r.status === 0,
        'status=' + r.status + ' stderr=' + (r.stderr || '').slice(0, 300))
      check('skill-raw 单测输出 ALL_PASS', /ALL_PASS/.test(out),
        out.slice(-300))

      // 最关键的一条：绝不能出现 ReferenceError（那是崩溃，不是可展示的失败）
      check('skill-raw 真执行不抛 ReferenceError',
        !/ReferenceError/.test(out), out.slice(-300))
      check('skill-raw 真执行不出现 actions is not defined',
        !/actions is not defined/.test(out), out.slice(-300))

      // 阳性证据：findSkillDir 确实被调用到（不是「碰巧没走那条分支」）
      check('skill-raw 单测证明 findSkillDir 被调用',
        /findCalls=1/.test(out), '未见 findCalls=1')
    }
  }

  // ── 每个 doApply 调用点都必须传 findSkillDir（2026-12-12 真机事故）──────
  //
  // `skill-raw` 靠 host.findSkillDir(name) 定位要写哪个 SKILL.md。
  // index.js 的两个调用点补上了，唯独漏掉 lib/actions.js:326 —— 而那条才是
  // 面板按钮真正走的路。真机每行都回「找不到 skill 目录」。
  // 「源码里有 findSkillDir」在漏传时照样绿，所以必须按调用点枚举。
  {
    const srcIndex = readFileSync(join(PLUGIN, 'index.js'), 'utf8')
    const srcActions = readFileSync(join(PLUGIN, 'lib', 'actions.js'), 'utf8')

    const sites = []
    for (const [file, text] of [['index.js', srcIndex], ['lib/actions.js', srcActions]]) {
      // 必须排除 doApply 自己的**定义行**：
      //   async function doApply(result, cfg, { confirm, only, ... })
      // 签名形状和调用一模一样（都是 doApply(a, b, {），只搜函数名会把
      // 定义当调用点，然后报「index.js:996 缺 findSkillDir」—— 那是假阳性
      // （2026-12-12 实测踩到）。调用点前面必然是 `await ` 或 `= `。
      const re = /(?:await\s+|= ?)doApply\s*\(\s*[^,]+,\s*[^,]+,\s*\{/g
      let m
      while ((m = re.exec(text)) !== null) {
        let i = text.indexOf('{', m.index + m[0].length - 1)
        if (i < 0) continue
        let depth = 0, j = i
        for (; j < text.length; j++) {
          const ch = text[j]
          if (ch === '{') depth++
          else if (ch === '}') { depth--; if (depth === 0) { j++; break } }
        }
        const lineNo = text.slice(0, m.index).split('\n').length
        sites.push({ file, line: lineNo, opts: text.slice(i, j) })
      }
    }

    check('doApply 调用点 >= 3', sites.length >= 3,
      'n=' + sites.length + ' [' + sites.map((s) => s.file + ':' + s.line).join(', ') + ']')

    // **必须先剥注释再判**：这些调用点的注释里正写着「findSkillDir 必须一起传」
    // 之类的说明文字。直接 /findSkillDir/.test(opts) 会匹配到注释 ——
    // 变异自检时把真正的 `findSkillDir` 从 host 里删掉，门禁照样全绿
    // （2026-12-12 实测踩到）。判据自己犯了它要抓的那个错。
    const stripComments = (t) => t
      .replace(/\/\*[\s\S]*?\*\//g, ' ')
      .replace(/\/\/[^\n]*/g, ' ')

    // 自证：只有注释时，剥完必须判为「没有」
    const selfProbe = stripComments(
      '// findSkillDir 必须一起传\nhost: { pluginManager: x },',
    )
    check('剥注释自证：注释里的 findSkillDir 不算数',
      !/findSkillDir/.test(selfProbe), 'probe=' + selfProbe)

    const missing = sites.filter((s) => !/findSkillDir/.test(stripComments(s.opts)))
    check('每个 doApply 调用点都传了 findSkillDir', missing.length === 0,
      '缺: ' + missing.map((s) => s.file + ':' + s.line).join(', '))

    const panelSite = sites.find((s) => s.file === 'lib/actions.js')
    check('面板按钮的调用点存在', Boolean(panelSite),
      sites.map((s) => s.file + ':' + s.line).join(', '))
    check('面板按钮的调用点传了 findSkillDir',
      Boolean(panelSite) && /findSkillDir/.test(stripComments(panelSite.opts)),
      panelSite ? 'opts=' + stripComments(panelSite.opts).slice(0, 200) : 'missing')

    check('findSkillDir 是 createActions 内的局部 const',
      /const findSkillDir = \(name\) => \{/.test(srcActions),
      '缺 const findSkillDir = (name) => {')
  }

  // package.json 的接线
  // ── 样式硬护栏（2026-12-12 用户报「白色按钮」的根因）─────────────────────
  //
  // `--dsw-alias-*` token 在 asar 里确实存在，但**当前主题不保证定义它**。
  // 一旦未定义，浏览器判定整条声明无效：`background` 失效 → 回落原生按钮外观
  // （白底灰框），而 `color` 仍走 foreground token → 浅底浅字，看起来就是一整块白。
  // 这不是样式写错，是 token 缺失，所以**每个 var() 都必须有字面兜底**。
  // 上面「几乎没有写死颜色」只限制 var() **之外**的字面色（它要求引号紧邻
  // `#`/`rgb(`，而兜底值写在 var(...) 内部），两条不冲突。
  {
    const bare = [...src.matchAll(/var\((--[\w-]+)\)/g)]
    check('client: 每个 var() 都带字面兜底（裸 var() 为 0）',
      bare.length === 0,
      'no-fallback=' + JSON.stringify([...new Set(bare.map((m) => m[1]))]))

    // 每个可点击样式块都要 appearance:none —— 少一个就是一块原生按钮外观。
    const cssAt = src.indexOf('const css = {')
    const cssBody = cssAt < 0 ? '' : src.slice(cssAt, src.indexOf('\n    }\n', cssAt))
    const noApp = []
    for (const blk of cssBody.matchAll(/^ {6}([A-Za-z_$][\w$]*):\s*\{([\s\S]*?)^ {6}\},/gm)) {
      if (blk[2].includes("cursor: 'pointer'") && !blk[2].includes("appearance: 'none'")) {
        noApp.push(blk[1])
      }
    }
    check('client: 可点击样式块都写了 appearance:none', noApp.length === 0,
      'missing=' + JSON.stringify(noApp))
  }

  const pkg = JSON.parse(readFileSync(join(PLUGIN, 'package.json'), 'utf8'))
  eq('pkg: 有 dsh.client', typeof pkg.dsh?.client, 'object')
  eq('pkg: client.platform=web', pkg.dsh.client.platform, 'web')
  check('pkg: exports 有 ./client', pkg.exports['./client'] === './client.js')
  check('pkg: files 收了 client.js', pkg.files.includes('client.js'))
  check('pkg: files 收了 lib', pkg.files.includes('lib'))
}

// ══════════════════════════════════════════════════════════════════════
// 12. Host 侧接线（静态）
// ══════════════════════════════════════════════════════════════════════

section('index.js 接线')

{
  const src = readFileSync(join(PLUGIN, 'index.js'), 'utf8')
  check('index: import 了 bridge', src.includes("from './lib/bridge.js'"))
  check('index: import 了 actions', src.includes("from './lib/actions.js'"))
  check('index: import 了 skill-source', src.includes("from './lib/skill-source.js'"))
  check('index: 用 ctx.inject 拿 webServer（可选服务）', src.includes("ctx.inject(['webServer']"))
  check('index: 用 registerBridge 挂载', src.includes('registerBridge(sctx'))
  check('index: 六个 handler 都接上了',
    ['status', 'audit', 'apply', 'toggle', 'remove', 'findSource'].every((k) => src.includes(k)))

  // ── 自动更新开关：Host 半区的接线 ─────────────────────────────────────
  //
  // 这是整条链上唯一一处**只能重启才验证**的接缝，所以判据必须在这里把两件事
  // 分开钉住：
  //   (a) index.js 把两个函数真的交给了 bridge（而不是留空让 bridge 抛
  //       `deps.readConfig is not a function` —— 2026-12-16 真机就是这个症状）；
  //   (b) 传给 lib/config.js 的 ctx 形状齐全。少一个 `fiber` 或 `defaults`，
  //       库内部会静默退回「只能用快照」，用户看到的开关就永远是只读的。
  check('index: import 了 lib/config.js 的两个函数',
    /import \{[^}]*readAutoUpdateConfig[^}]*writeAutoUpdateConfig[^}]*\} from '\.\/lib\/config\.js'/.test(src))
  check('index: bridge deps 里接了 readConfig',
    /readConfig: async \(\) => readAutoUpdateConfig\(configCtx\)/.test(src))
  check('index: bridge deps 里接了 writeConfig',
    /writeConfig: async \(patch\) => writeAutoUpdateConfig\(configCtx, patch\)/.test(src))

  {
    // 把 configCtx 那个对象字面量整段切出来，逐个键核对。
    // 按花括号深度取整段对象字面量。别用 indexOf('}', a) —— 这个字面量里有
    // `get fiber() { … }`，第一个 `}` 是那个 getter 的结尾，切出来会缺三项
    // （第一次就是这么假红的：defaults / log 报缺失，而它们明明在）。
    const a = src.indexOf('const configCtx = {')
    let lit = ''
    if (a >= 0) {
      let depth = 0
      for (let i = src.indexOf('{', a); i < src.length; i++) {
        const ch = src[i]
        if (ch === '{') depth++
        else if (ch === '}') { depth--; if (depth === 0) { lit = src.slice(a, i + 1); break } }
      }
    }
    check('index: configCtx 存在', lit.length > 0)
    for (const k of ['get:', 'fiber', 'snapshot:', 'defaults:', 'log']) {
      check(`index: configCtx 提供 ${k.replace(':', '')}`, lit.includes(k),
        lit.slice(0, 200))
    }
    // 阴性对照：`get` 必须是转发而不是把服务对象抓死 —— configEditor 是可选服务，
    // 装配期可能还没注册；抓死了就永远拿不到。
    check('index: configCtx.get 是延迟转发（装配期不抓服务）',
      /get:\s*\(name\)\s*=>\s*ctx\.get\(name\)/.test(lit), lit.slice(0, 200))
  }

  // 定时轮必须现读配置，不能读 apply() 时的快照 —— 否则用户打开开关后
  // 要等下一次重启才生效，而面板会显示「已开启」。行为级判据在
  // section('config 读写（自动更新开关）') 里；这里只钉住「有一处现读」。
  check('index: 定时轮现读开关', src.includes('await readAutoUpdateConfig(configCtx)'))

  // ── 定时轮**存在性**不能被 intervalMinutes 卡死 ────────────────────────
  //
  // 2026-12-16 修掉的缺陷：原来是
  //   const enabled = cfg.enabled && Number(cfg.intervalMinutes) > 0
  //   if (enabled) { … timer = setTimeout(tick, first) … }
  // 于是 apply() 一旦发生在 intervalMinutes=0 的配置下（用户先设 0 再打开
  // 开关就是这条路），定时器**根本不会被创建**，之后改任何配置都不会有
  // tick —— 连「每轮现读配置」的机会都没有。功能在、开关是开的、永远不触发。
  //
  // 判据只能是静态的：periodMs/tick 都是 apply 内部的闭包，没法从外面调。
  // 所以这里钉的是「创建条件只看总开关」这个形状本身，行为侧由
  // section('config 读写') 的现读断言互补。
  // **必须行尾锚定**：前缀匹配抓到的是「命中一处子串」，变异体
  // `… !== false && Number(cfg.intervalMinutes) > 0` 会从它下面溜过去
  // （2026-12-16 实测：第一版就是前缀匹配，变异体 SURVIVED，判据纯装饰）。
  check('index: 定时器创建只看总开关（行尾锚定，不再 && intervalMinutes>0）',
    /^  const enabled = cfg\.enabled !== false$/m.test(src),
    (src.match(/^\s*const enabled = [^\n]*/m) || [''])[0])
  // 阴性判据必须**锚到行首并要求不是注释行**：上面那段修复注释里原文引用了
  // 旧代码，裸正则会把注释当代码命中（2026-12-16 实测一次假 FAIL）。
  // 注释行以 `//` 或 `*` 开头，正规代码行以缩进+标识符开头，两者用锚点分开。
  const _codeLines = src.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n')
  check('index: 无人再把 intervalMinutes>0 塞进创建条件',
    !/const enabled = cfg\.enabled && Number\(cfg\.intervalMinutes\) > 0/.test(_codeLines))

  // 间隔必须能「改小立即生效」：轮询与审计周期解耦，靠 nextDue 门控。
  check('index: 有 nextDue 到点门控', /let nextDue = Date\.now\(\) \+ first/.test(src))
  check('index: 到点前只更新间隔就返回', /if \(Date\.now\(\) < nextDue\) return/.test(src))
  // 间隔 <=0 表示暂停：period 取 Infinity，且 nextDue 置 Infinity，
  // 否则「暂停」会退化成「用上次的周期继续跑」。
  check('index: 暂停时 period 取 Infinity', /if \(!Number\.isFinite\(n\) \|\| n <= 0\) return Infinity/.test(src))
  // 暂停**不能**只把 nextDue 设成 Infinity —— 那会让恢复永久失效
  // （`Date.now() < Infinity` 恒真）。必须有独立的 paused 状态，且恢复时补审。
  check('index: 暂停用独立 paused 状态（不是 nextDue=Infinity）',
    /let paused = false/.test(src) && /paused = true/.test(src))
  check('index: 从暂停恢复时立刻补审', /if \(paused\) \{ paused = false; nextDue = Date\.now\(\) \}/.test(src))
  check('index: 无人再把 nextDue 设成 Infinity', !/nextDue = Infinity/.test(_codeLines))

  // finally 必须用 POLL_MS 续期。这一条盯的是一类很隐蔽的回归：
  // 把续期写回 `setTimeout(tick, period)` 后，period 是**上次审计的周期**，
  // 用户把间隔从 6 小时改成 30 分钟仍要等满 6 小时才轮到下一次现读。
  check('index: finally 用 POLL_MS 续期（不是 period）',
    /timer = setTimeout\(tick, POLL_MS\)/.test(src))
  check('index: 无人再用 period 续期', !/timer = setTimeout\(tick, period\)/.test(_codeLines))

  // 第 2.7 档必须在**用户会点的那条路**上也接上。
  // 2026-12-12 发现：审计主循环（update.js 的 audit）接了网页搜索，
  // 而面板的 `find-source` 按钮路径没接 —— 两者必须走同一条能力。
  check('index: audit 主循环把网页搜索传给 runAudit',
    /webSearch: webSearchOf\(ctxOrNull\)/.test(src))
  // 距离上限不能拍脑袋：实测两锚点相距 1553 字符（findSource 到 webSearchFn），
  // 原来写 900 会假失败，而“容忍到 20000”又会让这条判据失去意义。
  // 正确做法是先把那一段切出来，再在片段内断言，并另外钉住距离上限。
  const findAt = src.indexOf('findSource: async')
  const webAt = src.indexOf('webSearchFn: webSearchOf(ctx)', findAt)
  check('index: find-source 按钮也把网页搜索注入第 2.7 档',
    findAt >= 0 && webAt > findAt)
  check('index: 注入点确实在 findSource 函数体内（距离上限）',
    findAt >= 0 && webAt > findAt && (webAt - findAt) < 4000, `span=${webAt - findAt}`)
  // 阴性对照：注入的键名必须是 `webSearchFn`。
  // `lib/skill-source.js:809` 读的就是这个键；写成 `webSearch`
  // 会静默被忽略（它只用来判 `=== false`），链路看起来接了实则没接。
  check('index: 注入键名是 webSearchFn（skill-source.js 读的就是它）',
    /webSearchFn: webSearchOf\(ctx\)/.test(src))
  // 这条判据原本只匹配 catch 里的中文措辞，改一行注释就会假失败。
  // 真正要保的性质是：bridge 挂载被包在 try/catch 里，且 catch 分支不重抛
  // （否则没 webServer 的 profile 会连工具面一起失效）。
  check('index: bridge 失败不影响工具面（有 try/catch 且不重抛）',
    /catch \(error\) \{[\s\S]{0,600}?bridge 未挂载[\s\S]{0,200}?\n  \}/.test(src) &&
    !/bridge 未挂载[\s\S]{0,200}?throw /.test(src))

  // ── MCP 开关：patchId 与 loader entryId 是两个 id 空间 ──
  // 真机事故（2026-12-11）：`setPluginEnabled('mcp-xerj')` 恒返回 unknown-plugin，
  // 因为宿主清单里那一行的 entryId 是 `include:mcp-xerj`。判据不能只看源码像不像，
  // 要把 toggleMcpServer 真正跑一遍，用假 PluginManager 复刻两个 id 空间。
  const mod = await import(pathToFileURL(join(PLUGIN, 'index.js')).href)
  check('index: 导出 toggleMcpServer（供门禁真跑）', typeof mod.toggleMcpServer === 'function')

  const mkCtx = (pm) => ({ get: (k) => (k === 'pluginManager' ? pm : null) })

  // 情形 1：清单里有这一行 → 必须用 loader entryId 去调 setPluginEnabled。
  const calls = []
  const pm1 = {
    listPlugins: async () => [
      { entryId: 'include:mcp-xerj', patchId: 'mcp-xerj', readOnlyReason: undefined },
    ],
    setPluginEnabled: async (id, on) => { calls.push([id, on]); return { changed: true } },
  }
  const r1 = await mod.toggleMcpServer(mkCtx(pm1), { name: 'xerj', enabled: false, entryId: 'mcp-xerj' })
  eq('toggleMcp: 用 loader entryId 调用（不是 patchId）', calls[0]?.[0], 'include:mcp-xerj')
  eq('toggleMcp: 透传 enabled', calls[0]?.[1], false)
  eq('toggleMcp: 成功时 ok:true', r1.ok, true)
  eq('toggleMcp: 结果里同时给出两种 id', `${r1.entryId}|${r1.patchId}`, 'include:mcp-xerj|mcp-xerj')

  // 情形 2：宿主说这行不可管理 → 不硬写，给可读原因。
  // （假清单里 patchId 必须与传入的 id 对得上，否则命中的是「查不到映射」分支，
  //   那是情形 4 要验的东西 —— 两个分支混在一起测，失败项会互相冒充。）
  const pm2 = {
    listPlugins: async () => [
      { entryId: 'include:mcp-weird', patchId: 'mcp-weird', readOnlyReason: 'unaddressable' },
    ],
    setPluginEnabled: async () => { throw new Error('should not be called') },
  }
  const r2 = await mod.toggleMcpServer(mkCtx(pm2), { name: 'weird', enabled: false, entryId: 'mcp-weird' })
  eq('toggleMcp: readOnlyReason → ok:false（不硬写）', r2.ok, false)
  check('toggleMcp: 不可管理的行给出可操作 hint', /cordis\.patch\.yml/.test(String(r2.hint)))

  // 情形 3：没有 pluginManager（纯 CLI profile）→ 明确说不支持，而不是抛。
  const r3 = await mod.toggleMcpServer(mkCtx(null), { name: 'xerj', enabled: false, entryId: 'mcp-xerj' })
  eq('toggleMcp: 无 pluginManager → ok:false', r3.ok, false)

  // 情形 4：清单里找不到映射 → 不许静默退回 patchId 硬调（那正是原 bug）。
  const calls4 = []
  const pm4 = {
    listPlugins: async () => [],
    setPluginEnabled: async (id) => { calls4.push(id); return {} },
  }
  await mod.toggleMcpServer(mkCtx(pm4), { name: 'ghost', enabled: true, entryId: 'mcp-ghost' })
  eq('toggleMcp: 映射缺失时仍以原 id 兜底（不退化成 unknown-plugin 连环失败）', calls4[0], 'mcp-ghost')
}

// ══════════════════════════════════════════════════════════════════════
// audit 行必须带上 entryId（否则面板无论如何都传不出正确的 id）
// ══════════════════════════════════════════════════════════════════════

section('audit 行的可控字段')

{
  const src = readFileSync(join(PLUGIN, 'lib', 'update.js'), 'utf8')
  check('update.js: judge() 的行带上 entryId', /\.\.\.\(entry\.entryId \? \{ entryId: entry\.entryId \} : \{\}\)/.test(src))
  const act = readFileSync(join(PLUGIN, 'lib', 'actions.js'), 'utf8')
  check('actions.js: /audit 裁剪后仍保留 entryId', /entryId: r\.entryId \?\? null/.test(act))
  check('actions.js: MCP 开关的分流有 entryId 参数', /toggle = async \(\{ name, kind, enabled, entryId = null \}\)/.test(act))

  // 行为判据：真跑 judge()。只断言源码文本会让「删掉那一行」这种变异存活
  // （实测 M8：删掉 entryId 展开后，文本判据之外无一失败）。
  const upd = await import(pathToFileURL(join(PLUGIN, 'lib', 'update.js')).href)
  const row = await upd.judge(
    { name: 'zznomcp', kind: 'mcp', managed: 'dsh-native', entryId: 'mcp-zznomcp', command: 'definitely-not-installed-zz', args: [] },
    { overrides: {}, cache: {}, ttlMs: 0, force: false, profile: { dependencies: {} } },
  )
  eq('judge: MCP 行真的带出 entryId', row?.entryId, 'mcp-zznomcp')
  const skillRow = await upd.judge(
    { name: 'zzskill', kind: 'skill', dir: 'C:/definitely/not/here/zzskill' },
    { overrides: {}, cache: {}, ttlMs: 0, force: false, profile: { dependencies: {} } },
  )
  check('judge: 没有 entryId 的行不凭空造一个', !('entryId' in (skillRow || {})))
}

// ════════════════════════════════════════════════════════════════════
// findSkillDir：审计行的 name 是 slug，目录名可能带后缀
// ════════════════════════════════════════════════════════════════════
//
// 实测背景：8 个从市场装来的 skill 目录带 `__skillhub` 后缀
// （`pdf-image-text-extractor__skillhub`），而 collectSkills 给出的 name 取自
// sidecar 的 slug（`pdf-image-text-extractor`）。findSkillDir 若只拼目录名，
// 这 8 条在面板上就是「列得出、查不到来源、卸不掉」。
//
// 判据必须是**行为级**：真建一个临时目录树跑 createActions，
// 不能只看源码里有没有 startsWith —— 那样把调用删掉也能活下来。
{
  const root = mkdtempSync(join(tmpdir(), 'au-skilldir-'))
  try {
    mkdirSync(join(root, 'pdf-image-text-extractor__skillhub'), { recursive: true })
    writeFileSync(join(root, 'pdf-image-text-extractor__skillhub', '_skillhub_meta.json'),
      JSON.stringify({ slug: 'pdf-image-text-extractor', version: '1.0.13' }))
    mkdirSync(join(root, 'plain-skill'), { recursive: true })
    // 陷阱：后缀目录存在，但 sidecar 的 slug 是另一个名字。
    // 若实现退化成「去掉 __ 后缀就当命中」，这一条会误匹到别人。
    mkdirSync(join(root, 'decoy__skillhub'), { recursive: true })
    writeFileSync(join(root, 'decoy__skillhub', '_skillhub_meta.json'),
      JSON.stringify({ slug: 'something-else-entirely' }))

    const { createActions } = await import(pathToFileURL(join(PLUGIN, 'lib', 'actions.js')).href)
    const a = createActions({
      cfg: {}, doAudit: async () => ({}), doApply: async () => ({}), summarise: () => ({}),
      loadLastAudit: () => null, pluginManagerOf: () => null, ctx: null,
      skillRoots: () => [root],
    })

    const suffixed = a.findSkillDir('pdf-image-text-extractor')
    check('findSkillDir: 按 sidecar slug 找到带后缀的目录',
      String(suffixed || '').endsWith('pdf-image-text-extractor__skillhub'), String(suffixed))
    check('findSkillDir: 目录名即 slug 照旧命中',
      a.findSkillDir('plain-skill') === join(root, 'plain-skill'))
    check('findSkillDir: 不把不相干的后缀目录当命中',
      a.findSkillDir('decoy') === null, String(a.findSkillDir('decoy')))
    check('findSkillDir: 完全不存在的名字返回 null',
      a.findSkillDir('__no_such_skill_zz__') === null)
  } finally {
    try { rmSync(root, { recursive: true, force: true }) } catch { /* 清理失败不影响判据 */ }
  }
}

// ══════════════════════════════════════════════════════════════════════
// ══════════════════════════════════════════════════════════════════════
// 13. 「记为上游」的相似度判据（把代码抽出来喂真值表）
// ══════════════════════════════════════════════════════════════════════

section('srcSim 判据真值表')

{
  const src = readFileSync(join(PLUGIN, 'client.js'), 'utf8')
  // 抽取逻辑只有一份：文件顶部的 `extractSrcSimBlock` / `makeSrcSimEnv`。
  // （本节曾自己再造一遍 grabFn/pinStart/pinSrc，与第 15 节各写一份；
  //  两处都写死 bareRepo→pinShaky 的绝对位置，`bareRepo` 提到模块级后一起崩。
  //  留两份的代价不止是重复：变异自检时改一份、另一份还在，判据根本不会变红。）
  const env0 = makeSrcSimEnv(src, '{ srcSim, pinShaky, pinRepo, auditSimRepo, src }')
  if (!env0 || env0.__error) {
    check('client: 能抽出 srcSim 判据块', false, env0 ? env0.__error : 'anchors missing')
  } else {
    const make = env0

    // ① find-source 自己带相似度：直接采用（它描述的正是 src.repo）。
    const r1 = make(
      { repo: 'HKUDS/CLI-Anything', similarity: 0.56 },
      { upstream: 'github:craftos-dev/craftbot', contentFingerprint: { repo: 'craftos-dev/craftbot', similarity: 0.56 } },
      0.98)
    eq('srcSim: find-source 的 similarity 优先', r1.srcSim, 0.56)
    check('srcSim: 0.56 < 0.98 判为灰区', r1.pinShaky === true)

    // ② ★ 缺陷回归：find-source 换了仓库，审计行的相似度**不得**借用。
    //    这正是 2026-12-12 的真机形态：审计行 craftos-dev/craftbot@0.56，
    //    重跑 find-source 后指向 HKUDS/CLI-Anything。
    const r2 = make(
      { repo: 'HKUDS/CLI-Anything' },
      { upstream: 'github:craftos-dev/craftbot', sourceSimilarity: 0.56, contentFingerprint: { repo: 'craftos-dev/craftbot', similarity: 0.56 } },
      0.98)
    check('srcSim: 仓库不同时不得借用审计行相似度', r2.srcSim === null,
      `srcSim=${r2.srcSim} pinRepo=${r2.pinRepo} auditSimRepo=${r2.auditSimRepo}`)
    check('srcSim: 拿不到相似度就不算灰区（没比过 ≠ 比过但不像）', r2.pinShaky === false)

    // ③ 同一个仓库：可以借用审计行的值。
    const r3 = make(
      { repo: 'navidghoreyshi/.skills' },
      { upstream: 'github:navidghoreyshi/.skills', sourceSimilarity: 0.774, contentFingerprint: { repo: 'navidghoreyshi/.skills', similarity: 0.774 } },
      0.98)
    eq('srcSim: 同仓库时借用审计行相似度', r3.srcSim, 0.774)
    check('srcSim: 0.774 仍是灰区', r3.pinShaky === true)

    // ④ 高相似度：不是灰区，一键钉。
    const r4 = make(
      { repo: 'crymises/opencode-red', similarity: 0.98 },
      { upstream: 'github:crymises/opencode-red' },
      0.98)
    eq('srcSim: 0.98 采用', r4.srcSim, 0.98)
    check('srcSim: 0.98 不低于门限 → 不是灰区', r4.pinShaky === false)

    // ⑤ 完全没有 find-source、也没有审计相似度：null，不猜。
    const r5 = make(null, { upstream: 'github:a/b' }, 0.98)
    check('srcSim: 两处都没有相似度时返回 null', r5.srcSim === null)
    check('srcSim: null 不判灰区', r5.pinShaky === false)

    // ⑥ 仓库坐标归一：`github:` 前缀、`.git` 后缀、大小写都不能让「同仓库」判错。
    const r6 = make(
      { repo: 'Owner/Repo' },
      { upstream: 'github:owner/repo.git', sourceSimilarity: 0.6 },
      0.98)
    eq('srcSim: 归一后认出是同一个仓库', r6.srcSim, 0.6)

    // ⑦ 阴性对照：只有 percentage 型噪声（非数字）时不误判成灰区。
    const r7 = make(null, { upstream: 'github:a/b', sourceSimilarity: '0.5' }, 0.98)
    check('srcSim: 非数字的相似度不被当成灰区', r7.srcSim === null && r7.pinShaky === false)
  }

  // 门限必须与 lib 侧逐字一致 —— client 拿不到 Host 导出，只能重复一份。
  const upd = readFileSync(join(PLUGIN, 'lib', 'update.js'), 'utf8')
  check('client: CONTENT_SAME_MIN 与 lib/update.js 同为 0.98',
    /const CONTENT_SAME_MIN = 0\.98/.test(src) && /const CONTENT_SAME_MIN = 0\.98/.test(upd))
  // 灰区按钮必须真的有可见区分，不能与普通按钮同色。
  check('client: 灰区按钮有独立样式 btnWarn', /btnWarn:\s*\{/.test(src))
  check('client: 灰区点击先进确认态而不是直接钉',
    /if \(pinShaky\) \{ setPinning\(row\.name\); return \}/.test(src))
  check('client: 有确认钉住 / 取消 两个出口',
    src.includes("'确认钉住'") && src.includes("'取消'"))
  // 视觉纪律：低相似度不能复用 red（红色是「卸载」这类不可逆动作的语义）。
  check('client: btnWarn 不使用 --danger 色',
    /btnWarn:\s*\{[\s\S]{0,400}?\}/.test(src) &&
    !/--dsw-alias-[a-z-]*danger/.test((/btnWarn:\s*\{[\s\S]{0,400}?\}/.exec(src) || [''])[0]))
}


// ══════════════════════════════════════════════════════════════════════
// 14. resolveSkillSource 的 found 必须交出 similarity
// ══════════════════════════════════════════════════════════════════════

section('found 必须带 similarity')

{
  const ss = readFileSync(join(PLUGIN, 'lib', 'skill-source.js'), 'utf8')
  // 2026-12-12 真机缺陷：所有 found 返回都没有 similarity，面板的
  // 「记为上游」因此永远拿不到「这是不是同一份技能」的依据，
  // 灰区判断退回审计行旧值 —— 而审计行可能指向另一个仓库。
  // 形态断言：每个由正文比对产出的分支，返回体里必须有 similarity。
  const at = (needle) => ss.indexOf(needle)
  const near = (needle, re) => {
    const i = at(needle)
    if (i < 0) return false
    return re.test(ss.slice(i, i + 700))
  }
  // 有的分支把 similarity 写在锚点**之前**（先给依据，再列 candidates），
  // 只看后面会假失败。向前看 900 字符。
  const before = (needle, re) => {
    const i = at(needle)
    if (i < 0) return false
    return re.test(ss.slice(Math.max(0, i - 900), i + needle.length))
  }
  check('similarity: skills.sh 档交出 hit.score',
    near("registry: 'skills.sh',", /similarity:\s*typeof hit\.score === 'number'/))
  check('similarity: 网页搜索档交出 picked.score',
    near("registry: 'web-search',", /similarity:\s*picked\.score/))
  check('similarity: 3.5 档（多仓库按内容选）交出 picked.score',
    before('candidates: repos, evidence: picked.evidence, weak: false,', /similarity:\s*picked\.score,/))
  check('similarity: 路径不含名那档交出 picked.score',
    before('candidates, evidence: picked.evidence, weak: false,', /similarity:\s*picked\.score,/))
  check('similarity: 全文件至少 4 处', (ss.match(/similarity:/g) || []).length >= 4,
    String((ss.match(/similarity:/g) || []).length))

  // 纯路径命中的档位**不该**编造相似度：那是「没比过」，不是「比过但不像」。
  // 第 3 档唯一命中 / 第 3.4 档唯一仓库 —— 这两处返回体里不得出现 similarity。
  const pathOnly = [
    "reason: 'GitHub 代码搜索按 `filename:SKILL.md` 唯一命中，且正文可取',",
    'reason: `GitHub 上 ${exact.length} 条命中全在同一个仓库，取路径最浅的那条`,',
  ]
  const invented = pathOnly.filter((n) => near(n, /similarity:/))
  check('similarity: 纯路径命中不编造相似度', invented.length === 0, JSON.stringify(invented))
}


// ══════════════════════════════════════════════════════════════════════
// 15. 审计行已有的来源必须直接可见（不要求先点「来源」）
// ══════════════════════════════════════════════════════════════════════

section('审计行的来源必须直接可见')

{
  const src = readFileSync(join(PLUGIN, 'client.js'), 'utf8')
  // 抽取逻辑在文件顶部 `extractSrcSimBlock` / `makeSrcSimEnv`，与第 13 节共用一份。
  // 这里原来自己切 `bareRepo`→`pinShaky` 的连续区间：`bareRepo` 提到模块级之后
  // 这段从 362 行跨到 1365 行，括号不平衡 → `new Function` 抛 SyntaxError。
  const env = makeSrcSimEnv(src, '{ src, srcSim, pinShaky }')
  const make = env && !env.__error ? env : (() => {
    check('auditSrc: 能抽出 srcSim 判据块', false, env ? env.__error : 'anchors missing')
    return () => ({})
  })()

  // ★ 缺陷回归：48 条 found 行的 source* 字段本来就在 /audit 响应里，
  // 但面板只认 sources（手动点「来源」之后的本地 state），于是这些来源
  // 在 UI 上完全不可见，「记为上游」也就无从点起。
  const auditRow = {
    name: 'android-emulator-qa',
    sourceVerdict: 'found',
    sourceReason: 'skills.sh 检索到 3 个候选仓库……',
    sourceUrl: 'https://github.com/stanfish06/skillquarium/blob/HEAD/skills/android-emulator-qa/SKILL.md',
    sourceSimilarity: 0.717,
    repo: 'stanfish06/skillquarium',
    upstream: 'github:stanfish06/skillquarium',
  }
  const r1 = make(null, auditRow, 0.98)
  check('auditSrc: 没有手动查询结果时用审计行的来源', r1.src && r1.src.verdict === 'found',
    JSON.stringify(r1.src))
  eq('auditSrc: 仓库坐标来自审计行', r1.src && r1.src.repo, 'stanfish06/skillquarium')
  eq('auditSrc: 相似度来自审计行', r1.src && r1.src.similarity, 0.717)
  eq('auditSrc: 标注 fromAudit 以便与手动查询区分', r1.src && r1.src.fromAudit, true)
  check('auditSrc: 0.717 < 0.98 仍判灰区', r1.pinShaky === true)

  // 手动查到的结果必须压过审计行（它更新、且带 contentFingerprint 的最新值）。
  const r2 = make({ verdict: 'found', repo: 'HKUDS/CLI-Anything', similarity: 0.56 }, auditRow, 0.98)
  eq('auditSrc: 手动查询结果优先于审计行', r2.src && r2.src.repo, 'HKUDS/CLI-Anything')
  eq('auditSrc: 手动结果不带 fromAudit', r2.src && r2.src.fromAudit, undefined)

  // 没有 sourceVerdict 的行不得凭空造一个来源对象。
  const r3 = make(null, { name: 'x', upstream: 'github:a/b' }, 0.98)
  check('auditSrc: 没有 sourceVerdict 时返回 null', r3.src === null, JSON.stringify(r3.src))

  // market 行：repo/url 都是 null，但 verdict 必须保留下来，
  // 否则「标为自研」这类次级动作会整块消失。
  const r4 = make(null, { name: 'm', sourceVerdict: 'market', sourceReason: 'workbuddy 市场缓存记录了它' }, 0.98)
  eq('auditSrc: market 行保留 verdict', r4.src && r4.src.verdict, 'market')

  // 只有 upstream（github:owner/repo）没有 repo 时，也要能归一出坐标。
  const r5 = make(null, { name: 'u', sourceVerdict: 'found', upstream: 'github:obra/superpowers', sourceSimilarity: 0.99 }, 0.98)
  eq('auditSrc: 缺 repo 时从 upstream 归一', r5.src && r5.src.repo, 'obra/superpowers')

  // 184 条 market 行 sourceUrl 全为 null —— 旧文案会渲染成「已找到」，
  // 让人以为点一下能去看上游。必须显式说明「没有商品页坐标」。
  //
  // **这条必须是行为级（2026-12-17 改）**：原来断言「旧的那段内联表达式不再出现」
  // （`!/market'\s*\?\s*\(src\.repo \|\| ... \|\| '已找到'\)/`）。文案一旦被重写成
  // 别的形态，那段文本本来就不存在，正则必然匹配失败 → 断言恒真。
  // 恒真的判据等于没有判据（AGENTS.md §0.4），所以改为抽出真实代码求值。
  const locBlock = (() => {
    const a = src.indexOf('const loc = src.repo || src.registry || src.url')
    const endMark = "return `来源：${src.reason || '未知'}`"
    if (a < 0) return null
    const b = src.indexOf(endMark, a)
    if (b < 0) return null
    return src.slice(a, b + endMark.length)
  })()
  if (!locBlock) {
    check('client: 能抽出「来源行」文案判据块', false, 'anchors missing')
  } else {
    const renderLoc = new Function('src', locBlock)
    const cases = [
      // market 行没有可点坐标：必须说清楚为什么没有，而不是「已找到」
      [{ verdict: 'market', repo: null, registry: null, url: null, reason: 'workbuddy 缓存' },
        '来源：市场（无商品页坐标）', 'market 无坐标'],
      // 有坐标就印坐标（repo 优先）
      [{ verdict: 'found', repo: 'stanfish06/skillquarium', url: 'https://x' },
        '来源：stanfish06/skillquarium', 'found 有 repo'],
      [{ verdict: 'market', registry: 'clawhub' }, '来源：clawhub', 'market 有 registry'],
      // 既无坐标又不是 market：退回 reason，不能凭空编一句
      [{ verdict: 'local', reason: '目录里没有 .git' }, '来源：目录里没有 .git', 'local 有 reason'],
      [{ verdict: 'local', reason: null }, '来源：未知', 'local 无 reason'],
    ]
    for (const [inp, want, label] of cases) {
      const got = renderLoc(inp)
      eq(`client: 来源行文案 / ${label}`, got, want)
      check(`client: 来源行文案不写「已找到」/ ${label}`, !/已找到/.test(got), got)
    }
  }
}


// ══════════════════════════════════════════════════════════════════════
// 离线装配：真的跑一遍 apply()，再从 bridge 的 HTTP 边界读回结果
// ══════════════════════════════════════════════════════════════════════

// **这一段存在的理由**：上面全部断言都是「打开源文件读字符串」。它们能抓到
// 拼写退化，但抓不到**接线错**：函数写对了、却没交给 bridge；或者交给了 bridge，
// 返回值形状不对让调用方判成失败。2026-12-16 真机我遇到的正是后一类 ——
// `/api/dsh-auto-update/config` 回 `{ok:false,error:"deps.readConfig is not a function"}`，
// 而源码里 readConfig 明明写了 —— 因为运行期加载的还是旧代 JS。
//
// 离线装配把这一层也能证伪：用假 ctx 跑 apply()，用假 webServer 截获 route 对象，
// 再伪造 req/res 调 handler，读真实 JSON。整个过程不碰网络、不碰真 profile。
{
  const mod = await import(pathToFileURL(join(PLUGIN, 'index.js')).href)
  const entry = { options: { id: 'auto-update', name: '@local/dsh-auto-update' } }
  const row = {
    entry,
    inherited: { enabled: true, autoApply: false, noteOnly: false, intervalMinutes: 360, autoApplyKinds: ['skill', 'mcp', 'plugin'] },
    override: {},
  }
  let lastEdit = null
  const configEditor = {
    configuration: () => [row],
    edit: async (e, fn) => {
      const next = fn({ ...row.override }, { ...row.inherited })
      lastEdit = next
      row.override = { ...row.override, ...next }
      return next
    },
  }
  const routes = new Map()
  const webServer = { register: (r) => { routes.set(r.path, r); return () => routes.delete(r.path) } }
  const tools = []
  const lg = { info() {}, warn() {}, error() {}, debug() {} }
  const wiringCtx = {
    logger: () => lg,
    fiber: { entry },
    effect: () => () => {},
    // 两个服务名缺一不可：registerBridge 走 `sctx.get('webServer')`，
    // lib/config.js 走 `c.get('configEditor')`。
    get: (n) => (n === 'configEditor' ? configEditor : n === 'webServer' ? webServer : null),
    tools: { register: (t) => { tools.push(t); return () => {} } },
    inject: (deps, fn) => {
      if (deps.includes('webServer')) fn({ webServer, get: wiringCtx.get, fiber: wiringCtx.fiber, logger: wiringCtx.logger, effect: wiringCtx.effect })
      return () => {}
    },
  }
  mod.apply(wiringCtx, { enabled: true, autoApply: false, intervalMinutes: 0 })

  const post = async (path, body) => {
    const r = routes.get(path)
    if (!r) return { __missing: path }
    const chunks = body === undefined ? [] : [Buffer.from(JSON.stringify(body), 'utf8')]
    const req = {
      method: 'POST',
      headers: { host: '127.0.0.1:1' },
      socket: { remoteAddress: '127.0.0.1' },
      async *[Symbol.asyncIterator]() { for (const c of chunks) yield c },
    }
    let out = null
    const res = { statusCode: 0, setHeader() {}, end(b) { out = { status: this.statusCode, body: JSON.parse(String(b)) } } }
    await r.handler(req, res)
    return out ?? { __noresponse: path }
  }

  check('wire: apply() 挂上了 config 路由', routes.has('/api/dsh-auto-update/config'), [...routes.keys()].join(','))
  check('wire: apply() 挂上了 set-config 路由', routes.has('/api/dsh-auto-update/set-config'))

  const g = await post('/api/dsh-auto-update/config', {})
  check('wire: config 不报 readConfig 缺失',
    !(g?.body?.ok === false && /readConfig is not a function/.test(String(g.body.error))), JSON.stringify(g?.body?.error))
  check('wire: config 的 source=configEditor', g?.body?.source === 'configEditor', String(g?.body?.source))
  check('wire: config 读到继承的 autoApply=false', g?.body?.config?.autoApply === false, String(g?.body?.config?.autoApply))

  const on = await post('/api/dsh-auto-update/set-config', { autoApply: true })
  // **这条是那次真缺陷的哨兵**：writeAutoUpdateConfig 成功时若忘了写 `ok:true`，
  // bridge 的 `r.ok === true ? … : {ok:false,…}` 会把成功报成失败。
  check('wire: 打开开关返回 ok:true（成功不许被报成失败）', on?.body?.ok === true, JSON.stringify(on?.body))
  check('wire: 打开开关读回 autoApply=true', on?.body?.config?.autoApply === true, JSON.stringify(on?.body?.config?.autoApply))
  check('wire: 落盘最小化，只写 autoApply', lastEdit && Object.keys(lastEdit).join(',') === 'autoApply', JSON.stringify(lastEdit))

  const bad = await post('/api/dsh-auto-update/set-config', { nonsense: 1 })
  check('wire: 未知键被拒', bad?.body?.ok === false && /不认识的配置键/.test(String(bad.body.error)), JSON.stringify(bad?.body))

  const off = await post('/api/dsh-auto-update/set-config', { autoApply: false })
  check('wire: 关回去读回 false', off?.body?.config?.autoApply === false, JSON.stringify(off?.body?.config))

  // 三个工具面必须都注册上；少一个都是「功能在内核里有、用户调不到」。
  check('wire: 注册了 auto_update_audit / apply / report',
    ['auto_update_audit', 'auto_update_apply', 'auto_update_report'].every((n) => tools.some((t) => t.name === n)),
    tools.map((t) => t.name).join(','))
}


// ── 停用一格之后，那一行必须真的显示成「已停用」 ─────────────────────────
//
// 2026-12-18 真机缺陷（用户原话：「点停用也没反应」）：
// `runToggle` 对 mcp / plugin 走 `await refreshStatus()`，而 `refreshStatus`
// 只 `setStatus(...)` —— 面板的行来自 `report.rows`，它**只由 `runAudit` 写**。
// 于是 Host 明明已经把 patch 改掉了（toggle 返回 ok:true / changed:true），
// 界面上的按钮文字一个字节都没变，用户看到的就是「点了没反应」。
//
// 这一节把判据钉在**行为**上：抽出真的 `runToggle`，用假 deps 跑一遍，
// 断言它能调用到 setReport 并把这行的 enabled 翻过来。只断言源码里出现
// "setReport" 是不够的 —— 那可以是任何地方的调用（正是当初漏掉的原因之一）。
{
  const src = readFileSync(join(PLUGIN, 'client.js'), 'utf8')
  // 按 `useCallback(` 的**圆括号**配对截取整个调用。
  //
  // 第一版按花括号配对，结果停在箭头函数体的收尾 `}` 上，把 `, [deps])` 丢了 ——
  // `new Function` 直接 SyntaxError。这正是「判据自己崩掉」而不是判红的那种形态，
  // 所以这里按外层调用的圆括号走到头。
  const startMark = 'const runToggle = useCallback('
  const start = src.indexOf(startMark)
  let block = null
  if (start >= 0) {
    const open = src.indexOf('(', start)
    let k = open, depth = 0
    for (; k < src.length; k++) {
      if (src[k] === '(') depth++
      else if (src[k] === ')') { depth--; if (depth === 0) { block = src.slice(start, k + 1); break } }
    }
  }
  if (!block) {
    FAIL.push(['toggle 回显: 能截取到 runToggle', '锚点缺失'])
  } else {
    // 造一个最小 React 环境：useCallback 直通，其余 setter 记账。
    const calls = { setReport: [], setNotice: [], setBusy: [], setError: [] }
    const fakeRows = [
      { name: 'xerj', kind: 'mcp', enabled: true, entryId: 'mcp-xerj' },
      { name: 'other', kind: 'mcp', enabled: true, entryId: 'mcp-other' },
    ]
    const fake = new Function(
      'useCallback', 'useRef', 'setBusy', 'setError', 'setNotice', 'setReport',
      'callBridge', 'refreshStatus', 'runAudit', 'mounted',
      block + '\nreturn runToggle',
    )
    const fakeMounted = { current: true }
    const bridgeCalls = []
    let toggleFn = null
    try {
      toggleFn = fake(
        (fn) => fn,
        (v) => ({ current: v }),
        (v) => calls.setBusy.push(v),
        (v) => calls.setError.push(v),
        (v) => calls.setNotice.push(v),
        (v) => calls.setReport.push(v),
        async (action, body) => { bridgeCalls.push(action); return { ok: true } },
        async () => {},
        async () => {},
        fakeMounted,
      )
    } catch (e) {
      FAIL.push(['toggle 回显: 能构造出可执行的 runToggle', '构造失败 ' + e.message])
    }
    if (toggleFn) {
      // 同步部分先跑：setReport 是同步调用的（updater 本身同步返回）。
      // 但整体是 async，必须 await。
      await toggleFn({ name: 'xerj', kind: 'mcp', enabled: true, entryId: 'mcp-xerj' }, false)
      // ① 必须真的叫了 setReport —— 这是「界面会变」的唯一途径。
      if (calls.setReport.length === 0) {
        FAIL.push(['toggle 回显: mcp 停用后调用了 setReport（否则界面不会变）', '未调用'])
      } else {
        // ② 把 updater 应用到真形状的 prev 上，看目标行是否被翻成 false，
        //    而**兄弟行必须原样** —— 一次只改一格。
        const updater = calls.setReport[0]
        const next = updater({ at: 'x', total: 2, rows: fakeRows })
        const xerj = next?.rows?.find((r) => r.name === 'xerj')
        const other = next?.rows?.find((r) => r.name === 'other')
        if (xerj?.enabled !== false) {
          FAIL.push(['toggle 回显: 目标行 enabled 被翻成 false', 'got=' + JSON.stringify(xerj?.enabled)])
        } else {
          PASS.push(['toggle 回显: 目标行 enabled 被翻成 false', ''])
        }
        if (other?.enabled !== true) {
          FAIL.push(['toggle 回显: 兄弟行未被改动', 'got=' + JSON.stringify(other?.enabled)])
        } else {
          PASS.push(['toggle 回显: 兄弟行未被改动', ''])
        }
        // ③ 必须走 toggle 而不是 audit（停用不该触发一次 130~250 秒的联网审计）。
        if (!bridgeCalls.includes('toggle')) {
          FAIL.push(['toggle 回显: 走的是 toggle 桥', 'calls=' + bridgeCalls.join(',')])
        } else {
          PASS.push(['toggle 回显: 走的是 toggle 桥', ''])
        }
      }
      // ④ 阴性对照：bridge 说 ok:false 时，**不许**把行翻过来（否则界面会说谎）。
      calls.setReport.length = 0
      const fakeFail = fake(
        (fn) => fn, (v) => ({ current: v }),
        () => {}, () => {}, () => {}, (v) => calls.setReport.push(v),
        async () => ({ ok: false, error: 'boom' }),
        async () => {}, async () => {}, fakeMounted,
      )
      await fakeFail({ name: 'xerj', kind: 'mcp', enabled: true, entryId: 'mcp-xerj' }, false)
      if (calls.setReport.length !== 0) {
        FAIL.push(['toggle 回显阴性: 失败时不得改动行状态', 'setReport 被调用 ' + calls.setReport.length + ' 次'])
      } else {
        PASS.push(['toggle 回显阴性: 失败时不得改动行状态', ''])
      }
    }
  }
}

// ── 停止：审计与升级都要能停，且不许谎报「已停止」 ────────────────────────
//
// 2026-12-18 用户原话：「停止功能包含的不止是停止更新还有检查功能」。
// 在此之前**没有任何中止路径**：一轮全量审计实测 5–13 分钟，点错了只能等。
//
// 这一节的判据核心是**措辞诚实**：协作式中止只能保证「请求已发出」，
// 已发出的那几行要收尾。如果 bridge 直接回「已停止」，面板会立刻变回
// 「立即检查」，而进程其实还在跑 —— 那正是本项目反复出现的那类假 ok。
{
  const cancelRoute = byName.get('cancel')
  check('cancel: 端点存在', Boolean(cancelRoute))
  if (cancelRoute) {
    // handler 是 HTTP 形状 `(req, res)`，必须用 fakeReqRes 造一对假的，
    // 不能直接传 body —— 那会撞上 writeJson 里的 res.setHeader 崩掉。
    const callCancel = async (payload) => {
      const { req, res, out } = fakeReqRes({ body: JSON.stringify(payload ?? {}) })
      await cancelRoute.handler(req, res)
      return out.payload
    }
    // ① 正常调用：必须返回 accepted（而不只是 ok）
    const r1 = await callCancel({ what: 'audit' })
    eq('cancel: what=audit 返回 accepted=true', r1?.accepted, true)
    // ② ★ 不许出现「已停止」这种结论字段 —— 只有 accepted。
    //    判据是「有没有 stopped 字段」，不是措辞：措辞会改，字段是硬的。
    check('cancel 诚实性: 不许返回 stopped 字段（那只可能是假的）',
      !('stopped' in (r1 || {})), JSON.stringify(r1))
    // ③ 未知键被拒（与其他端点的 strict 校验一致）
    const r2 = await callCancel({ bogusKey: 1 })
    eq('cancel: 未知键被拒', r2?.ok, false)
    check('cancel: 未知键的报错可读', /unknown field/i.test(String(r2?.error)), String(r2?.error))
    // ④ 不支持的 what 必须明确拒绝，而不是静默当成 audit
    const r3 = await callCancel({ what: 'apply' })
    eq('cancel: what=apply 被拒（未实现就别假装）', r3?.ok, false)
    check('cancel: 拒绝理由点名只支持 audit', /audit/.test(String(r3?.error)), String(r3?.error))
  }

  // ⑤ 前端：按钮只在真正在跑时出现，且点完不许自称已停。
  {
    const cs = readFileSync(join(PLUGIN, 'client.js'), 'utf8')
    check('cancel: 前端有停止按钮调用 cancel 桥',
      /callBridge\('cancel'/.test(cs), '')
    check('cancel: 停止按钮只在 jobRunning 时渲染',
      /jobRunning\s*\n?\s*\?\s*h\('button'/.test(cs) || /jobRunning\s*\?\s*h\('button'/.test(cs), '')
    // 措辞：必须是「已请求」，不许是「已停止」。
    check('cancel 诚实性: 前端文案是「已请求中止」而不是「已停止」',
      /已请求中止/.test(cs) && !/已停止审计/.test(cs), '')
  }
}

// ── job 快照：已结束的 elapsedMs 是历史事实，不许随查询时间增长 ────────────
//
// 2026-12-18 实测：状态快照报 `elapsedMs: 7033966`（**117 分钟**），
// 而那一轮真实墙钟只有几分钟 —— job 结束很久之后，每次轮询仍在用
// 「现在减开始」重算。面板据此显示「已跑 117 分钟」，读起来像卡死。
//
// 这是「读一个快照时顺带改写了事实」的典型形态：running 为 false 时，
// elapsedMs 必须是 finishedAt - startedAt，且两次轮询之间**逐字节相同**。
{
  const { createAuditJob } = await import('../plugins/dsh-auto-update/lib/audit-job.js')
  const job = createAuditJob(async () => {
    await new Promise((r) => setTimeout(r, 350))
    return { at: 'x', total: 1, rows: [] }
  })
  await job.run({ force: false })
  const a = job.snapshot()
  await new Promise((r) => setTimeout(r, 900))
  const b = job.snapshot()
  check('job: 结束时有真实耗时（>0，证明这条判据不是恒真）', a.elapsedMs >= 300, 'a=' + a.elapsedMs)
  check('job: 结束后的 elapsedMs 不随轮询增长', a.elapsedMs === b.elapsedMs,
    `a=${a.elapsedMs} b=${b.elapsedMs} delta=${b.elapsedMs - a.elapsedMs}`)
}

// ── 停止之后再检查：必须立刻开新一轮，不许等被中止的旧轮 ─────────────────
//
// 2026-12-18 真机：「点检查 → 点停止 → 再点检查」会卡住，然后才继续执行。
// 两个缺陷叠加：
//   ① `run()` 无条件 `await inflight` —— 中止只发了信号，旧轮还在收尾
//      （已发出的行各带 90 秒硬超时），再点检查就成了「先等它跑完」。
//   ② 旧轮的 `finally` 会写 `state.running=false; inflight=null`，
//      即使不等，也会把**刚开的新一轮**抹掉。
//
// 判据用假 runFn 精确复现这个时序，不依赖真网络。
{
  const { createAuditJob } = await import('../plugins/dsh-auto-update/lib/audit-job.js')
  let round = 0
  const job = createAuditJob(async (opts, onProgress) => {
    round += 1
    const my = round
    const sig = opts.signal
    const total = 20
    for (let i = 0; i < total; i++) {
      if (sig?.aborted) { onProgress(i, total); return { at: 'x', total: i, cancelledRows: total - i, round: my } }
      await new Promise((r) => setTimeout(r, 80))
      onProgress(i + 1, total)
    }
    return { at: 'x', total, round: my }
  })

  const p1 = job.run({ force: false })
  await new Promise((r) => setTimeout(r, 260))
  const ab = job.abort()
  check('停止后重开: abort 被接受', ab?.accepted !== false && ab?.aborted === true, JSON.stringify(ab))

  // ★ 关键：再点检查必须**立刻**回到 running 的新一轮，而不是等旧轮收尾。
  const t0 = Date.now()
  const p2 = job.run({ force: false })
  await new Promise((r) => setTimeout(r, 120))
  const s = job.snapshot()
  check('停止后重开: 新的一轮已经开跑（不是卡在等待）',
    s.running === true && s.done >= 1, JSON.stringify({ running: s.running, done: s.done }))

  const r2 = await p2
  const dt2 = Date.now() - t0
  check('停止后重开: 第二轮完整跑完（20 行，不是被旧轮抹掉）',
    r2?.result?.round === 2 && r2?.result?.total === 20, JSON.stringify({ round: r2?.result?.round, total: r2?.result?.total }))
  check('停止后重开: 第二轮没有被旧轮收尾拖住', dt2 < 3000, 'dt2=' + dt2)

  const r1 = await p1
  check('停止后重开: 第一轮真的被中止（没跑满 20 行）',
    (r1?.result?.total ?? 99) < 20, JSON.stringify({ total: r1?.result?.total }))
  check('停止后重开: 第一轮如实报出未跑的行数',
    (r1?.result?.cancelledRows ?? 0) > 0, JSON.stringify({ cancelledRows: r1?.result?.cancelledRows }))
}

// ── 升级成功后，那一行必须从快照里消失（不许靠等复用窗口过期）──────────
//
// 2026-12-18 真机：`chrome-devtools` 点更新 → 等了读秒 → 「没什么反应」，
// 那一行**还在**；再点更新直接秒完成。
//
// 根因不是升级失败，而是升级后的重跑审计**命中了整轮复用窗口**
// （reuseResultMinutes 默认 10）：`runAudit(false)` 拿到 4 分钟前那份
// 升级前快照原样返回，于是那一行照旧是 outdated。再点一次时 doApply 的
// 执行前复检发现已是最新，就秒回「无需重启」—— 这就是"直接完成"。
//
// 修法不是"升级后强制 force 重跑全量"（那要 5–13 分钟），而是**就地修正**：
// `applied[]` 里已有 `verification.actual`（安装后重跑探针实测到的版本），
// 拿这个事实改快照，与真跑一轮等价且是即时的。
{
  const { patchSnapshotAfterApply } = await import('../plugins/dsh-auto-update/index.js')
  const mkSnap = () => ({
    at: '2026-12-18T00:00:00Z', auditType: 'all', total: 2,
    tally: { outdated: 1, current: 1 },
    rows: [
      { name: 'chrome-devtools', kind: 'mcp', state: 'outdated', local: '1.16.0', latest: '1.17.0', remedy: { auto: 'npm-global' } },
      { name: 'other', kind: 'mcp', state: 'current', local: '2.0.0', latest: '2.0.0', remedy: null },
    ],
  })

  // ① 阳性：成功的升级必须把那一行改成 current，并**清掉 remedy**
  {
    const r = patchSnapshotAfterApply(mkSnap(), [
      { name: 'chrome-devtools', kind: 'mcp', ok: true, verification: { installed: true, actual: '1.17.0' } },
    ])
    const row = r.snapshot.rows.find((x) => x.name === 'chrome-devtools')
    eq('apply 后快照: 成功升级的行改成 current', row?.state, 'current')
    eq('apply 后快照: local 换成实测版本', String(row?.local), '1.17.0')
    // remedy 不清掉，面板还会画一个「更新」按钮 —— 那正是用户点下去"直接完成"的原因
    eq('apply 后快照: remedy 被清掉（否则还画更新按钮）', row?.remedy, null)
    check('apply 后快照: 标明这份快照被升级动作修正过', Boolean(r.snapshot.patchedByApply), '')
    check('apply 后快照: tally 跟着重算', r.snapshot.tally?.current === 2, JSON.stringify(r.snapshot.tally))
    // 兄弟行必须原样
    const sib = r.snapshot.rows.find((x) => x.name === 'other')
    check('apply 后快照: 兄弟行未被改动',
      sib?.state === 'current' && sib?.local === '2.0.0', JSON.stringify(sib))
  }

  // ② 阴性：失败的不许改（否则会把没装成的说成已是最新）
  {
    const r = patchSnapshotAfterApply(mkSnap(), [
      { name: 'chrome-devtools', kind: 'mcp', ok: false, verification: { installed: false, actual: null } },
    ])
    eq('apply 后快照阴性: 升级失败时一行都不改', r.changed, 0)
  }
  // ③ 阴性：ok:true 但验证读不到 actual（不许猜一个版本）
  {
    const r = patchSnapshotAfterApply(mkSnap(), [
      { name: 'chrome-devtools', kind: 'mcp', ok: true, verification: { installed: true, actual: null } },
    ])
    eq('apply 后快照阴性: 没有实测版本时不猜', r.changed, 0)
  }
  // ④ 阴性：skippedBecause（already-latest）不算真升级
  {
    const r = patchSnapshotAfterApply(mkSnap(), [
      { name: 'chrome-devtools', kind: 'mcp', ok: true, skippedBecause: 'already-latest', verification: { actual: '1.17.0' } },
    ])
    eq('apply 后快照阴性: 被跳过的条目不算升级', r.changed, 0)
  }
}

// 汇总
// ══════════════════════════════════════════════════════════════════════

console.log('\n' + '='.repeat(62))
console.log(`PASS ${PASS.length}   FAIL ${FAIL.length}   SKIP ${SKIP.length}`)
if (SKIP.length) {
  console.log('\n跳过项（未取证，不算通过也不算失败）:')
  for (const [n, d] of SKIP) console.log('  ~ ' + n + '  ' + d)
}

if (FAIL.length) {
  console.log('\n失败项:')
  for (const [n, d] of FAIL) console.log('  - ' + n + '  ' + d)
}
console.log('='.repeat(62))
// 用 exitCode 而不是 process.exit()：本门禁里还有未释放的句柄（mkdtemp 的
// 临时目录、可用性探测留下的 socket），在 Windows 上 `process.exit()` 会在
// 句柄回收中途把进程掐掉，libuv 报
//   Assertion failed: !(handle->flags & UV_HANDLE_CLOSING), src\win\async.c:94
// 于是判据全绿、退出码却是 1 —— 拿退出码做门控的调用方会误判成失败。
process.exitCode = FAIL.length ? 1 : 0
