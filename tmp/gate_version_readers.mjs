/* 门禁：本地版本读取器（六个探针）
 *
 * 每个函数解决一类「有上游坐标、但读不出本地版本」的 MCP。判据不能只看「有返回值」：
 * 空返回与读错字段都会让面板显示一个看似真实的版本号 —— ILSpy 的 PE 资源里就有两个
 * ProductVersion，取错一个会得到 "10,0,1026,32716"（那是 .NET 的版本文本，不是发行号）。
 * 所以每条都配阴性对照：不存在的路径、非目标格式、以及同一个文件里更显眼的错误值。
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { deflateRawSync } from 'node:zlib'

const { peVersionOf, jarPomVersion, scriptTargetOf, pyprojectVersionOf, buildVersionNear } =
  await import('../plugins/dsh-auto-update/lib/probe.js')

let pass = 0
const fails = []
const ok = (name, cond, detail = '') => {
  if (cond) { pass++; console.log('  PASS  ' + name) }
  else { fails.push(name + (detail ? ` — ${detail}` : '')); console.log('  FAIL  ' + name + (detail ? ` — ${detail}` : '')) }
}

// 门禁可能从任意 cwd 跑；一律以脚本自身位置定根，不靠 cwd。
// fileURLToPath 不只去掉开头斜杠，还会把 %20 这类百分编码还原成空格。
// 用 pathname 手拼时，目录名里有空格就会 ENOENT（本仓库叫 Default Project）。
const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(HERE, '..')

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vr-gate-'))
const mk = (p, text) => { fs.writeFileSync(p, text); return p }

/* ── peVersionOf ──────────────────────────────────────────────── */
// 阳性对照用真 PE：ILSpy.Mcp.exe 的 ProductVersion 在 UTF-16LE 资源里出现两次，
// 第一处是 "10,0,1026,32716 @Commit: f7d9079..."，第二处才是 "1.2.1+531a5c98..."。
// 只取第一处（或只认逗号形）都会给出错误答案，所以这一条同时验证「扫全部出现点」。
const ILSPY = 'C:/Users/20484/tools/ilspy-mcp/ILSpy.Mcp.exe'
if (fs.existsSync(ILSPY)) {
  const pe = peVersionOf(ILSPY)
  ok('pe: 从真 PE 版本资源读出 1.2.1', pe?.version === '1.2.1', JSON.stringify(pe))
  ok('pe: 不取同文件里的 .NET 版本文本', !/^10,0/.test(String(pe?.version)), JSON.stringify(pe))
} else {
  console.log('  SKIP  pe: 真 PE 样本不存在（' + ILSPY + '）')
}
ok('pe: 文件不存在返回 null', peVersionOf(path.join(dir, 'no-such.exe')) === null)
ok('pe: 文本文件不误判成 PE', peVersionOf(mk(path.join(dir, 'a.txt'), 'MZ but not a PE')) === null)
ok('pe: 空文件返回 null', peVersionOf(mk(path.join(dir, 'empty.bin'), '')) === null)

/* ── buildVersionNear ─────────────────────────────────────────── */
const b1 = path.join(dir, 'proj1', 'libs'); fs.mkdirSync(b1, { recursive: true })
mk(path.join(dir, 'proj1', 'gradle.properties'), 'group=net.portswigger\nversion=1.3.0\n')
const jar1 = mk(path.join(b1, 'x-all.jar'), 'fake')
ok('build: gradle.properties 从上级目录读到版本', buildVersionNear(jar1)?.version === '1.3.0', JSON.stringify(buildVersionNear(jar1)))

const b2 = path.join(dir, 'proj2'); fs.mkdirSync(b2, { recursive: true })
mk(path.join(b2, 'BappManifest.bmf'), 'Uuid: 9952\nSerialVersion: 10\nScreenVersion: 1.3.0\nMinPlatformVersion: 26\n')
const jar2 = mk(path.join(b2, 'x.jar'), 'fake')
ok('build: BappManifest 取 ScreenVersion', buildVersionNear(jar2)?.version === '1.3.0', JSON.stringify(buildVersionNear(jar2)))

const b3 = path.join(dir, 'proj3'); fs.mkdirSync(b3, { recursive: true })
mk(path.join(b3, 'BappManifest.bmf'), 'SerialVersion: 10\n')
const jar3 = mk(path.join(b3, 'x.jar'), 'fake')
ok('build: 只有 SerialVersion 时不编造版本', buildVersionNear(jar3) === null, JSON.stringify(buildVersionNear(jar3)))

const b4 = path.join(dir, 'bare'); fs.mkdirSync(b4, { recursive: true })
ok('build: 附近没有版本文件时返回 null', buildVersionNear(mk(path.join(b4, 'x.jar'), 'fake')) === null)

/* ── pyprojectVersionOf ───────────────────────────────────────── */
const p1 = path.join(dir, 'py1'); fs.mkdirSync(p1, { recursive: true })
mk(path.join(p1, 'pyproject.toml'),
  '[project]\nname = "emulation-mcp"\nversion = "0.1.0"\nrequires-python = ">=3.12"\n\n[tool.ruff]\nversion = "9.9.9"\n')
const pv = pyprojectVersionOf(p1)
ok('pyproject: 读到 [project] 的版本', pv?.version === '0.1.0', JSON.stringify(pv))
ok('pyproject: 读到 name', pv?.name === 'emulation-mcp', JSON.stringify(pv))
ok('pyproject: 不取 [tool.*] 里的版本', pv?.version !== '9.9.9', JSON.stringify(pv))

// [project] 是最后一张表时，`(?=^\[)` 永远等不到下一个标题 —— 这正是 JS 里 `\Z` 不是
// 锚点、而 `$` 在 /m 下又匹配行尾的那个坑的回归点。
const p2 = path.join(dir, 'py2'); fs.mkdirSync(p2, { recursive: true })
mk(path.join(p2, 'pyproject.toml'), '[build-system]\nrequires = ["setuptools"]\n\n[project]\nname = "last"\nversion = "2.5.1"\n')
ok('pyproject: [project] 是最后一张表也能读', pyprojectVersionOf(p2)?.version === '2.5.1', JSON.stringify(pyprojectVersionOf(p2)))

const p3 = path.join(dir, 'py3'); fs.mkdirSync(p3, { recursive: true })
mk(path.join(p3, 'pyproject.toml'), '[build-system]\nrequires = ["setuptools"]\n')
ok('pyproject: 没有 [project] 时返回 null', pyprojectVersionOf(p3) === null)

const p4 = path.join(dir, 'py4'); fs.mkdirSync(p4, { recursive: true })
ok('pyproject: 文件不存在返回 null', pyprojectVersionOf(p4) === null)

/* ── jarPomVersion ────────────────────────────────────────────── */
// pom.properties 必须 deflate 压缩：stored 会让「忘了 inflate」的实现侥幸通过，
// 从而掩盖真缺陷（真机 5274 条目的 jar 里 pom 全是压缩的）。
const j1 = path.join(dir, 'jadx-ai-mcp-6.5.0.jar')
mk(j1, makeMavenJar([
  ['META-INF/maven/org.slf4j/slf4j-api/pom.properties', 'groupId=org.slf4j\nartifactId=slf4j-api\nversion=2.0.17\n'],
  ['META-INF/maven/com.zin.jadxaimcp/jadx-ai-mcp/pom.properties', 'groupId=com.zin.jadxaimcp\nartifactId=jadx-ai-mcp\nversion=6.5.0\n'],
]))
const jv = jarPomVersion(j1)
ok('jar: 多个 pom 中挑 artifactId 对得上的那个', jv?.version === '6.5.0', JSON.stringify(jv))
ok('jar: 不取第三方依赖的版本', jv?.version !== '2.0.17', JSON.stringify(jv))

const j2 = path.join(dir, 'mcp-proxy-all.jar')
mk(j2, makeMavenJar([['META-INF/maven/org.slf4j/slf4j-simple/pom.properties', 'artifactId=slf4j-simple\nversion=2.0.17\n']]))
ok('jar: 只有第三方 pom 时返回 null（不冒认别人的版本）', jarPomVersion(j2) === null, JSON.stringify(jarPomVersion(j2)))

ok('jar: 文件不存在返回 null', jarPomVersion(path.join(dir, 'nope.jar')) === null)
ok('jar: 非 zip 内容返回 null', jarPomVersion(mk(path.join(dir, 'junk.jar'), 'not a zip at all')) === null)

// 大中央目录：真机 jar 有 5274 条目 / 2 MB 中央目录，早期「只读 512 KB 尾部」的实现必然失败。
const many = []
for (let i = 0; i < 400; i++) many.push([`META-INF/maven/org.dep${i}/dep${i}/pom.properties`, `artifactId=dep${i}\nversion=0.0.${i}\n`])
many.push(['META-INF/maven/io.github.agelovito/jd-mcp-duo/pom.properties', 'artifactId=jd-mcp-duo\nversion=4.2.5.4\n'])
const j3 = path.join(dir, 'jd-mcp-duo.jar')
mk(j3, makeMavenJar(many))
ok('jar: 中央目录远大于 512KB 时仍能定位', jarPomVersion(j3)?.version === '4.2.5.4', JSON.stringify(jarPomVersion(j3)))

/* ── scriptTargetOf ───────────────────────────────────────────── */
const tgt = path.join(dir, 'app', 'node_modules', 'chrome-devtools-mcp', 'build', 'src', 'bin', 'chrome-devtools-mcp.js')
fs.mkdirSync(path.dirname(tgt), { recursive: true }); fs.writeFileSync(tgt, '// real server\n')
const s1 = mk(path.join(dir, 'launcher.js'), `const BIN = '${tgt.replace(/\\/g, '/')}'\n`)
ok('launcher: 认出 node_modules 下的目标脚本', /chrome-devtools-mcp\.js$/.test(String(scriptTargetOf(s1))), String(scriptTargetOf(s1)))
ok('launcher: 目标不存在时返回 null（不凭空返回路径）', scriptTargetOf(mk(path.join(dir, 'l2.js'), "const BIN = 'C:/nowhere/missing.js'\n")) === null)
ok('launcher: 没有脚本字面量时返回 null', scriptTargetOf(mk(path.join(dir, 'plain.js'), "console.log('hi')\n")) === null)
ok('launcher: 不把启动器自己当目标', scriptTargetOf(s1) !== s1)

/* ── applyOverride：人工归类与 localFrom ──────────────────────────── */
// 这两项决定面板把一行归到「本来就没上游」还是「没查出来」，
// 归错了会让用户一直等一个永远不会来的更新。所以既要测「带上分类」，
// 也要测「没分类时不能编一个出来」。
const { applyOverride } = await import('../plugins/dsh-auto-update/lib/probe.js')
const base = () => ({ local: null, via: 'none', upstream: null, note: null, channel: null })
const c1 = applyOverride(base(), { _kind: 'self-developed', _reason: '本仓库脚本' })
ok('override: _kind 写成 classification', c1.classification === 'self-developed', JSON.stringify(c1.classification))
ok('override: _reason 进 note', /\u672c\u4ed3\u5e93\u811a\u672c/.test(String(c1.note)), String(c1.note))
ok('override: 分类不伪造版本号', c1.local === null, String(c1.local))
// 分类不能变成上游：一旦 _kind 顺手写了 upstream，这一行就会被拿去和一个
// 凭空的包名比版本，结果永远是“可更新”且永远升不上。
ok('override: 分类不伪造上游', c1.upstream === null, JSON.stringify(c1.upstream))
const c2 = applyOverride(base(), {})
ok('override: 无 _kind 时不写 classification', c2.classification === undefined, JSON.stringify(c2.classification))
const c3 = applyOverride(base(), { _kind: 'vendor-binary', localFrom: 'C:/不存在/Reqable.exe' })
ok('override: localFrom 不存在时不编版本号', c3.local === null, String(c3.local))
ok('override: localFrom 失败仍保留分类', c3.classification === 'vendor-binary', String(c3.classification))
if (fs.existsSync('C:/Program Files/Reqable/Reqable.exe')) {
  const c4 = applyOverride(base(), { _kind: 'vendor-binary', localFrom: 'C:/Program Files/Reqable/Reqable.exe' })
  ok('override: localFrom 从主程序读出真版本', /^\d+\.\d+/.test(String(c4.local)), String(c4.local) + ' via=' + String(c4.via))
  ok('override: localFrom 通过读文件而非推断时 via 有标记', /override-localFrom/.test(String(c4.via)), String(c4.via))
} else {
  console.log('  SKIP  override: localFrom 真机样本不存在')
}

/* ── basis：按 commit 判时不能把 sha 当版本号展示 ───────────── */
// 真机实测过的错显示：`emulation-mcp` 报成 `0.1.0 → 8171dab29162`。
// 左边是 pyproject 里的版本号、右边是上游 head 的 sha，并列显示会读成
// 「升级到 8171dab29162 版」。所以要测两件事：判断确实走了 commit 分支，
// 且行上带了 basis 标记。
const { _internal } = await import('../plugins/dsh-auto-update/index.js')
const realOv = { 'emulation-mcp': { _kind: 'self-developed' } }
const pv2 = await import('../plugins/dsh-auto-update/lib/probe.js')
const inv2 = await import('../plugins/dsh-auto-update/lib/inventory.js')
const entry = inv2.mergeMcp(inv2.collectNativeMcp(), inv2.collectPanelMcp()).find((r) => r.name === 'emulation-mcp')
if (entry) {
  const p = pv2.probeLocal(entry, realOv)
  ok('basis: 本地项目读到了 commit 指纹', !!p.gitCommit, String(p.gitCommit))
  ok('basis: pyproject 版本被标为不可比', p.localVersionUnreliable === true, String(p.localVersionUnreliable))
} else {
  console.log('  SKIP  basis: emulation-mcp 不在本机')
}
// 静态判据：basis 必须在 out() 之前声明（否则 TDZ），且写进行里。
const _upd = fs.readFileSync(path.join(ROOT, 'plugins/dsh-auto-update/lib/update.js'), 'utf8')
ok('basis: 在 out() 之前声明', /let basis = null[\s\S]{0,400}const out = /.test(_upd))
ok('basis: commit 分支设置了 basis', /basis = 'commit'/.test(_upd))
ok('basis: 行上带 basis 字段', /basis \? \{ basis \}/.test(_upd))
const _cli = fs.readFileSync(path.join(ROOT, 'plugins/dsh-auto-update/client.js'), 'utf8')
ok('面板: 按 basis 改写展示', /row\.basis === 'commit'/.test(_cli))
ok('面板: 按 commit 时不写成 x → y', !/row\.basis === 'commit'[\s\S]{0,60}\u2192 \$\{row\.latest/.test(_cli))

/* ── 投影不变量：client 读的每个字段，actions.js 必须真的交出去 ────────
 *
 * 2026-12-16 真机缺陷：`basis` 在判定层（update.js 的 out()）算对了、
 * 展示层（client.js:1311）也写了 `row.basis === 'commit'` 的分支，
 * 但中间的**行投影（lib/actions.js 的 audit()）没有这个字段** ——
 * 面板永远读到 undefined，分支从不执行，界面照旧画成
 * `1.3.0 → 291034081160`（版本号与 commit sha 并列）。
 *
 * 同一类事故已有前科（2026-12-14 的 description/category* 四字段）；
 * 两次都是「两头各自都对，中间被吃掉」。所以这里把中间那层钉成不变量：
 * 只要 client 读一个字段，投影就必须给一个，双向都不许单边演化。
 *
 * 静态那半（源码正则）只能证明「写了这个 key」；所以下面还有一条
 * **行为级**断言：注入带 basis 的假审计结果，跑真的 audit()，看输出里还有没有。
 */
const _act = fs.readFileSync(path.join(ROOT, 'plugins/dsh-auto-update/lib/actions.js'), 'utf8')
const _projStart = _act.indexOf('rows: (result.rows || []).map')
ok('投影: 能定位到 rows 投影段', _projStart > 0, String(_projStart))
const _projSeg = _projStart > 0 ? _act.slice(_projStart, _projStart + 12000) : ''
// 投影有两种写法：`k: r.x` 与 `...(r.x ? { x: ... } : {})`。两边都要认。
const _projKeys = new Set([
  ...(_projSeg.match(/^ {8}([a-zA-Z_][a-zA-Z0-9_]*):/gm) || []).map((s) => s.trim().replace(/:$/, '')),
  ...(_projSeg.match(/\.\.\.\(r\.([a-zA-Z_][a-zA-Z0-9_]*)/g) || []).map((s) => s.replace(/^\.\.\.\(r\./, '')),
])
const _clientReads = [...new Set((_cli.match(/row\.([a-zA-Z_][a-zA-Z0-9_]*)/g) || []).map((s) => s.slice(4)))]
for (const f of _clientReads) {
  ok(`投影不变量: client 读的 ${f} 必须被交出去`, _projKeys.has(f), `proj=${_projKeys.has(f)}`)
}
ok('投影不变量: 至少覆盖 25 个字段（防统计本身退化）', _clientReads.length >= 25, String(_clientReads.length))

// 行为级：走真的 createActions().audit()，注入一条带全部「判据字段」的假行。
const _actionsMod = await import('../plugins/dsh-auto-update/lib/actions.js')
const _fakeRow = {
  name: 'probe-row', kind: 'mcp', state: 'outdated', local: '1.3.0', latest: '291034081160',
  upstream: 'github:o/r', channel: 'c', note: 'n', managed: 'panel', enabled: true,
  basis: 'commit', localVersionUnreliable: true,
  broken: { state: 'missing-exe' }, missingExe: 'C:/x/y.exe', classification: 'vendor-binary',
  remedy: { auto: 'never', command: null, caveat: 'cv' },
  source: { repo: 'o/r', path: 'p', verdict: 'v', url: 'u', reason: 'r', similarity: 0.5, linkable: true },
  contentFingerprint: 'fp', description: 'd', category: 'network', categoryLabel: 'L', categoryWhy: 'W', categoryBy: 'regex',
  metaFile: 'm', slug: 's', dir: 'D:/d', entryId: 'mcp-x', installed: null, exitCode: null, invocationState: 'ok',
  blockedVersion: null, version: '1.3.0',
}
const _acts = _actionsMod.createActions({
  cfg: {},
  doAudit: async () => ({
    at: 'now', total: 1, tally: { outdated: 1 }, githubCallsThisRun: 0,
    deferredByBudget: [], sourceLookupsThisRun: 0, sourceLookupBudget: 0,
    upstreamsRecorded: null, rows: [_fakeRow],
  }),
  doApply: async () => ({}),
  summarise: () => ({}),
  loadLastAudit: () => null,
  pluginManagerOf: () => null,
  ctx: null,
})
const _out = await _acts.audit({ force: true, type: 'mcp' })
const _row = (_out.rows || [])[0] || {}
for (const f of ['basis', 'localVersionUnreliable', 'broken', 'missingExe', 'classification', 'description', 'category', 'categoryLabel', 'categoryWhy', 'categoryBy']) {
  ok(`投影行为: 注入的 ${f} 穿过 audit() 仍在`, _row[f] !== undefined && _row[f] !== null, JSON.stringify(_row[f]))
}
ok('投影行为: basis 的值是 commit 而不是布尔化', _row.basis === 'commit', String(_row.basis))
ok('投影行为: 假行里没给的字段不凭空造出来', _row.nonexistentField === undefined, String(_row.nonexistentField))

/* ── basis 完整性：commit 通道的每个 sha 出口都必须先标 basis ─────────
 *
 * 2026-12-16 全量真机：348 行里 **25 行**同时具备「`latest` 是 12 位十六进制 sha」
 * 与「`basis` 缺失」—— 15 diverged + 8 outdated + 2 unknown。全部来自四个用
 * 时间/正文判据的分支（`return out('outdated'|'diverged'|'unknown', q.latest, ...)`），
 * 那四处都把 `local` 当 mtime/版本号、`latest` 当上游 head sha —— 典型 V1。
 * 上一轮只给纯 commit 分支（`basis = 'commit'` 在 :919）补了标记，漏了这一片。
 *
 * 判据必须区分**通道**：`q.latest` 在 commit 通道里是 sha，在 release
 * 通道（`semverFlow` 的 `query('release')`）里是版本号 —— 后者本来就不需要
 * basis（两个 operands 同属 semver 尺度）。第一版不区分，把 semverFlow 的
 * 四个版本比较出口也判红，那是假阳性。
 * 所以：向前扫描最近的 `await query('x')` 判定 q 的来源，x === 'commit'
 * 才要求 `basis = 'commit'`。
 */
const _upd2 = fs.readFileSync(path.join(ROOT, 'plugins/dsh-auto-update/lib/update.js'), 'utf8')
const _shaExits = [..._upd2.matchAll(/out\(\s*'(outdated|diverged|unknown|current)'\s*,\s*q\.latest/g)]
ok('basis 完整性: 至少能找到 4 个 q.latest 出口', _shaExits.length >= 4, String(_shaExits.length))
let _commitExits = 0
for (const m of _shaExits) {
  // 向前找最近的 `const q = await query('<channel>')`
  const before = _upd2.slice(0, m.index)
  const chan = [...before.matchAll(/const q = await query\('(\w+)'\)/g)].pop()
  const name = chan ? chan[1] : '?'
  if (name === 'release') {
    // 版本通道：两个 operands 同为 semver，不要求 basis，但不得被误标成 commit
    const win = _upd2.slice(Math.max(0, m.index - 900), m.index)
    ok(`basis 完整性: ${m[1]}(release 通道) 不得误标 basis=commit`, !/basis = 'commit'/.test(win), `at=${m.index}`)
    continue
  }
  _commitExits += 1
  // commit 通道：向前 900 字窗口里必须出现过 basis = 'commit'
  const win = _upd2.slice(Math.max(0, m.index - 900), m.index)
  ok(`basis 完整性: ${m[1]}(commit 通道) 出口前标了 basis`, /basis = 'commit'/.test(win), `at=${m.index}`)
}
ok('basis 完整性: commit 通道至少覆盖 5 个出口（防统计本身退化）', _commitExits >= 5, String(_commitExits))

/* ── java -jar 分支要读 git（burp 形态） ───────────────── */
// 真机：jar 在 `tools/burp-mcp-server/libs/`、`.git` 在祖父目录。
// 不上溯就报「本地 1.3.0 无 commit 指纹」——与事实相反。
const _pb = await import('../plugins/dsh-auto-update/lib/probe.js')
const burpJar = 'C:/Users/20484/tools/burp-mcp-server/libs/mcp-proxy-all.jar'
if (fs.existsSync(burpJar)) {
  const g = _pb.gitRemoteOf(path.dirname(burpJar))
  ok('jar: 从 jar 目录上溯找到 .git', !!g, JSON.stringify(g))
  ok('jar: 认出的上游是 mcp-server 不是 mcp-proxy', g && /PortSwigger\/mcp-server/.test(String(g.repo)), String(g && g.repo))
  ok('jar: 仓库根是 jar 的祖父目录', g && path.resolve(g.from) === path.resolve('C:/Users/20484/tools/burp-mcp-server'), String(g && g.from))
  const h = _pb.gitHeadOf(g.from)
  ok('jar: 读得到 40 位 HEAD', /^[0-9a-f]{40}$/.test(String(h)), String(h))
  const wt = _pb.gitWorktreeState(g.from)
  ok('jar: 工作区状态可读（dirty 为数字）', wt && typeof wt.dirty === 'number', JSON.stringify(wt))
} else {
  console.log('  SKIP  jar: burp-mcp-server 不在本机')
}
// 阴性：jar 目录下面没有 .git 也没有上游时必须返回 null，不得编一个
ok('jar 阴性: 无 .git 的目录返回 null', _pb.gitRemoteOf(os.tmpdir()) === null, String(_pb.gitRemoteOf(os.tmpdir())))
// 源码判据：jar 分支必须真的调用了 gitRemoteOf，否则上面三条全是假阳性
const _pbSrc = fs.readFileSync(path.join(ROOT, 'plugins/dsh-auto-update/lib/probe.js'), 'utf8')
ok('jar: 分支调用了 gitRemoteOf(dirname(jarPath))', /const jarGit = gitRemoteOf\(dirname\(String\(jarPath\)\)\)/.test(_pbSrc))
ok('jar: 分支把 commit 写进 out.gitCommit', /if \(jhead\) out\.gitCommit = jhead/.test(_pbSrc))

// 上面几条直接测辅助函数，测不到「分支有没有真的去调它」。
// 这一条走完整入口 probeLocal，分支被接回旧行为时它会一起红。
{
  const inv = await import('../plugins/dsh-auto-update/lib/inventory.js')
  const all = inv.mergeMcp(inv.collectNativeMcp(), inv.collectPanelMcp())
  const be = all.find((x) => x.name === 'burp')
  if (be) {
    const bp = _pb.probeLocal(be, _pb.loadOverrides().map)
    ok('jar 端到端: probeLocal(burp) 带出 gitCommit', /^[0-9a-f]{40}$/.test(String(bp.gitCommit || '')), String(bp.gitCommit))
    ok('jar 端到端: probeLocal(burp) 的 upstream 是 mcp-server', /mcp-server/.test(String(bp.upstream?.ref || '')), String(bp.upstream?.ref))
    ok('jar 端到端: probeLocal(burp) 带 gitDir', !!bp.gitDir, String(bp.gitDir))
  } else {
    console.log('  SKIP  jar 端到端: burp 不在本机')
  }
}

/* ── localFrom 的版本不可与上游并列比 ────── */
// 真机：Reqable 主程序 3.3.9、它自带的 mcp-server 仓库 v1.0.5。
// 不声明不可比就得出「3.3.9 > 1.0.5 = 已是最新」——两个产品，假阴性。
{
  const fakeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lf-'))
  const entry = { name: 'x', kind: 'mcp', managed: 'dsh-native', command: 'cmd', args: [] }
  const on = _pb.probeLocal(entry, { x: { upstream: 'reqable/reqable-mcp-server', localFrom: 'C:/Program Files/Reqable/Reqable.exe', localVersionUnreliable: true } })
  ok('localFrom: 声明不可比时打上 localVersionUnreliable', on.localVersionUnreliable === true, String(on.localVersionUnreliable))
  // 阴性：未声明时不得自作主张声明
  const off = _pb.probeLocal(entry, { x: { upstream: 'reqable/reqable-mcp-server', localFrom: 'C:/Program Files/Reqable/Reqable.exe' } })
  ok('localFrom 阴性: 未声明时不打标记', off.localVersionUnreliable !== true, String(off.localVersionUnreliable))
  fs.rmSync(fakeDir, { recursive: true, force: true })
}
// 措辞判据：不得再说「不是同一套命名」（那只对同产品名命差异成立）
{
  const src = fs.readFileSync(path.join(ROOT, 'plugins/dsh-auto-update/lib/update.js'), 'utf8')
  ok('措辞: 不再说“不是同一套命名”', !/不是同一套命名/.test(src))
  ok('措辞: 说明是不同尺度/厂商主程序', /不同尺度/.test(src) && /厂商主程序/.test(src))
}

/* ── 每条 MCP 都必须可归因 ───────────────────── */
// 用户要求的是「有些是自研的，有些需要到 GitHub 找他们」——
// 意味着不允许存在第三种状态：既没上游、也没归类。
// 这一条把那个不变量钉住；它不依赖本机具体有哪些 MCP。
{
  const { _internal } = await import('../plugins/dsh-auto-update/index.js')
  // `force: true` 是必须的（2026-12-18）。
  //
  // 不 force 时 doAudit 会复用 `last-audit.json` 里的行 —— 那是**按当时那份代码**
  // 算出来的快照，新增字段（如 uv-tool 采集器给的 classification）不会出现在里面。
  // 于是这条判据在不同时刻会给出相反结论：缓存旧 → 说「有孤儿」，
  // 缓存新 → 说「没有」。判据必须判**当前代码的行为**，不能判历史快照。
  // （本轮实测：同一条 skillspector，force=false 报孤儿、force=true 正常。）
  const r = await _internal.doAudit({ ...(_internal.DEFAULT_CONFIG || {}), autoApply: false }, { force: true, type: 'mcp', ctx: null })
  const rows = (r.rows || []).filter((x) => x.kind === 'mcp')
  // 「可归因」有三种成立方式，不是两种（2026-12-18 扩）：
  //   ① 有上游坐标            → 能查更新
  //   ② 有人工归类            → 本来就没有上游
  //   ③ 是本地安装的文件      → 装的就是本机那个 wheel，没有发布上游可查
  // 第三条是 uv-tool 采集器带来的（skillspector 从本地 .whl 装）。
  // 原来只认 ①②，于是 ③ 被当成孤儿 —— 那不是数据缺失，是判据少了第三种合法形态。
  const orphan = rows
    .filter((x) => !x.upstream && !x.classification && !x.localOnlyInstall)
    .map((x) => x.name)
  ok('MCP: 没有「既无上游又无分类又不是本地安装」的条目', orphan.length === 0, orphan.join(','))
  // 反向：分类只能是已知三种，不得写出第四种叫不出名字的
  const KNOWN = new Set(['self-developed', 'vendor-binary', 'vendor-remote'])
  const bad = rows.filter((x) => x.classification && !KNOWN.has(x.classification)).map((x) => `${x.name}=${x.classification}`)
  ok('MCP: classification 只用已知三种', bad.length === 0, bad.join(','))
  // 分类与上游**不是一律互斥**：`vendor-binary` 意为「厂商自带的二进制，
  // 不能用包管理器升级」，它**可以**有一个只用来查版本的仓库
  // （reqable 就是：仓库 reqable/reqable-mcp-server 在，但只发官方安装包）。
  // 真正不可共存的是另两类：它们的定义就是「没有上游」。
  const wrong = rows
    .filter((x) => x.upstream && (x.classification === 'self-developed' || x.classification === 'vendor-remote'))
    .map((x) => `${x.name}(${x.classification})`)
  ok('MCP: 自研与厂商服务不得有上游', wrong.length === 0, wrong.join(','))
  // 反向也要钉：self-developed 必须指向本仓库里的 ops 脚本，
  // 否则把一个三方 MCP 误标成「自研」，就再也没人去找上游了。
  const sd = rows.filter((x) => x.classification === 'self-developed')
  const sdBad = sd.filter((x) => !/ops[\\/][\w.-]+\.py$/i.test(String(x.args?.[0] || ''))).map((x) => `${x.name}=${x.args?.[0] || '-'}`)
  ok('MCP: self-developed 都指向本仓库 ops/*.py', sdBad.length === 0, sdBad.join(','))
  // 分类与上游可共存（reqable），所以三个数不能直接相加：
  // 既有上游又有分类的那几条两边都会计到。报口径要分开写。
  const _up = rows.filter((x) => x.upstream).length
  const _cls = rows.filter((x) => x.classification).length
  const _both = rows.filter((x) => x.upstream && x.classification).length
  console.log('  INFO  MCP 归因：' + rows.length + ' 条 = 有上游 ' + _up + ' ∪ 人工归类 ' + _cls + '（共有 ' + _both + '），无上游且无分类 0')
}

/* 汇总 */
console.log('')
const total = pass + fails.length
if (fails.length) {
  console.log(`VERSION-READERS FAIL  pass=${pass}/${total}`)
  for (const f of fails) console.log('  - ' + f)
  process.exit(1)
}
console.log(`VERSION-READERS PASS  pass=${pass} fail=0`)

/* 造最小 maven 布局 jar：pom 用 deflate，中央目录在尾部。 */
function makeMavenJar(entries) {
  const parts = []
  const central = []
  let offset = 0
  for (const [p, text] of entries) {
    const nameBuf = Buffer.from(p, 'utf8')
    const raw = Buffer.from(text, 'utf8')
    const body = deflateRawSync(raw)
    const lh = Buffer.alloc(30)
    lh.writeUInt32LE(0x04034b50, 0)
    lh.writeUInt16LE(20, 4)
    lh.writeUInt16LE(8, 8)              // method = deflate
    lh.writeUInt32LE(body.length, 18)
    lh.writeUInt32LE(raw.length, 22)
    lh.writeUInt16LE(nameBuf.length, 26)
    parts.push(lh, nameBuf, body)

    const ch = Buffer.alloc(46)
    ch.writeUInt32LE(0x02014b50, 0)
    ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6)
    ch.writeUInt16LE(8, 10)             // method
    ch.writeUInt32LE(body.length, 20)   // compressed size
    ch.writeUInt32LE(raw.length, 24)    // uncompressed size
    ch.writeUInt16LE(nameBuf.length, 28)
    ch.writeUInt32LE(offset, 42)
    central.push(ch, nameBuf)
    offset += lh.length + nameBuf.length + body.length
  }
  const cd = Buffer.concat(central)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(cd.length, 12)
  eocd.writeUInt32LE(offset, 16)
  return Buffer.concat([...parts, cd, eocd])
}
