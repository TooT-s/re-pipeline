/**
 * 本地版本探测 + 上游坐标推导。
 *
 * 核心事实：DSH 原生 MCP 的「版本」不在 bundle 里，而在命令指向的那个东西里 ——
 *   context-mode → node .../npm/node_modules/context-mode/cli.mjs → 该包的 package.json → 2.2.1
 *   xerj         → C:\Users\20484\.xerj\bin\xerj.exe             → `xerj --version` → 1.0.0-rc.101
 *   restack      → D:\python.exe ops/stack_mcp.py                → 本地脚本，无发布坐标
 *   drawio       → npx -y @next-ai-drawio/mcp-server@latest      → npm 包，可直接比对
 * 所以先按命令形态分派「本地版本从哪读」，再由 overrides 文件补「上游是谁」。
 * 没有 overrides、探针也推不出坐标的，就只报 local-only —— 不猜一个仓库然后声称「有更新」。
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync, statSync, openSync, readSync, closeSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { execFileSync } from 'node:child_process'
import { inflateRawSync } from 'node:zlib'
import { dirname, join, basename, sep, isAbsolute } from 'node:path'
import { homedir } from 'node:os'
import { DSH_HOME } from './inventory.js'

const readJson = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')) } catch { return null } }

/** 解释器：当作「跑脚本的壳」，它们的 --version 说明不了 MCP 的版本。 */
const INTERPRETERS = new Set(['node', 'nodejs', 'python', 'python3', 'py', 'pwsh', 'powershell', 'cmd', 'java', 'deno', 'bun', 'uv', 'uvx', 'pipx'])

/**
 * 本地 checkout 的「上游目录」：`package.json` 在子目录、`.git` 在仓库根是常见布局
 * （`AntiDebug_Breaker/mcp/package.json` + `AntiDebug_Breaker/.git`）。
 *
 * 从 package.json 所在目录上溯，找到第一个带 `.git` 的目录；找不到就用原目录。
 * 不这样归一，`gitRemoteOf` 就得靠上溯去猜，而且会丢掉“仓库根”这个有用的事实。
 *
 * @param {string} dir
 * @returns {string}
 */
export function repoRootOf(dir) {
  let cursor = String(dir || '')
  if (!cursor) return cursor
  for (let i = 0; i < 4; i++) {
    if (existsSync(join(cursor, '.git'))) return cursor
    const parent = dirname(cursor)
    if (parent === cursor) break
    cursor = parent
  }
  return String(dir || '')
}

/** 用户/脚本可维护的上游坐标表；不存在就是空。 */
export function loadOverrides() {
  const p = join(DSH_HOME, 'auto-update', 'upstreams.json')
  const doc = readJson(p)
  if (!doc) return { file: p, map: {} }
  return { file: p, map: doc.servers || doc || {} }
}

/**
 * 哪些 `via` 才够格被**自动记进** upstreams.json。
 *
 * 「新装一个 MCP/skill 就自动记住它的上游」听起来只要写文件，但写错比不写更坏：
 * 一条假上游会让面板永远报「有新版」，而 agent 照着升级会把东西换成别的软件。
 * 本仓库已经踩过两次（`CyberChef-MCP-v11/package.json` 声明的是它 vendor 的
 * CyberChef 本体；`AntiDebug_Breaker/mcp` 的包名未必存在于 npm）。
 *
 * 所以只有**从已安装产物的元数据里读出来**的坐标才算强证据 —— 这些值不可能是
 * 我们猜的，它们就在包自己的清单里：
 *
 *   package.json:<name>        包自己声明的名字（且目录在 node_modules 下）
 *   dist-info:<name>           Python 包装出来的 dist-info
 *   dist-info(direct_url):<n>  PEP 610 的 direct_url.json，直装记录
 *   venv-direct_url:<name>     同上，venv 形态
 *   pyproject:<name>           本地项目自己声明的名字
 *   git-origin:<owner/repo>    .git/config 里的 origin —— 最硬的证据
 *   launcher-target:<name>     启动器指向的包
 *   jar-pom:<group>/<art>      Maven pom 里的坐标
 *
 * 刻意**不包括** `pe-resource` / `binary(no --version)` / `port-owner*` /
 * `npx-cache`：那些只说得出「有个版本号」，说不出「它来自哪个仓库」。
 */
const STRONG_VIA = /^(package\.json|dist-info|dist-info\(direct_url\)|venv-direct_url|pyproject|git-origin|launcher-target|jar-pom):/

/**
 * 把一个上游坐标记进 upstreams.json（幂等）。
 *
 * 只补**没有**的条目，绝不覆盖已有的 —— 用户手工核对过的坐标永远优先于
 * 探针这一次的推断。这是本文件 `applyOverride` 那条「人工优先」的对偶：
 * 自动记录只能填空，不能改答案。
 *
 * @param {string} name - 条目名（与 inventory 行上的 name 一致）。
 * @param {object} probe - `probeLocal` 的返回值。
 * @returns {{written: boolean, reason: string, file: string}}
 */
export function rememberUpstream(name, probe) {
  const file = join(DSH_HOME, 'auto-update', 'upstreams.json')
  if (!name || !probe || !probe.upstream) {
    return { written: false, reason: '没有可记录的上游坐标', file }
  }
  if (!STRONG_VIA.test(String(probe.via || ''))) {
    // 弱证据不落盘。它仍然会参与本次审计（面板上照常判断），
    // 只是不作为长期事实 —— 下次审计重新推一遍即可。
    return { written: false, reason: `证据不够强（via=${probe.via || 'none'}），不写入 upstreams.json`, file }
  }
  const doc = readJson(file) || {}
  const servers = mergeServers(doc)
  if (servers[name]) {
    return { written: false, reason: 'upstreams.json 里已有这一条（人工核对过，不覆盖）', file }
  }
  const eco = probe.upstream.eco
  const rec = {}
  if (eco === 'npm') rec.npm = String(probe.upstream.ref)
  else if (eco === 'pypi') rec.pypi = String(probe.upstream.ref)
  else rec.upstream = String(probe.upstream.ref)
  // 本地版本一起记：将来探针读不出来时，这里还有一份当时的事实。
  if (probe.local) rec.localVersion = String(probe.local)
  rec.channel = `自动记录（${probe.via}）`
  servers[name] = rec
  const next = { ...doc, servers }
  try {
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, JSON.stringify(next, null, 2) + '\n', 'utf8')
  } catch (error) {
    return { written: false, reason: `写入失败：${error?.message ?? error}`, file }
  }
  return { written: true, reason: `已记录 ${eco}:${probe.upstream.ref}（${probe.via}）`, file }
}

/**
 * 批量版：一次读、一次写。
 *
 * 逐条调 `rememberUpstream` 在 342 行的审计里就是 342 次读写同一个文件 ——
 * 慢，而且中途被中断会留下半截结果。审计只需要**一次**落盘。
 *
 * `candidates` 是 `[{name, probe}]`。返回实际写进去的名字（不含已存在的）。
 *
 * @param {Array<{name: string, probe: object}>} candidates
 * @returns {{written: string[], skipped: number, file: string, error: string|null}}
 */
export function rememberUpstreams(candidates) {
  const file = join(DSH_HOME, 'auto-update', 'upstreams.json')
  const empty = { written: [], skipped: 0, file, error: null }
  if (!Array.isArray(candidates) || candidates.length === 0) return empty
  const doc = readJson(file) || {}
  let servers
  try { servers = mergeServers(doc) } catch { servers = {} }
  const written = []
  let skipped = 0
  for (const c of candidates) {
    const name = c?.name
    const probe = c?.probe
    if (!name || !probe?.upstream) { skipped++; continue }
    if (!STRONG_VIA.test(String(probe.via || ''))) { skipped++; continue }
    // 已存在的一律不动：人工核对过的坐标优先于自动推断。
    if (servers[name]) { skipped++; continue }
    const eco = probe.upstream.eco
    const rec = {}
    if (eco === 'npm') rec.npm = String(probe.upstream.ref)
    else if (eco === 'pypi') rec.pypi = String(probe.upstream.ref)
    else rec.upstream = String(probe.upstream.ref)
    if (probe.local) rec.localVersion = String(probe.local)
    rec.channel = `自动记录（${probe.via}）`
    servers[name] = rec
    written.push(name)
  }
  if (written.length === 0) return { ...empty, skipped }
  const next = { ...doc, servers }
  try {
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, JSON.stringify(next, null, 2) + '\n', 'utf8')
  } catch (error) {
    return { ...empty, skipped, error: String(error?.message ?? error) }
  }
  return { written, skipped, file, error: null }
}

/**
 * 人工确认 skill 来源后写回 upstreams.json。
 *
 * 这是 `find-source` 的**落点** —— 光是查到不够。`find-source` 每跑一次都要
 * 重新走 skills.sh 检索 + 正文下载（实测 99 个候选 + 1~5 次正文请求，单条数秒），
 * 而结论用完就丢，于是下一轮审计又回到 `unknown`，用户看到的永远是
 * 「分不清是上游更新还是本地手改」。查到一次就该记住一次。
 *
 * 与 `rememberUpstreams` 的三处关键差别（都是故意的）：
 *   1. **允许覆盖**。自动记录只能填空（`servers[name]` 已存在就跳过），因为那是
 *      机器推断；这里是用户在面板上点了「确认」，属于人工判断，必须能改答案。
 *   2. **允许 `_kind`**。用户可以把一条标成自研（`self-developed`）或厂商自带；
 *      那不是「没查到上游」，而是「本来就没有上游」，面板要分开显示。
 *   3. **保留 reconcile 需要的元数据**：`similarity` / `path` / `via` 一起记下来，
 *      否则下次只能靠 `note` 里那句人话去猜当时是按正文判的还是按版本判的。
 *
 * @param {string} name - 条目名（与 inventory 行上的 name 一致）。
 * @param {object} rec - `{ upstream?: string, repo?: string, kind?: string, path?: string,
 *   similarity?: number, localVersion?: string, channel?: string, reason?: string }`。
 *   全部字段可选；至少要给 `upstream`/`repo` 或 `kind` 之一，否则没有可记的事实。
 * @returns {{written: boolean, name: string, reason: string, file: string, servers: number}}
 */
export function recordManualSource(name, rec) {
  const file = join(DSH_HOME, 'auto-update', 'upstreams.json')
  const n = String(name || '').trim()
  if (!n) return { written: false, name: n, reason: '没有条目名', file, servers: 0 }
  const r = rec && typeof rec === 'object' ? rec : {}

  // 上游坐标：`repo` 是 owner/repo 简写，`upstream` 是完整形态（github:/npm:/pypi:）。
  // 两者都可能来自 find-source 的 `repo` 字段或用户手填。
  const rawUp = String(r.upstream || r.repo || '').trim()
  const kind = String(r.kind || r._kind || '').trim()
  if (!rawUp && !kind) {
    return { written: false, name: n, reason: '既没有上游坐标，也没有人工归类（_kind）—— 没有可记的事实', file, servers: 0 }
  }

  const doc = readJson(file) || {}
  let servers
  try { servers = mergeServers(doc) } catch { servers = {} }
  const prev = servers[n] && typeof servers[n] === 'object' ? servers[n] : {}
  const next = { ...prev }

  if (rawUp) {
    // `npm:` / `pypi:` 前缀显式指定生态；裸 owner/repo 一律当 GitHub。
    const m = /^(npm|pypi|github):(.+)$/i.exec(rawUp)
    if (m) {
      const eco = m[1].toLowerCase()
      const ref = m[2].trim()
      if (eco === 'npm') { next.npm = ref; delete next.pypi; delete next.upstream }
      else if (eco === 'pypi') { next.pypi = ref; delete next.npm; delete next.upstream }
      else { next.upstream = ref; delete next.npm; delete next.pypi }
    } else {
      const repo = /^(?:https?:\/\/github\.com\/)?([\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/.exec(rawUp)
      // 认不出形状就原样存，交给 applyOverride 去判 —— 它认得 `github:` 前缀与裸 owner/repo。
      next.upstream = repo ? repo[1] : rawUp
      delete next.npm
      delete next.pypi
    }
    // 上次记的 localVersion 属于旧上游，换了上游就不能再拿它比。
    delete next.localVersion
  }
  if (r.localVersion) next.localVersion = String(r.localVersion)
  if (kind) next._kind = kind
  if (r.reason) next._reason = String(r.reason)
  if (r.path) next._path = String(r.path)
  if (typeof r.similarity === 'number' && Number.isFinite(r.similarity)) next._similarity = r.similarity
  // ★ 内容指纹：这才是「缺少时间锚点」的正解。
  //
  // skill 普遍没有版本号，mtime 又会被任何一次写入改掉，所以「有没有变」只能
  // 看正文本身。但光存一个相似度（0.959）在 0.55~0.98 的灰区里永远判不出来 ——
  // 实测：人工确认过来源的 `wait-what` 仍然报「分不清是上游更新还是本地手改」，
  // 那个「记为上游」按钮等于没生效。
  //
  // 记下**确认那一刻**两侧正文的 sha256，之后就能给出确定的三态：
  //   · 本地 sha 变了          → 本地在确认后手改过（作者的改动，不该被覆盖）
  //   · 本地没变 + 上游变了    → 上游确实更新了（该升）
  //   · 两侧都没变            → current（已是最新）
  // 相似度只保留为辅助说明，不再单独当判据。
  if (r.localSha) next._localSha = String(r.localSha)
  if (r.upSha) next._upSha = String(r.upSha)
  if (r.ackAt) next._ackAt = String(r.ackAt)
  next.channel = String(r.channel || `人工确认（${new Date().toISOString().slice(0, 10)}）`)

  servers[n] = next
  const out = { ...doc, servers }
  try {
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, JSON.stringify(out, null, 2) + '\n', 'utf8')
  } catch (error) {
    return { written: false, name: n, reason: `写入失败：${error?.message ?? error}`, file, servers: 0 }
  }
  return {
    written: true,
    name: n,
    reason: kind && !rawUp ? `已记为 ${kind}` : `已记录上游 ${rawUp}${kind ? ` 并标为 ${kind}` : ''}`,
    file,
    servers: Object.keys(servers).length,
  }
}

/**
 * 取 `servers` 子对象，兼容老版本「坐标直接铺在顶层」的写法。
 * @param {object} doc
 * @returns {object}
 */
function mergeServers(doc) {
  const base = doc && typeof doc === 'object' ? doc : {}
  const servers = base.servers && typeof base.servers === 'object' ? base.servers : {}
  // 顶层里以 `_` 开头的是说明字段，其余按坐标条目处理。
  const loose = {}
  for (const [k, v] of Object.entries(base)) {
    if (k === 'servers' || k.startsWith('_')) continue
    if (v && typeof v === 'object' && !loose[k]) loose[k] = v
  }
  return { ...loose, ...servers }
}
/**
 * 这个目录是包管理器装出来的，还是一个人工 checkout 的本地项目？
 *
 * 只靠 `package.json` 的 `name` 当 npm 坐标会造**假上游**，2026-12-11 实测两例：
 *   `tools\CyberChef-MCP-v11\package.json` 写的是 `name: cyberchef` —— 那是它
 *   vendor 的 CyberChef 本体，不是 MCP 服务器。用它对 `npm:cyberchef` 比对，
 *   永远「有新版」，而 `npm i -g cyberchef` 装的根本不是这个东西。
 *   `tools\AntiDebug_Breaker\mcp` 同理：`antidebug-breaker-mcp` 未必存在 npm 上。
 *
 * 判据是路径里有没有 `node_modules` 段 —— 那才是包管理器落盘的地方。
 *
 * @param {string} dir
 * @returns {boolean}
 */
export function isInstalledPackage(dir) {
  return /(^|[\\/])node_modules([\\/]|$)/i.test(String(dir || ''))
}

/**
 * 读 `.git/config` 里的 origin URL，得到本地 checkout 的真正上游。
 *
 * 为什么不读 `package.json.repository`：它描述的是「这个包声称自己属于哪个仓库」，
 * 而 vendor 进去的第三方项目会把这一栏指向**别人**（CyberChef-MCP-v11 就是这么写的）。
 * `.git/config` 记的是**这个人 clone 的地址**，它才是能追更新的那个。
 *
 * **要向上找**：`AntiDebug_Breaker` 的 `.git` 在仓库根，而 `package.json` 在
 * `AntiDebug_Breaker/mcp/` —— 只看同层会得出「无 .git origin，无法追上游」的假阴性。
 * 上溯层数上限 4：再高就可能越过仓库边界碰到别的仓库。
 *
 * @param {string} dir
 * @returns {{repo:string, url:string, from:string}|null}
 */
/**
 * 读一个 git 工作区的**真实状态**：脏文件数 + 与上游的分叉。
 *
 * 为什么必须读出来：`remedy.auto:'never'` 只说「不做」，没说「为什么不做」。
 * 实测三个本地 checkout 全都不是干净的：
 *   tools/CyberChef-MCP     dirty=3   ahead=1 behind=1
 *   tools/emulation-mcp     dirty=15  ahead=0 behind=0
 *   tools/AntiDebug_Breaker dirty=93  ahead=0 behind=0
 * 在这些目录上跑 `git pull` 的结果不是「升级」，而是**合并冲突**或**覆盖用户改动**
 * —— `git pull --ff-only` 在 CyberChef-MCP 上直接
 * `fatal: Not possible to fast-forward, aborting.`。
 * 所以面板要能把这句原因原样显示给人看，而不是含糊地说「不是包管理器装的」。
 *
 * 只读 `.git` 与 `git status` 的输出，不写任何东西。
 *
 * @param {string} gitDir - 含 `.git` 的目录。
 * @returns {{dirty:number|null, branch:string|null, ahead:number|null, behind:number|null}|null}
 */
export function gitWorktreeState(gitDir) {
  const dir = String(gitDir || '')
  if (!dir) return null
  const runGit = (args) => {
    try {
      const r = spawnSync('git', ['-C', dir, ...args], {
        encoding: 'utf8', timeout: 8000, windowsHide: true,
      })
      if (r.error || r.status !== 0) return null
      return String(r.stdout || '')
    } catch { return null }
  }
  const out = { dirty: null, branch: null, ahead: null, behind: null }
  // `--porcelain` 每行一个变更项；只数行数，不解析内容。
  const st = runGit(['status', '--porcelain'])
  if (st !== null) out.dirty = st.split('\n').filter((l) => l.trim()).length
  const br = runGit(['rev-parse', '--abbrev-ref', 'HEAD'])
  if (br !== null) out.branch = br.trim() || null
  // 没有上游分支时 rev-list 会失败 → ahead/behind 保持 null（「不知道」而不是 0）。
  const ab = runGit(['rev-list', '--left-right', '--count', 'HEAD...@{u}'])
  if (ab !== null) {
    const m = /^(\d+)\s+(\d+)\s*$/.exec(ab.trim())
    if (m) { out.ahead = Number(m[1]); out.behind = Number(m[2]) }
  }
  if (out.dirty === null && out.branch === null && out.ahead === null) return null
  return out
}

export function gitRemoteOf(dir) {
  let cursor = String(dir || '')
  if (!cursor) return null
  for (let i = 0; i < 4; i++) {
    const text = (() => {
      try { return readFileSync(join(cursor, '.git', 'config'), 'utf8') } catch { return null }
    })()
    if (text) {
      // 只看 [remote "origin"] 那一段，避免误取 upstream/fork 的地址。
      const seg = /\[remote\s+"origin"\]([\s\S]*?)(?:\n\[|$)/.exec(text)
      const url = seg ? /\burl\s*=\s*(.+)/.exec(seg[1])?.[1]?.trim() : null
      // 镜像/代理写法（gh-proxy.com/https://github.com/o/r）也要认出来。
      const m = url ? /github\.com[/:]([\w.-]+\/[\w.-]+?)(?:\.git)?(?:[/\s]|$)/i.exec(url) : null
      if (m) return { repo: m[1], url, from: cursor }
    }
    const parent = dirname(cursor)
    if (parent === cursor) break
    cursor = parent
  }
  return null
}
/**
 * 读本地 checkout 的 HEAD commit。
 *
 * 两种 `.git` 形态都要处理：目录（普通 clone）与**文件**（worktree / submodule 的
 * `gitdir: ...` 指针）。只处理目录形态会在 worktree 上静默返回 null，
 * 而那看起来和「不是 git 仓库」一样 —— 又一类把「追不到」伪装成「不用升」。
 *
 * @param {string} gitDir 含 `.git` 的那个目录
 * @returns {string|null} 40 位 sha，读不到返回 null
 */
export function gitHeadOf(gitDir) {
  const dot = join(String(gitDir || ''), '.git')
  let headFile = null
  try {
    const st = statSync(dot)
    headFile = st.isDirectory() ? join(dot, 'HEAD') : null
    if (!st.isDirectory()) {
      // `.git` 是文件时内容形如 `gitdir: C:/path/to/.git/worktrees/x`
      const ptr = readFileSync(dot, 'utf8').match(/^\s*gitdir:\s*(.+)$/m)?.[1]?.trim()
      if (ptr) headFile = join(ptr, 'HEAD')
    }
  } catch { return null }
  if (!headFile) return null
  let head
  try { head = readFileSync(headFile, 'utf8').trim() } catch { return null }
  // ref: refs/heads/master → 去读那个 ref 文件
  if (head.startsWith('ref:')) {
    const ref = head.slice(4).trim()
    // **不能因为松散 ref 文件不在就放弃**：fresh clone / `git gc` 之后 ref 只存
    // 在 packed-refs 里，`.git/refs/heads/master` 根本不存在。实测
    // tools/CyberChef-MCP 就是这形态 —— 早先在这里 return null，把「刚 clone
    // 的仓库一定有 HEAD」变成「读不到」，而它明明在 packed-refs 里躺着。
    let loose = null
    try { loose = readFileSync(join(dot, ...ref.split('/')), 'utf8').trim() } catch { /* 去查 packed-refs */ }
    if (loose && /^[0-9a-f]{7,40}$/i.test(loose)) return loose
    try {
      const packed = readFileSync(join(dot, 'packed-refs'), 'utf8')
      const line = packed.split('\n').find((l) => l.endsWith(' ' + ref))
      if (line) {
        const sha = line.split(' ')[0].trim()
        if (/^[0-9a-f]{7,40}$/i.test(sha)) return sha
      }
    } catch { /* 没有 packed-refs 很正常：松散 ref 已在上一步命中 */ }
    return null
  }
  return /^[0-9a-f]{7,40}$/i.test(head) ? head : null
}

export function packageDirOf(pathLike) {
  if (!pathLike || !existsSync(pathLike)) return null
  let cursor = String(pathLike)
  for (let i = 0; i < 10; i++) {
    const pkg = readJson(join(cursor, 'package.json'))
    if (pkg?.name && pkg?.version) return { dir: cursor, pkg }
    const parent = dirname(cursor)
    if (parent === cursor) break
    cursor = parent
  }
  return null
}

/**
 * 普通 venv 里的 git 直装包。
 *   C:\Users\20484\tools\re-venv\Scripts\re-audit-mcp.exe
 *   → C:\Users\20484\tools\re-venv\Lib\site-packages\re_audit-0.1.0.dist-info\direct_url.json
 * 这条路径既不是 npm 包、也不在 uv/tools 下，只有「从 Scripts 往上找 venv 根、
 * 再扫 Lib\site-packages 的 dist-info」才能命中。命中判据是 direct_url.json
 * 里 vcs_info.vcs === 'git' —— 没有这个文件或不是 git 来源，一律返回 null。
 *
 * 多个 dist-info 都是 git 来源时，用命令名去挑（re-audit-mcp → re_audit）；
 * 挑不出来就返回 null，不猜一个仓库。
 */
export function venvGitOriginOf(command) {
  const raw = String(command || '')
  // 只处理 <venv>\Scripts\<exe> 形态（Linux/macOS 是 <venv>/bin/<exe>）。
  const m = /^(.*?)[\\/](Scripts|bin)[\\/][^\\/]+$/i.exec(raw)
  if (!m) return null
  const venvRoot = m[1]
  // 两个候选布局：Windows 的 Lib\site-packages，POSIX 的 lib/pythonX.Y/site-packages。
  const sites = [join(venvRoot, 'Lib', 'site-packages')]
  try {
    const lib = join(venvRoot, 'lib')
    for (const d of readdirSync(lib)) {
      if (/^python\d/i.test(d)) sites.push(join(lib, d, 'site-packages'))
    }
  } catch { /* 没有 lib 目录就只试 Windows 布局 */ }

  const cmdKey = binOf(command).replace(/[-_.]/g, '')
  const found = []
  for (const site of sites) {
    let dirs = []
    try { dirs = readdirSync(site).filter((d) => d.endsWith('.dist-info')) } catch { continue }
    for (const d of dirs) {
      const git = gitOriginOf(join(site, d))
      if (!git) continue
      const name = d.replace(/-\d[^-]*\.dist-info$/, '')
      const ver = /-(\d[^-]*)\.dist-info$/.exec(d)?.[1] || null
      found.push({ name: name.replace(/_/g, '-'), ver, ...git })
    }
  }
  if (!found.length) return null
  const python = venvPythonOf(venvRoot)
  if (found.length === 1) return { ...found[0], python }
  // 多个 git 包：用命令名做最后判据。归一后互相包含才算命中（re-audit-mcp ↔ re_audit）。
  const hit = found.filter((f) => {
    const k = String(f.name).toLowerCase().replace(/[-_.]/g, '')
    return k && (cmdKey.includes(k) || k.includes(cmdKey))
  })
  return hit.length === 1 ? { ...hit[0], python } : null
}

/**
 * venv 自己的解释器路径（升级时要在**同一个** venv 里 pip，不能用全局 python ——
 * 那会装到另一个 site-packages，装完 DSH 依然加载旧代码）。
 * Windows 是 `Scripts\python.exe`，POSIX 是 `bin/python`。
 */
export function venvPythonOf(venvRoot) {
  for (const rel of [['Scripts', 'python.exe'], ['bin', 'python'], ['bin', 'python3']]) {
    const p = join(venvRoot, ...rel)
    if (existsSync(p)) return p
  }
  return null
}

/** 命令名归一（去掉路径与 .exe/.cmd/.bat）。 */
export const binOf = (command) => basename(String(command || '').replace(/[\\/]+$/, '')).toLowerCase().replace(/\.(exe|cmd|bat)$/, '')

/**
 * 按**包名**（不是命令路径）读 uv tool 的已安装版本。
 *
 * 为什么需要它：升级完成后做实测验证时，手上只有审计行（`upstream: 'pypi:semble'`），
 * 没有 command —— 而 uvToolOf 是靠命令路径里的 `uv/tools/<dir>/` 反推目录的，
 * 没有路径就什么都读不到，于是「升级成功」会被误判成「读不到 → 没装上」。
 * 这里是同一条 dist-info 判据的**按名入口**，两者共用 _distInfoVersion。
 */
export function uvToolVersionByName(name) {
  if (!name) return null
  const want = String(name).toLowerCase().replace(/-/g, '_')
  const roots = [
    process.env.UV_TOOL_DIR ? null : null, // 占位：uv 的 --tool-dir 只影响单次调用
    process.env.APPDATA ? join(process.env.APPDATA, 'uv', 'tools') : null,
    process.env.LOCALAPPDATA ? join(process.env.LOCALAPPDATA, 'uv', 'tools') : null,
    join(homedir(), '.local', 'share', 'uv', 'tools'),
    join(homedir(), '.uv', 'tools'),
  ].filter(Boolean)
  for (const root of roots) {
    // uv 用它自己的目录名（semble → semble，my-tool 可能保留连字符）；两种都试。
    for (const dir of [String(name), want]) {
      const site = join(root, dir, 'Lib', 'site-packages')
      const posixSite = join(root, dir, 'lib', 'python3', 'site-packages')
      for (const s of [site, posixSite]) {
        const v = _distInfoVersion(s, want)
        if (v) return { name: String(name), ver: v, dir: join(root, dir) }
      }
    }
  }
  return null
}

/** 在某个 site-packages 里找 `<want>-<ver>.dist-info`，返回版本号。 */
function _distInfoVersion(site, want) {
  try {
    const entries = readdirSync(site).filter((d) => d.endsWith('.dist-info'))
    const hit = entries.find((d) => d.toLowerCase().startsWith(`${want}-`))
    if (!hit) return null
    return /-(\d[^-]*)\.dist-info$/.exec(hit)?.[1] || null
  } catch { return null }
}

/**
 * uv tool / pipx 装的命令行工具的 PyPI 坐标。
 *   C:\Users\...\uv\tools\semble\Scripts\semble.exe → { name: 'semble', ver: '0.8.0' }
 * 这类路径里没有 package.json（Python 包），所以 packageDirOf 找不到；
 * 但 `uv-receipt.toml` 里写着真实 requirements，dist-info 目录名带版本号。
 */
export function uvToolOf(command) {
  const raw = String(command || '')
  const m = /^(.*)[\\/]uv[\\/]tools[\\/]([^\\/]+)[\\/]/i.exec(raw)
  if (!m) {
    // `uvx <pkg>` runs out of the unpacked wheel cache instead of a tool venv:
    //   %LOCALAPPDATA%\uv\cache\archive-v0\<hash>\Scripts\ida-mcp.exe
    // The layout is still a venv (Lib/site-packages, pyvenv.cfg), so the version is
    // just as readable — and for a remote-HTTP server this is the only local
    // evidence there is, since there is no command in the config to inspect.
    const c = /^(.*[\\/]uv[\\/]cache[\\/]archive-v0[\\/][^\\/]+)[\\/]/i.exec(raw)
    if (!c) return null
    const venv = c[1]
    const bin = basename(raw).replace(/\.(exe|cmd|bat|sh)$/i, '')
    let name = bin
    let ver = null
    let git = null
    try {
      const site = join(venv, 'Lib', 'site-packages')
      const entries = readdirSync(site).filter((d) => d.endsWith('.dist-info'))
      const want = bin.toLowerCase().replace(/[-.]/g, '_')
      const pick = entries.find((d) => d.toLowerCase().replace(/-/g, '_').startsWith(want + '_'))
      if (pick) {
        name = /^(.+?)-\d[^-]*\.dist-info$/.exec(pick)?.[1] || name
        ver = /-(\d[^-]*)\.dist-info$/.exec(pick)?.[1] || null
        git = gitOriginOf(join(site, pick))
      }
    } catch { /* 没有 site-packages 就只给名字 */ }
    return { name, ver, ...(git ? { git } : {}) }
  }
  const root = m[1]                     // ...\AppData\Roaming
  const dir = m[2]                      // semble
  const toolDir = join(root, 'uv', 'tools', dir)
  let name = dir
  let ver = null
  let git = null
  try {
    const receipt = readFileSync(join(toolDir, 'uv-receipt.toml'), 'utf8')
    const req = /name\s*=\s*"([A-Za-z0-9._-]+)"/.exec(receipt)
    if (req) name = req[1]
  } catch { /* 没有 receipt 就用目录名 */ }
  try {
    const site = join(toolDir, 'Lib', 'site-packages')
    const entries = readdirSync(site).filter((d) => d.endsWith('.dist-info'))
    const want = name.toLowerCase().replace(/-/g, '_')
    const hit = entries.find((d) => d.toLowerCase().startsWith(`${want}-`))
      || entries.find((d) => d.toLowerCase().startsWith(dir.toLowerCase()))
      || entries.find((d) => d.toLowerCase().startsWith('semble'))
    if (hit) {
      ver = /-(\d[^-]*)\.dist-info$/.exec(hit)?.[1] || null
      git = gitOriginOf(join(site, hit))
    }
  } catch { /* 没有 site-packages 就只给名字 */ }
  return { name, ver, ...(git ? { git } : {}) }
}

/**
 * 从 `*.dist-info/direct_url.json` 读 pip/uv 的真实安装来源。
 *
 * 为什么必须读它：`uv tool install git+https://…` 与 `uv tool install <pypi名>`
 * 在目录布局上完全一样，只看 dist-info 目录名分不出来。实测 `re_audit-0.1.0.dist-info`
 * 的 direct_url.json 是 `{"url":"https://github.com/TLSRUF/re-audit","vcs_info":
 * {"vcs":"git","commit_id":"67441cae…"}}` —— 它根本没有 PyPI 发布，按 pypi 去查
 * 只会得到「上游不存在」，把「追不到」伪装成「没更新」。
 *
 * 返回 `{repo:'owner/repo', commit, url}`；非 git 来源（wheel/本地路径/registry）返回 null。
 * 诚实边界：`+https://github.com/…@<rev>` 这种也能是 pip 的 sdist-from-git，
 * 判决同样是「只能比 commit」，不给版本号承诺。
 */
export function gitOriginOf(distInfoDir) {
  const doc = readJson(join(distInfoDir, 'direct_url.json'))
  if (!doc) return null
  const url = String(doc.url || '')
  const vcs = String((doc.vcs_info || {}).vcs || '').toLowerCase()
  const commit = doc.vcs_info?.commit_id || doc.vcs_info?.requested_revision || null
  // 只有 vcs_info.vcs === 'git' 才是「从仓库拉的」。其余（本地 wheel、file://、registry
  // 的 archive_info）都不构成 GitHub 坐标 —— 宁可 null，也不猜。
  if (vcs !== 'git') return null
  const m = /^https?:\/\/(?:www\.)?github\.com\/([\w.-]+\/[\w.-]+?)(?:\.git)?(?:[/?#]|$)/i.exec(url)
  if (!m) return null
  return { repo: m[1], commit: commit ? String(commit) : null, url }
}

/**
 * npx 缓存里实际运行过的版本。
 *   npx -y @next-ai-drawio/mcp-server@latest 的面板行 → 命令里没有版本号，
 *   但 `%LOCALAPPDATA%\npm-cache\_npx\<hash>\node_modules\<pkg>\package.json` 里有。
 * 这是「floating 命令到底跑的是哪一版」的唯一本地证据；读不到就仍然是 unknown。
 */
export function npxCachedVersion(pkgName) {
  if (!pkgName) return null
  const roots = [
    process.env.npm_config_cache ? join(process.env.npm_config_cache, '_npx') : null,
    process.env.LOCALAPPDATA ? join(process.env.LOCALAPPDATA, 'npm-cache', '_npx') : null,
    process.env.APPDATA ? join(process.env.APPDATA, 'npm-cache', '_npx') : null,
    join(homedir(), '.npm', '_npx'),
  ].filter(Boolean)
  let best = null
  for (const root of roots) {
    let dirs = []
    try { dirs = readdirSync(root) } catch { continue }
    for (const d of dirs) {
      const pj = join(root, d, 'node_modules', ...pkgName.split('/'), 'package.json')
      const pkg = readJson(pj)
      if (!pkg?.version) continue
      // 同一个包可能有多个缓存目录；取 mtime 最新的那个（最近真正跑过的那份）。
      let at = 0
      try { at = statSync(pj).mtimeMs } catch { /* 忽略 */ }
      if (!best || at > best.at) best = { version: pkg.version, at, dir: join(root, d) }
    }
  }
  return best ? { version: best.version, at: best.at, dir: best.dir } : null
}

/** 从 `foo --version` 的输出里取第一个版本号。 */
function versionFromOutput(text) {
  const m = /v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)/.exec(String(text || ''))
  return m ? m[1] : null
}

/**
 * Read ProductVersion / FileVersion out of a PE image's version resource.
 *
 * Why: several MCP servers are bare .NET executables (ILSpy.Mcp.exe and friends).
 * They answer no --version flag and do not live inside any npm package, so the
 * probe used to report unknown. Their version resource does record it: measured
 * on ILSpy.Mcp.exe, ProductVersion = 1.2.1+531a5c98 and FileVersion = 1.2.1.0,
 * which matches the upstream release tag v1.2.1 digit for digit.
 *
 * The version resource stores the fields as UTF-16LE separated by NULs. Searching
 * for the UTF-16 encoding of ProductVersion is far steadier than hand-parsing the
 * PE resource tree, and it survives resource-table reordering.
 *
 * @param {string} file - path to the executable.
 * @returns {{version:string, field:string}|null}
 */
const _EOCD_SIG = 0x06054b50
const _Z64_LOCATOR_SIG = 0x07064b50
const _Z64_EOCD_SIG = 0x06064b50
const _CEN_SIG = 0x02014b50

/** Read exactly `length` bytes at `offset`, or fewer when the file ends first. */
function _readSlice(fd, offset, length) {
  if (length <= 0) return Buffer.alloc(0)
  const b = Buffer.alloc(length)
  let got = 0
  while (got < length) {
    let n
    try { n = readSync(fd, b, got, length - got, offset + got) } catch { break }
    if (n <= 0) break
    got += n
  }
  return got === length ? b : b.subarray(0, got)
}

/**
 * Read ProductVersion / FileVersion out of a PE image's version resource.
 *
 * Why: several MCP servers are bare .NET executables (ILSpy.Mcp.exe and friends).
 * They answer no --version flag and do not live inside any npm package, so the
 * probe used to report unknown. Their version resource does record it.
 *
 * Versions appear twice in a Win32 version resource, in two different shapes:
 *   ProductVersion = "10,0,1026,32716 @Commit: f7d90799..."   (VERSIONINFO key)
 *   ProductVersion = "1.2.1+531a5c98cd91e1143c5d7c98cde366..." (StringTable entry)
 * Only the second is a usable release version, so every occurrence is scanned and
 * the first semver-shaped value wins; the comma form is kept as a fallback only.
 * Scanning is what matters: returning on the first hit yields the comma form and
 * silently reports nothing.
 *
 * @param {string} file - path to the executable.
 * @returns {{version:string, field:string}|null}
 */
export function peVersionOf(file) {
  let fd
  let buf
  try {
    const st = statSync(file)
    if (!st.size) return null
    // Bounded window: one 52 MB exe would otherwise be loaded whole for 12 bytes.
    const take = Math.min(st.size, 24 * 1024 * 1024)
    fd = openSync(file, 'r')
    buf = _readSlice(fd, 0, take)
  } catch { return null } finally {
    if (fd !== undefined) { try { closeSync(fd) } catch { /* 忽略 */ } }
  }
  if (!buf || !buf.length) return null
  const needle = Buffer.from('ProductVersion', 'utf16le')
  let semver = null
  let comma = null
  let idx = buf.indexOf(needle)
  let guard = 0
  while (idx >= 0 && guard++ < 64) {
    const tail = buf.subarray(idx, Math.min(buf.length, idx + 400)).toString('utf16le')
    const segs = tail.split('\u0000').map((x) => x.trim())
    for (let i = 1; i < segs.length; i++) {
      const v = segs[i]
      if (!v) continue
      const mSem = /^v?(\d+\.\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.\-]+)?)$/.exec(v)
      if (mSem) {
        // Anchor on the neighbouring label when the resource declares one.
        const prev = segs[i - 1]
        const anchored = /^(assembly|file|product) version$/i.test(prev) || /^productversion$/i.test(prev)
        if (anchored) return { version: _stripBuildSuffix(mSem[1]), field: prev }
        if (!semver) semver = { version: _stripBuildSuffix(mSem[1]), field: prev || 'ProductVersion' }
        continue
      }
      if (!comma) {
        const mC = /^(\d+(?:,\s*\d+){2,3})(?:\s*@Commit:.*)?$/i.exec(v)
        if (mC) comma = { version: mC[1].replace(/,\s*/g, '.'), field: 'ProductVersion(comma)' }
      }
    }
    idx = buf.indexOf(needle, idx + 1)
  }
  return semver || comma || null
}

/** `1.2.1+531a5c98…` is a source stamp, not part of the release version. */
function _stripBuildSuffix(v) {
  const i = v.indexOf('+')
  return i > 0 ? v.slice(0, i) : v
}

/**
 * Read META-INF/maven/<g>/<a>/pom.properties from a jar launched via -jar.
 *
 * A jar can carry dozens of pom.properties (kotlin, okhttp, slf4j, ...). Taking
 * the first one reports a DEPENDENCY's version as this server's version, which is
 * worse than reporting nothing, so a candidate is accepted only when its
 * artifactId matches the jar's own file name; a jar with exactly one pom is also
 * accepted. Everything else returns null.
 *
 * The central directory cannot be assumed to sit in the file tail: measured on
 * this machine it is 537 KB (jadx-ai-mcp, 5274 entries), 917 KB (mcp-proxy-all)
 * and 2.0 MB (jd-mcp-duo, 19355 entries), so it is located through the EOCD and
 * then read whole. zip64 is handled because a fat jar passes 65535 entries.
 *
 * @param {string} jarPath
 * @returns {{version:string, groupId:string, artifactId:string, match:string}|null}
 */
export function jarPomVersion(jarPath) {
  let fd
  try {
    const st = statSync(jarPath)
    if (st.size < 22) return null
    fd = openSync(jarPath, 'r')
    const size = st.size
    // A zip comment is at most 65535 bytes, so the EOCD is in this window.
    const tailLen = Math.min(size, 65557)
    const tailAt = size - tailLen
    const tail = _readSlice(fd, tailAt, tailLen)
    let eocd = -1
    for (let i = tail.length - 22; i >= 0; i--) {
      if (tail.readUInt32LE(i) === _EOCD_SIG) { eocd = i; break }
    }
    if (eocd < 0) return null
    let entries = tail.readUInt16LE(eocd + 10)
    let cdSize = tail.readUInt32LE(eocd + 12)
    let cdOff = tail.readUInt32LE(eocd + 16)
    if (cdOff === 0xffffffff || cdSize === 0xffffffff || entries === 0xffff) {
      const locAt = tailAt + eocd - 20
      if (locAt < 0) return null
      const loc = _readSlice(fd, locAt, 20)
      if (loc.length === 20 && loc.readUInt32LE(0) === _Z64_LOCATOR_SIG) {
        const z = _readSlice(fd, Number(loc.readBigUInt64LE(8)), 56)
        if (z.length === 56 && z.readUInt32LE(0) === _Z64_EOCD_SIG) {
          entries = Number(z.readBigUInt64LE(32))
          cdSize = Number(z.readBigUInt64LE(40))
          cdOff = Number(z.readBigUInt64LE(48))
        }
      }
    }
    if (!Number.isFinite(cdOff) || cdOff <= 0 || cdOff >= size) return null
    const CAP = 32 * 1024 * 1024
    if (!(cdSize > 0) || cdSize > CAP) return null
    const cd = _readSlice(fd, cdOff, cdSize)
    const pomRe = /^META-INF\/maven\/([^/]+)\/([^/]+)\/pom\.properties$/
    const found = []
    let i = 0
    while (i + 46 <= cd.length && cd.readUInt32LE(i) === _CEN_SIG) {
      const nlen = cd.readUInt16LE(i + 28)
      const elen = cd.readUInt16LE(i + 30)
      const clen = cd.readUInt16LE(i + 32)
      const csize = cd.readUInt32LE(i + 20)
      const lho = cd.readUInt32LE(i + 42)
      const name = cd.subarray(i + 46, i + 46 + nlen).toString('utf8')
      const m = pomRe.exec(name)
      const method = cd.readUInt16LE(i + 10)
      if (m && csize > 0 && csize < 64 * 1024 && lho !== 0xffffffff) found.push({ g: m[1], a: m[2], csize, lho, method })
      i += 46 + nlen + elen + clen
    }
    if (!found.length) return null
    const want = _normArtifact(_jarStem(basename(jarPath, '.jar')))
    // A sole pom is only accepted when the jar's filename relates to it. A shaded
    // jar (mcp-proxy-all.jar) carries exactly one pom, and that pom belongs to a
    // bundled dependency -- trusting it reports slf4j-simple 2.0.17 as this jar's
    // version, a plausible-looking number that is simply wrong.
    const picked = found.find((f) => _normArtifact(f.a) === want)
      || (found.length === 1 && _stemRelatedToArtifact(found[0].a, jarPath) ? found[0] : null)
    if (!picked) return null
    const lh = _readSlice(fd, picked.lho, 30)
    if (lh.length < 30) return null
    const lnlen = lh.readUInt16LE(26)
    const lelen = lh.readUInt16LE(28)
    const raw = _readSlice(fd, picked.lho + 30 + lnlen + lelen, picked.csize)
    // Entries are deflated (method 8) in every real jar; a stored (method 0) one
    // would be readable as-is, and inflating it would throw. Local headers write
    // compressed size 0 when the writer streams with a data descriptor, so the
    // size has to come from the central directory.
    let text
    if (picked.method === 0) text = raw.toString('utf8')
    else {
      try { text = inflateRawSync(raw, { maxOutputLength: 64 * 1024 }).toString('utf8') }
      catch { return null }
    }
    const get = (k) => (new RegExp('^' + k + '=(.+)$', 'm').exec(text)?.[1] || '').trim()
    const version = get('version')
    if (!version) return null
    const match = _normArtifact(picked.a) === want ? 'artifactId' : 'sole'
    return { version, groupId: get('groupId') || picked.g, artifactId: get('artifactId') || picked.a, match }
  } catch { return null } finally {
    if (fd !== undefined) { try { closeSync(fd) } catch { /* 忽略 */ } }
  }
}

/**
 * Find the script a node launcher spawns.
 *
 * `chrome-devtools-mcp-launcher.js` is 140 lines of CDP endpoint discovery whose only
 * purpose is to run the real server, so the launcher itself carries no version. It does
 * name its target in a string constant (`const BIN = 'C:/.../chrome-devtools-mcp.js'`),
 * which is enough to recover the package. Any `.js` path that exists and is not the
 * launcher itself is accepted; ambiguity is resolved by preferring one under
 * `node_modules`.
 *
 * @param {string} script
 * @returns {string|null}
 */
export function scriptTargetOf(script) {
  const txt = readTextFile(script)
  if (!txt) return null
  const cands = []
  const re = /['"]([^'"\r\n]+\.(?:js|mjs|cjs))['"]/g
  let m
  while ((m = re.exec(txt))) {
    const raw = m[1]
    // Skip relative fragments like './x.js' that only make sense inside the target.
    if (!/[\\/]/.test(raw)) continue
    const abs = isAbsolute(raw) ? raw : join(dirname(script), raw)
    if (abs === script) continue
    if (!existsSync(abs)) continue
    cands.push(abs)
  }
  if (!cands.length) return null
  return cands.find((c) => /[\\/]node_modules[\\/]/.test(c)) || cands[0]
}

/**
 * 启动器写死的目标**文件**可能已经不存在，但那条路径仍然指名了**包**。
 *
 * 实测 `C:/Users/20484/tools/rmcp/chrome-devtools-mcp-launcher.js` 里写的是
 *   `const BIN = 'C:/.../node_modules/chrome-devtools-mcp/build/src/bin/chrome-devtools-mcp.js'`
 * 而 chrome-devtools-mcp 1.16.0 把构建产物挪到了 `out/Default/gen/src/bin/`
 * —— 文件没了，`scriptTargetOf` 因此返回 null，整行退化成「node 运行本地脚本」，
 * 本地版本变成 null，结论只能是「无法判断」。可是那条路径里的
 * `node_modules/chrome-devtools-mcp` 段仍然精确指名了包，而包是装着的（1.16.0）。
 *
 * 所以这里不看文件在不在，只看路径里的 `<...>/node_modules/<pkg>/` 段，
 * 再把那段拼回去问 `packageDirOf` 要真实版本。要求**目录存在**，避免把
 * 一句注释或一段过期文档里的路径当成事实。
 *
 * @param {string} script
 * @returns {{dir:string, pkg:object}|null}
 */
export function packageOfScriptLiteral(script) {
  const txt = readTextFile(script)
  if (!txt) return null
  const re = /['"]([^'"\r\n]+)['"]/g
  let m
  while ((m = re.exec(txt))) {
    const raw = m[1]
    // 必须带 node_modules 段；前缀保留到 node_modules/ 为止，后面接包名。
    const mm = /^([\s\S]*?[\\/]node_modules[\\/])((?:@[^\\/]+[\\/])?[^\\/]+)/.exec(raw)
    if (!mm) continue
    const dir = join(mm[1], mm[2])
    if (!existsSync(dir)) continue
    const hit = packageDirOf(dir)
    if (hit) return hit
  }
  return null
}

/**
 * Read `[project] version` from a local Python project's pyproject.toml.
 *
 * Used when a `uv run --directory <dir>` project is neither in npm nor PyPI nor a git
 * checkout: emulation-mcp declares `name = "emulation-mcp"` and `version = "0.1.0"`
 * right there, and without it the row can only say "version follows the source".
 *
 * @param {string} dir
 * @returns {{name:string|null, version:string}|null}
 */
export function pyprojectVersionOf(dir) {
  const txt = readTextFile(join(dir, 'pyproject.toml'))
  if (!txt) return null
  // Only the [project] table counts; tool-specific tables can carry unrelated versions.
  // Three traps, all measured on C:/Users/20484/tools/emulation-mcp/pyproject.toml:
  //  - `(?:^\[|$)` under /m: `$` also matches at a line end, the lazy body matched
  //    empty, and every pyproject.toml came back versionless;
  //  - `\Z` is not an anchor in JS (unlike Python) — it is a literal "Z";
  //  - `(?=^\[)` alone fails on a file whose [project] is the last table.
  // So: stop at the next line-start heading, or at end of input via a negative
  // lookahead for any remaining character.
  const sec = /^\[project\]([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(txt)
  const body = sec ? sec[1] : txt
  const ver = /^\s*version\s*=\s*["']([^"']+)["']/m.exec(body)?.[1]
  if (!ver) return null
  const name = /^\s*name\s*=\s*["']([^"']+)["']/m.exec(body)?.[1] || null
  return { name, version: ver }
}

/**
 * Find the version a build declares for a bare jar, next to the jar or in the project root.
 *
 * A shaded jar has no pom of its own — `mcp-proxy-all.jar` ships only slf4j's — but the
 * repository around it states the version: `gradle.properties` (`version=1.3.0`) or a
 * Burp `BappManifest.bmf` (`ScreenVersion: 1.3.0`). Only the two shapes that were
 * measured are recognised; anything else returns null rather than a guess.
 *
 * @param {string} jarPath
 * @returns {{version:string, file:string}|null}
 */
export function buildVersionNear(jarPath) {
  let dir = dirname(jarPath)
  for (let depth = 0; depth < 4; depth++) {
    const bmf = readTextFile(join(dir, 'BappManifest.bmf'))
    if (bmf) {
      // ScreenVersion only: SerialVersion is an integer build counter (`10`), not a
      // release version, and alternating the two made the first match order-dependent.
      const screen = /^\s*ScreenVersion\s*:\s*(\d[^\s]*)/im.exec(bmf)?.[1]
      if (screen) return { version: screen, file: 'BappManifest.bmf' }
    }
    const gp = readTextFile(join(dir, 'gradle.properties'))
    if (gp) {
      const v = /^\s*version\s*=\s*([0-9][^\s]*)\s*$/m.exec(gp)?.[1]
      if (v) return { version: v, file: 'gradle.properties' }
    }
    const parent = dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return null
}

/**
 * Find the command line of the process listening on `port` (Windows only).
 *
 * Remote MCP servers are configured with a URL and nothing else, so there is no
 * command for the probe to inspect — but the server is a local process all the same,
 * and its command line names the real artifact (`ida-mcp.exe` under the uv archive
 * cache). Punctuation and spacing in `netstat -ano` change between Windows builds, so
 * the parse is deliberately tolerant and any miss returns null rather than a guess.
 *
 * @param {number} port
 * @returns {{command:string, args:string[]}|null}
 */
function commandOfListeningPort(port) {
  if (process.platform !== 'win32') return null
  let out
  try {
    out = spawnSync('netstat', ['-ano', '-p', 'TCP'], { encoding: 'utf8', timeout: 8000, windowsHide: true })
  } catch { return null }
  if (!out || out.status !== 0 || !out.stdout) return null
  const needle = ':' + port
  let pid = null
  for (const line of String(out.stdout).split(/\r?\n/)) {
    if (!/LISTENING/i.test(line)) continue
    const cols = line.trim().split(/\s+/)
    // proto  local        foreign      state      pid
    if (cols.length < 5) continue
    if (!cols[1].endsWith(needle)) continue
    const n = Number(cols[cols.length - 1])
    if (Number.isInteger(n) && n > 0) { pid = n; break }
  }
  if (!pid) return null
  let ps
  try {
    ps = spawnSync('powershell', ['-NoProfile', '-NonInteractive', '-Command',
      `(Get-CimInstance Win32_Process -Filter 'ProcessId=${pid}').CommandLine`],
    { encoding: 'utf8', timeout: 12000, windowsHide: true })
  } catch { return null }
  const line = String(ps?.stdout || '').trim()
  if (!line) return null
  const parts = splitWindowsCommandLine(line)
  if (!parts.length) return null
  return { command: parts[0], args: parts.slice(1) }
}

/** Split a Windows command line into argv, honouring double quotes. */
function splitWindowsCommandLine(line) {
  const argv = []
  let cur = ''
  let inQ = false
  for (const ch of String(line)) {
    if (ch === '"') { inQ = !inQ; continue }
    if (!inQ && (ch === ' ' || ch === '\t')) {
      if (cur) { argv.push(cur); cur = '' }
      continue
    }
    cur += ch
  }
  if (cur) argv.push(cur)
  return argv
}

/**
 * Resolve `%VAR%` inside a launcher script's argument.
 *
 * `jd-mcp-duo.bat` writes `set "JAR=%DIST_DIR%\lib\jd-mcp-duo.jar"` and then
 * `-Xss10m -jar "%JAR%"`, so the literal token is not a filesystem path. Only the
 * `set` form is understood; anything unresolved is returned unchanged and the
 * caller will find no file, which is the honest outcome for a script that computes
 * its paths some other way.
 */
function expandBatchVars(script, token, baseDir) {
  const vars = {}
  for (const line of String(script || '').split(/\r?\n/)) {
    const m = /^\s*set\s+"?([A-Za-z_][A-Za-z0-9_]*)=([^"\r\n]*)"?\s*$/i.exec(line)
    if (m) vars[m[1].toUpperCase()] = m[2]
  }
  // %~dp0 is the script's own directory with a trailing separator; it is not a
  // variable assignment, so it needs its own substitution before the generic pass.
  const dp0 = baseDir.replace(/[\\/]+$/, '') + '\\'
  let out = token
  for (let i = 0; i < 6; i++) {
    const before = out
    out = out.replace(/%~dp0/gi, dp0)
    out = out.replace(/%([A-Za-z_][A-Za-z0-9_]*)%/g, (whole, name) => {
      const key = String(name).toUpperCase()
      return Object.prototype.hasOwnProperty.call(vars, key) ? vars[key] : whole
    })
    if (out === before) break
  }
  return out
}

/** 读小文本文件（.bat/.cmd/.sh 启动脚本），失败返回 null。 */
function readTextFile(file) {
  try {
    const st = statSync(file)
    if (!st.size || st.size > 256 * 1024) return null
    const fd = openSync(file, 'r')
    try { return _readSlice(fd, 0, st.size).toString('utf8') } finally { try { closeSync(fd) } catch { /* 忽略 */ } }
  } catch { return null }
}

/** `jadx-ai-mcp-6.5.0.jar` names the artifact `jadx-ai-mcp`; drop the version. */
function _jarStem(name) {
  return String(name || '').replace(/-v?\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.\-]+)?$/, '')
}

/** `jadx-ai-mcp-6.5.0` and `jadx_ai_mcp` must compare equal. */
/**
 * Does a jar's filename relate to the artifactId of its only pom?
 *
 * `jd-mcp-duo.jar` + `jd-mcp-duo` -> yes. `mcp-proxy-all.jar` + `slf4j-simple` -> no,
 * and that is the point: the sole pom of a shaded jar is usually a dependency.
 * Generic packaging words are dropped so `foo-all` / `foo-shaded` still relate to `foo`.
 */
function _stemRelatedToArtifact(artifactId, jarPath) {
  const a = _normArtifact(artifactId)
  if (!a) return false
  let stem = _normArtifact(_jarStem(basename(jarPath, '.jar')))
  for (const w of ['all', 'shaded', 'fat', 'uber', 'bundle', 'bundled']) {
    if (stem.endsWith(w)) stem = stem.slice(0, -w.length)
  }
  if (!stem) return false
  return stem.includes(a) || a.includes(stem)
}

function _normArtifact(s) {
  return String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '')
}

function probeBinary(command) {
  if (!command || !existsSync(command)) return null
  for (const flag of ['--version', '-version', 'version', '-v']) {
    try {
      const stdout = execFileSync(command, [flag], { timeout: 6000, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
      const v = versionFromOutput(stdout)
      if (v) return { version: v, via: `${basename(command)} ${flag}` }
    } catch { /* 该 flag 不支持，试下一个 */ }
  }
  return null
}

/**
 * 拆掉 `cmd /c X` 与 `pwsh -Command X` 这层壳，拿到真正被启动的命令。
 *
 * 只处理两种**确定的**形态：
 *   `cmd /c node a.js --x`   → `node` + `[a.js, --x]`
 *   `cmd /c "node a.js --x"` → 同上（去引号后重切）
 *
 * 其它情况（`cmd /c` 后面接非解释器、或根本没有 `/c`）**原样返回**。
 * 宁可不拆，也不要把一条看不懂的命令当成另一条命令——那会推错上游。
 *
 * @param {string|null} command
 * @param {string[]|null} args
 * @returns {{command:string|null, args:string[], unwrapped:boolean}}
 */
export function unwrapShell(command, args) {
  const list = Array.isArray(args) ? args.slice() : []
  const bin = binOf(command)
  if (bin !== 'cmd' && bin !== 'pwsh' && bin !== 'powershell') {
    return { command, args: list, unwrapped: false }
  }
  const i = list.findIndex((a) => /^\/(c|k)$/i.test(String(a)) || /^-(c|command)$/i.test(String(a)))
  if (i < 0 || i + 1 >= list.length) return { command, args: list, unwrapped: false }
  let inner = list.slice(i + 1)
  // `cmd /c "node a.js --x"` —— cmd 把整个带引号的串当一条子命令。
  if (inner.length === 1 && /^\s*\S+\s+[^"']+$/.test(inner[0]) && !/^\s*\S+\s+-/.test(inner[0])) {
    // 单串里含空格但看不出参数边界时仍按空格切：Windows 上这条路径只有这种形态。
  }
  if (inner.length === 1 && /\s/.test(inner[0])) inner = inner[0].split(/\s+/).filter(Boolean)
  if (!inner.length) return { command, args: list, unwrapped: false }
  const next = inner[0]
  if (!INTERPRETERS.has(binOf(next))) return { command, args: list, unwrapped: false }
  return { command: next, args: inner.slice(1), unwrapped: true }
}

/**
 * 本地版本探测。
 * @returns {{local:string|null, via:string, upstream:{eco:'npm'|'github'|'pypi', ref:string}|null, note?:string|null, channel?:string|null}}
 */
export function probeLocal(entry, overrides) {
  const ov = overrides?.[entry.name] || null
  const out = { local: null, via: 'none', upstream: null, note: null, channel: null }
  // 采集器（如 uv-tool）在行上直接声明的人工归类必须带上。
  //
  // 审计有一条硬不变量：**每条 MCP 都必须可归因**（有上游坐标，或有人工归类）。
  // 本地 wheel 装的工具天然没有上游，采集器会在 entry 上给 `classification`
  // 把它标成「本机自有」——但 probeLocal 原来只从 `applyOverride`（upstreams.json）
  // 取 classification，entry 上的会被直接丢掉，于是那条在审计里成了孤儿
  // （2026-12-18 实测：skillspector 让 version-readers 的 116/117 变红）。
  //
  // 只在没有 upstream 时才带上：有上游的条目不需要归类来补，而带着它会让
  // `judge` 的「probe.classification && !upstream」分支误判方向。
  if (entry?.classification && !out.upstream) {
    out.classification = String(entry.classification)
    if (entry.classificationWhy) out.note = String(entry.classificationWhy)
  }

  if (entry.kind === 'mcp') {
    // 0) `cmd /c node X.js ...` —— 先拆壳。
    //
    // 这不是假想形态：面板账本里 6 条 MCP 就是这个壳（reqable/blitzstrike/
    // chrome-mcp/chrome-devtools/cyberchef/cyberchef-mcp/antidebug-breaker），
    // 而 `cmd` 在 INTERPRETERS 里，不拆就永远落到「解释器跑本地脚本」——
    // blitzstrike 其实是 npm 全局包（可查 release），却被评成 local-only。
    const unwrapped = unwrapShell(entry.command, entry.args)
    const bin = binOf(unwrapped.command)
    const args = Array.isArray(unwrapped.args) ? unwrapped.args : []

    // 1) node <script> —— 读脚本归属包（context-mode 就是这条）
    //
    // **只有包管理器装出来的目录才能当 npm 坐标。** 本地 checkout 的
    // `package.json.name` 不能证明它在 npm 上就叫这个名字：
    // `tools\CyberChef-MCP-v11` 写的是 `name: cyberchef`（vendor 的 CyberChef 本体），
    // 若拿它当 `npm:cyberchef` 去比，永远「有新版」，而 `npm i -g cyberchef`
    // 装的根本不是这个 MCP。这类目录改用 `.git` 的 origin，追 commit。
    if (bin === 'node' || bin === 'nodejs') {
      const script = args.find((a) => /\.(mjs|cjs|js)$/i.test(a))
      if (script && existsSync(script)) {
        const hit = packageDirOf(script)
        if (hit && isInstalledPackage(hit.dir)) {
          out.local = hit.pkg.version
          out.via = `package.json:${hit.pkg.name}`
          out.upstream = { eco: 'npm', ref: hit.pkg.name }
          const dr = declaredRepoOf(hit.pkg)
          if (dr) out.pkgRepo = dr
          // pkg 是「能不能代跑 npm i -g」的判据：remedyFor 里
          // canNpm = upstream.eco==='npm' && (entry.managed==='dsh-native' || Boolean(probe.pkg))。
          // 早先这里只填 local/via 不填 pkg，于是 blitzstrike（真的 npm 全局包、
          // 真的能从 2.4.92 升到 2.4.198）被判成 auto:'never' —— 检测对了却点不动按钮。
          out.pkg = hit.pkg.name
        } else if (hit) {
          // 本地 checkout：版本号有，但 npm 上没有这个坐标。
          out.local = hit.pkg.version
          // 即使没有 .git，package.json 自己声明的仓库也是证据（见 declaredRepoOf 的注释）。
          const dr = declaredRepoOf(hit.pkg)
          if (dr) out.pkgRepo = dr
          const git = gitRemoteOf(hit.dir)
          if (git) {
            out.upstream = { eco: 'github', ref: git.repo }
            out.via = `git-origin:${git.repo}`
            // gitDir 是能在里面跑 `git pull` 的那个目录（`.git` 所在处），
            // 不是 package.json 所在处 —— 两者可能是父子关系。
            out.gitDir = git.from
            // 工作区真实状态：决定 remedy 能不能自动跑，以及原因怎么写。
            const wt = gitWorktreeState(git.from)
            if (wt) out.worktree = wt
            // 本地 checkout 的 package.json.version **不是**上游仓库的发布版本：
            // CyberChef-MCP 的 package.json 写的是它 vendor 的 CyberChef 版本 11.5.0，
            // 而该仓库的 tag 是 v4.2.1 —— 拿这两个数比 semver 会得出 11.5.0 > 4.2.1
            // = 「已是最新」，而它其实落后不知多少个 commit。这是最坏的一类错：
            // 把「追不到」伪装成「不用升」。所以打标记，让判定改走 commit。
            out.localVersionUnreliable = true
            const head = gitHeadOf(git.from)
            if (head) out.gitCommit = head
            out.note = `本地 checkout（${hit.pkg.name}@${hit.pkg.version}）的 npm 名字与版本都不可信，改按 .git HEAD 追 commit`
          } else {
            out.via = 'local-checkout'
            out.note = `本地 checkout（${hit.pkg.name}@${hit.pkg.version}），无 .git origin，无法追上游`
          }
        } else {
          // A launcher hides its target: chrome-devtools-mcp-launcher.js exists only to
          // locate a CDP endpoint and then spawn the real chrome-devtools-mcp. Falling
          // through to `local-script` reports "version follows the source" for a script
          // that contains no MCP server at all.
          //
          // 两级：先按「文件存在」解析（目标还在原处时最精确），再按「路径里有包」
          // 解析（目标文件被上游挪走时仍能追到包）。第二级是实测缺口：
          // chrome-devtools-mcp 1.16.0 把产物从 `build/src/bin/` 挪到
          // `out/Default/gen/src/bin/`，启动器里那条字面量因此指向不存在的文件，
          // 只做第一级就会把一行「1.16.0 装着、上游还有新版」报成「无法判断」。
          const target = scriptTargetOf(script)
          const th = target
            ? packageDirOf(target)
            : packageOfScriptLiteral(script)
          if (th && isInstalledPackage(th.dir)) {
            out.local = th.pkg.version
            out.via = `launcher-target:${th.pkg.name}`
            out.upstream = { eco: 'npm', ref: th.pkg.name }
            out.pkg = th.pkg.name
            const dr = declaredRepoOf(th.pkg)
            if (dr) out.pkgRepo = dr
            out.note = `${basename(script)} 只是启动器，它跑的是 ${th.pkg.name}@${th.pkg.version}`
          } else {
            out.via = 'local-script'
            out.note = 'node 运行本地脚本，脚本不在任何已安装 npm 包内'
          }
        }
      }
      return applyOverride(out, ov)
    }

    // 2) npx 形态 —— 命令里可能写 @latest，但真正跑的是缓存里那一份
    //    （drawio 就是 `npx -y @next-ai-drawio/mcp-server@latest`）。
    //    不读缓存就只能报 unknown，而它其实完全可比。
    if (bin === 'npx' || bin === 'pnpx' || bin === 'bunx') {
      const spec = args.find((a) => !String(a).startsWith('-')) || ''
      const at = spec.lastIndexOf('@')
      const pkgName = at > 0 ? spec.slice(0, at) : spec
      const pinned = at > 0 ? spec.slice(at + 1) : null
      if (pkgName) {
        out.upstream = { eco: 'npm', ref: pkgName }
        out.pkg = pkgName
        if (pinned && /^\d/.test(pinned)) { out.local = pinned; out.via = 'command-pinned' }
        else {
          const cached = npxCachedVersion(pkgName)
          if (cached) { out.local = cached.version; out.via = `npx-cache:${pkgName}` }
          else { out.via = 'command-floating'; out.note = `${pkgName} 未固定版本，且 npx 缓存里没有它` }
        }
      }
      return applyOverride(out, ov)
    }

    // 2.5) `uv run --directory <dir> ...` —— 本地 Python 项目，往往根本没发布
    //
    // 必须放在「解释器跑本地脚本」之前：`uv` 在 INTERPRETERS 里，不拦就永远
    // 落成 local-script，而它其实能追 `.git` 的 origin。
    if (bin === 'uv' && args[0] === 'run') {
      const di = args.findIndex((a) => a === '--directory' || a === '-C')
      const projDir = di >= 0 ? args[di + 1] : null
      const git = projDir ? gitRemoteOf(projDir) : null
      if (git) {
        out.upstream = { eco: 'github', ref: git.repo }
        out.via = `git-origin:${git.repo}`
        // gitDir 是能在里面跑 `git pull` 的那个目录（`.git` 所在处），
        // 不是 package.json 所在处 —— 两者可能是父子关系。
        out.gitDir = git.from
        const head = gitHeadOf(git.from)
        if (head) out.gitCommit = head
        // 同样要读工作区状态：emulation-mcp 就是 uv run + 本地 checkout，
        // 它有 15 个未提交改动，不读出来面板就只能报「工作区状态未知」。
        const wt = gitWorktreeState(git.from)
        if (wt) out.worktree = wt
        // The project's own version is worth showing (emulation-mcp declares
        // name/version in pyproject.toml), but it is not an upstream release version:
        // judging stays on the commit, so flag it rather than let `0.1.0` be compared
        // against an unrelated upstream tag.
        const declared = pyprojectVersionOf(projDir)
        if (declared) {
          out.local = declared.version
          out.pkg = declared.name || null
          out.localVersionUnreliable = true
          out.note = `本地 Python 项目（${projDir}），按 .git HEAD 追 commit；pyproject 声明 ${declared.name || '?'}@${declared.version}（本地版本号，不参与上游比较）`
        } else {
          out.note = `本地 Python 项目（${projDir}），按 .git HEAD 追 commit`
        }
      } else {
        const own = projDir ? pyprojectVersionOf(projDir) : null
        if (own) {
          out.local = own.version
          out.pkg = own.name || null
          out.via = `pyproject:${own.name || basename(projDir)}`
          out.note = `本地 Python 项目（${projDir}），不是 git 仓库、也未发布；版本取自 pyproject.toml`
        } else {
          out.via = 'uv-run-local'
          out.note = projDir
            ? `${projDir} 不是 git 仓库（或没有 github origin），且 pyproject.toml 里没有 [project].version`
            : 'uv run 未指定 --directory，无法定位项目目录'
        }
      }
      return applyOverride(out, ov)
    }

    // 3) 直接可执行二进制 —— 问它自己（xerj / 各 MCP 二进制）
    if (unwrapped.command && existsSync(unwrapped.command) && !INTERPRETERS.has(bin)) {
      const p = probeBinary(unwrapped.command)
      if (p) { out.local = p.version; out.via = p.via }
      else {
        // A missing --version is not the end of the line. Three shapes hide their
        // version where it can be read without running them:
        //   - a bare .NET exe carries it in the PE version resource;
        //   - a jar carries it in META-INF/maven/**/pom.properties;
        //   - a launcher .bat/.cmd names the jar it runs (`jd-mcp-duo.bat` is the
        //     registered command, the version lives in ../lib/jd-mcp-duo.jar).
        // Reporting unknown for these is a real loss: each has a publishable upstream.
        const pe = peVersionOf(unwrapped.command)
        if (pe) { out.local = pe.version; out.via = `pe-resource:${pe.field}` }
        else {
          let jarPath = null
          if (/\.(jar|zip)$/i.test(unwrapped.command)) jarPath = unwrapped.command
          else if (/\.(bat|cmd)$/i.test(unwrapped.command)) {
            // The launcher usually names the jar through a variable it just set:
            //   set "JAR=%DIST_DIR%\lib\jd-mcp-duo.jar"
            //   "%JAVA%" -Xss10m -jar "%JAR%" %*
            // Reading `-jar "%JAR%"` literally yields a token that is not a path,
            // so the set lines have to be resolved first.
            const txt = readTextFile(unwrapped.command)
            const m = txt && /(?:^|[\s"])-jar\s+("?)([^"'\r\n]+)\1/i.exec(txt)
            if (m) {
              const rel = expandBatchVars(txt, m[2].trim(), dirname(unwrapped.command))
              const abs = isAbsolute(rel) ? rel : join(dirname(unwrapped.command), rel)
              if (existsSync(abs)) jarPath = abs
            }
          }
          const jar = jarPath ? jarPomVersion(jarPath) : null
          if (jar) {
            out.local = jar.version
            out.via = `jar-pom:${jar.groupId || '?'}/${jar.artifactId}`
            out.pomCoords = { groupId: jar.groupId, artifactId: jar.artifactId }
            out.note = `版本取自 jar 内的 pom.properties（${basename(jarPath)}）`
            if (jar.match === 'sole') out.note += '；jar 里只有一个 pom，未与文件名核对'
          } else if (jarPath) {
            // Distinguish "no version found" from "found the payload but it has no pom
            // of its own". A shaded jar (mcp-proxy-all ships only slf4j's pom) still has
            // a build next to it that declares the version: gradle.properties, or a Burp
            // BappManifest.bmf. Both are read relative to the jar, then the enclosing
            // project root.
            const side = buildVersionNear(jarPath)
            if (side) {
              out.local = side.version
              out.via = `build-file:${side.file}`
              out.note = `jar 内没有自有 pom，版本取自同目录/上级的 ${side.file}`
            } else {
              out.via = `jar(no pom):${basename(jarPath)}`
              out.note = 'jar 里没有与本文件名对得上的 pom.properties，附近也没有 gradle.properties / BappManifest.bmf'
            }
          } else out.via = 'binary(no --version)'
        }
      }
      // 二进制就在某个 npm 全局包的目录里（rust-anything.exe → npm/node_modules/rust-anything/）：
      // 这时它有真实的发布坐标，`rust-anything --version` 只是拿版本号的手段之一 ——
      // 早先只认 probeBinary、又不从包目录推 upstream，于是 `npm -g` 装的 MCP 全被判成
      // local-only 或「只有命令、不能自动升级」。包目录是比 --version 更可靠的证据。
      const fromPkg = packageDirOf(unwrapped.command)
      if (fromPkg && isInstalledPackage(fromPkg.dir)) {
        out.upstream = { eco: 'npm', ref: fromPkg.pkg.name }
        out.pkg = fromPkg.pkg.name
        if (!out.local) { out.local = fromPkg.pkg.version; out.via = `package.json:${fromPkg.pkg.name}` }
        else out.via = `${out.via} @ ${fromPkg.pkg.name}`
      } else {
        // uv tool / pipx 装的 Python CLI（semble 就是）：没有 package.json，但有 PyPI 坐标。
        const uv = uvToolOf(unwrapped.command)
        if (uv) {
          // git 直装（uv/pip 从仓库拉）没有 PyPI 发布可查。按 pypi 去比只会得到
          // 「上游不存在」，把「追不到」伪装成「没更新」。有 git 坐标就必须走 commit 比对。
          if (uv.git) {
            out.upstream = { eco: 'github', ref: uv.git.repo }
            out.pkg = uv.name
            out.pkgEco = 'pypi'
            out.gitCommit = uv.git.commit
            out.via = `dist-info(direct_url):${uv.name}`
            if (uv.ver) out.local = uv.ver
            out.note = `从 git 安装（${uv.git.repo}${uv.git.commit ? ` @ ${uv.git.commit.slice(0, 8)}` : ''}），无 PyPI 发布`
            return applyOverride(out, ov)
          }
          out.upstream = { eco: 'pypi', ref: uv.name }
          out.pkg = uv.name
          out.pkgEco = 'pypi'
          // `semble.exe --version` 有时不打印版本（或打印的是 Python 版本），
          // dist-info 目录名才是权威的已安装版本。
          if (uv.ver) { out.local = uv.ver; out.via = `dist-info:${uv.name}` }
          else if (!out.local) out.via = `uv-tool:${uv.name}`
        } else {
          // 本地 Python 项目：`uv run --directory <dir> python server.py`
          // （emulation-mcp 就是这条）。它既不在 npm 也不在 PyPI——往往根本没发布——
          // 只能追 `.git` 的 origin。不判这条就永远 unknown-command。
          // 必须在 venv 之前判：它没有 venv，也有可能是 uv 的子命令（不是 uv tool）。
          const di = args.findIndex((a) => a === '--directory' || a === '-C')
          const projDir = di >= 0 ? args[di + 1] : null
          const git = projDir ? gitRemoteOf(projDir) : null
          const venv = venvGitOriginOf(unwrapped.command)
          const own = !git && projDir ? pyprojectVersionOf(projDir) : null
          if (own) {
            out.local = own.version
            out.via = `pyproject:${own.name || basename(projDir)}`
            out.note = `本地 Python 项目（${projDir}），版本取自 pyproject.toml`
            return applyOverride(out, ov)
          }
          if (git) {
            out.upstream = { eco: 'github', ref: git.repo }
            out.via = `git-origin:${git.repo}`
            out.gitDir = git.from
            // The project's own version is real information for the panel, but it is not
            // the upstream release version, so judging stays on the commit — otherwise
            // `0.1.0` gets compared against an unrelated upstream tag.
            const declared = pyprojectVersionOf(projDir)
            if (declared) {
              out.local = declared.version
              out.localVersionUnreliable = true
            }
            out.note = `本地 Python 项目（${projDir}），按 .git origin 追 commit`
            if (declared) out.note += `；本地 pyproject 声明 ${declared.name || '?'}@${declared.version}`
          } else if (venv) {
            out.upstream = { eco: 'github', ref: venv.repo }
            out.pkg = venv.name
            out.pkgEco = 'pypi'
            out.gitCommit = venv.commit
            out.via = `venv-direct_url:${venv.name}`
            if (venv.ver) out.local = venv.ver
            // 升级命令必须在**同一个** venv 里 pip：全局 python 会装到另一个
            // site-packages，装完 DSH 依然加载旧代码，看起来「升级成功却没变」。
            if (venv.python) out.venvPython = venv.python
            out.note = `venv 里从 git 安装（${venv.repo}${venv.commit ? ` @ ${venv.commit.slice(0, 8)}` : ''}）`
          }
        }
      }
      return applyOverride(out, ov)
    }

    // 2.95) `java -jar x.jar` —— java 是解释器，走不到上面的可执行分支，
    // 但 jar 自己带着 pom.properties，读它比报 unknown 诚实。
    if (bin === 'java' || bin === 'javaw') {
      const ji = args.findIndex((a) => a === '-jar' || a === '--jar')
      const jarPath = ji >= 0 ? args[ji + 1] : null
      if (jarPath && existsSync(jarPath)) {
        const jar = jarPomVersion(jarPath)
        if (jar) {
          out.local = jar.version
          out.via = `jar-pom:${jar.groupId || '?'}/${jar.artifactId}`
          out.pomCoords = { groupId: jar.groupId, artifactId: jar.artifactId }
          out.note = `版本取自 jar 内的 pom.properties（${basename(jarPath)}）`
          if (jar.match === 'sole') out.note += '；jar 里只有一个 pom，未与文件名核对'
        } else {
          const side = buildVersionNear(jarPath)
          if (side) {
            out.local = side.version
            out.via = `build-file:${side.file}`
            out.note = `jar 内没有自有 pom（多为 shade 后的胖包），版本取自 ${side.file}`
          } else {
            out.via = `jar(no pom):${basename(jarPath)}`
            out.note = 'jar 里没有与本文件名对得上的 pom.properties（多为 shade 后的胖包），附近也没有 gradle.properties / BappManifest.bmf'
          }
        }
        // jar 只告诉你「这个打包声称哪个版本」，不告诉你「它跟到哪个 commit」。
        // burp 就是这个形状：jar 在 `libs/`、`.git` 在祖父目录。
        // 不从 jar 目录上溯找 `.git`，就会报「本地 1.3.0 无 commit 指纹」
        // 而实际上那个仓库就在上面两层——又一类「追不到」被写成「不需要升」。
        const jarGit = gitRemoteOf(dirname(String(jarPath)))
        if (jarGit) {
          out.upstream = { eco: 'github', ref: jarGit.repo }
          out.gitDir = jarGit.from
          const jwt = gitWorktreeState(jarGit.from)
          if (jwt) out.worktree = jwt
          const jhead = gitHeadOf(jarGit.from)
          if (jhead) out.gitCommit = jhead
          // 这里不能设 localVersionUnreliable：jar 自带 pom 或构建文件
          // 写的就是这个仓库的发行号（burp 1.3.0），与仓库 tag 同尺度。
          if (!out.local) out.local = null
          out.note = (out.note ? out.note + '；' : '') +
            `仓库根在 ${jarGit.from}（${jarGit.repo}），可按 tag/commit 追上游`
        }
        return applyOverride(out, ov)
      }
    }

    // 3) 解释器跑本地脚本 —— 仓库内源码，无发布版本
    if (INTERPRETERS.has(bin)) {
      const script = args.find((a) => /\.(py|ps1|mjs|cjs|js)$/i.test(a))
      out.via = 'local-script'
      out.note = `${bin} 运行本地脚本${script ? `（${basename(script)}）` : ''}，版本随源码变动`
      return applyOverride(out, ov)
    }

    // 4) Remote HTTP server (`streamable-http`): the config holds only a URL, so there
    //    is no command to probe. The server does exist on this machine though, and on
    //    Windows the listening PID can be resolved to a real command line — that is
    //    how `ida` turns out to be `uvx ida-mcp` out of the uv archive cache.
    //    Without this, every remote MCP reports "unknown", which reads as a defect in
    //    the incremental update rather than a limit of the transport.
    const url = entry.url || (entry.args || []).find((a) => /^https?:\/\//.test(String(a)))
    if (url) {
      const port = Number((/:\/\/[^/]*?:(\d+)/.exec(String(url)) || [])[1] || 0)
      out.via = 'remote-http'
      // Overrides carry the curated upstream for servers with no command to probe
      // (`ida` → pypi:ida-mcp). Apply them first so the port-owner check has an
      // identity to compare against instead of trusting any listener.
      if (ov) {
        if (ov.npm) out.upstream = { eco: 'npm', ref: String(ov.npm).trim() }
        else if (ov.pypi) out.upstream = { eco: 'pypi', ref: String(ov.pypi).trim() }
        else if (ov.upstream) {
          const raw = String(ov.upstream).trim()
          const mm = /^(?:https?:\/\/github\.com\/)?([\w.-]+\/[\w.-]+?)(?:\.git)?$/.exec(raw)
          out.upstream = { eco: 'github', ref: mm ? mm[1] : raw }
        }
      }
      if (port) {
        const cmd = commandOfListeningPort(port)
        if (cmd) {
          out.command = cmd.command
          // `null` overrides on purpose: passing `ov` would apply THIS server's curated
          // upstream to the listener's probe result, so the identity check below would
          // compare the override against itself and always agree — measured with
          // `ghidra` (configured 8080, actually the XERJ node), which then reported
          // xerj's 1.0.0-rc.101 as its own version.
          const inner = probeLocal({ name: basename(cmd.command), kind: 'mcp', transport: 'stdio', command: cmd.command, args: cmd.args }, null)
          // The port is not proof of identity. Measured: `ghidra` is configured at
          // 127.0.0.1:8080, which on this machine is the XERJ node — accepting the
          // listener blindly reported ghidra at xerj's version 1.0.0-rc.101, i.e. a
          // confidently wrong "up to date". A listener is only believed when it does
          // not contradict a known upstream; with no known upstream it is still the
          // best evidence available.
          // The listener is not automatically this server. Three outcomes:
          //   it identifies itself as this server     -> believe its version
          //   it identifies itself as something else  -> port taken, report the conflict
          //   it has no identity at all (bare binary) -> cannot confirm or deny; with a
          //     known upstream do not adopt it. Measured: `ghidra` is configured at
          //     127.0.0.1:8080, which is the XERJ node; adopting the listener made it
          //     report xerj's 1.0.0-rc.101 as its own version, a confidently wrong
          //     "up to date".
          //
          // Launching through an interpreter also hides the real artifact:
          //   python.exe <uv archive>\Scripts\ida-mcp.exe http --host 127.0.0.1 ...
          // The interpreter reports "local script, version follows the source", true of
          // the interpreter and false of the tool behind it, so any argument that is
          // itself a package-managed binary is resolved first.
          let viaArg = null
          for (const a of cmd.args) {
            const uv = uvToolOf(a)
            if (uv && uv.ver) { viaArg = { ...uv, path: a }; break }
          }
          const seen = viaArg
            ? (viaArg.git ? `github:${viaArg.git.repo}` : `pypi:${viaArg.name}`)
            : (inner?.upstream ? `${inner.upstream.eco}:${inner.upstream.ref}` : null)
          const known = out.upstream ? `${out.upstream.eco}:${out.upstream.ref}` : null
          // PyPI normalizes -, _, . away (ida_mcp and ida-mcp are the same project), so a
          // raw string compare reports a conflict for two spellings of one name.
          const norm = (v) => String(v || '').toLowerCase().replace(/[-_.]/g, '')
          const same = Boolean(known && seen && norm(known) === norm(seen))
          if (viaArg && (!known || same)) {
            out.local = viaArg.ver
            if (viaArg.git) {
              out.upstream = { eco: 'github', ref: viaArg.git.repo }
              out.gitCommit = viaArg.git.commit
            } else if (!out.upstream) out.upstream = { eco: 'pypi', ref: viaArg.name }
            out.pkg = viaArg.name
            out.pkgEco = 'pypi'
            out.via = `port-owner-arg:${viaArg.name}`
            out.note = `监听 ${port} 的进程是 ${basename(cmd.command)}，它跑的是 ${basename(viaArg.path)}@${viaArg.ver}`
          } else if (known && !seen) {
            out.via = 'port-unverified'
            out.note = `监听 ${port} 的进程是 ${basename(cmd.command)}，读不出来源信息，无法确认它就是这台服务器（配置的上游是 ${known}），因此不据此判版本`
          } else if (known && seen && !same) {
            out.via = 'port-conflict'
            out.note = `监听 ${port} 的进程是 ${basename(cmd.command)}，它属于 ${seen}，与这台服务器配置的上游 ${known} 不是同一个，端口被别的服务占用，不能据此判版本`
          } else if (inner && inner.local) {
            out.local = inner.local
            if (inner.upstream) out.upstream = inner.upstream
            if (inner.gitCommit) out.gitCommit = inner.gitCommit
            if (inner.pkg) out.pkg = inner.pkg
            if (inner.pkgEco) out.pkgEco = inner.pkgEco
            if (inner.pomCoords) out.pomCoords = inner.pomCoords
            out.via = `port-owner:${inner.via || 'probed'}`
            if (inner.note) out.note = `监听 ${port} 的进程是 ${basename(cmd.command)}；${inner.note}`
          } else {
            out.note = `监听 ${port} 的进程是 ${basename(cmd.command)}，但读不出版本`
          }
        } else {
          out.note = `没有本机进程在监听 ${port}（远端服务或未启动）`
        }
      }
      return applyOverride(out, ov)
    }

    // 3) 直接跑一个包管理器装出来的可执行文件 —— 但它可能已经不存在了。
    //
    // 实测 rust-anything：MCP 配置指向
    //   C:\...\npm\node_modules\rust-anything\binaries\win32-x64\rust-anything.exe
    // 而 rust-anything 5.3.1 换了布局（改用 bin/rust-anything.js 启动器 +
    // rust-anything-win32-x64 平台子包），那个 exe 从来没有生成过。整行于是落到
    // `unknown-command`，本地版本 null，结论只能是「无法判断」。
    //
    // 但那条路径里的 `node_modules/rust-anything` 段**精确指名了包**，包是装着的
    // （5.3.1）。所以文件在不在不是判据，路径里的包段才是 —— 用 `binOf` 那一段
    // 而不是猜名字，避免把随机路径当成包。
    //
    // 这一条同时修掉了另一个后果：`.existsSync` 为假时不再报「命令不存在」，
    // 而是报出「配置指向的可执行文件不在了，但包在 5.3.1」—— 那正是升级装坏
    // 平台二进制的形态，用户需要看到的是这句话，而不是「无法判断」。
    if (out.local === null && !existsSync(bin)) {
      const hit = packageOfScriptLiteral(String(entry.command || ''))
      // packageOfScriptLiteral 读的是「文件里的路径字面量」；命令本身就是路径时
      // 没有文件可读，所以这里再按同样的 node_modules 段规则直接解析命令串。
      const direct = hit || (() => {
        const mm = /^([\s\S]*?[\\/]node_modules[\\/])((?:@[^\\/]+[\\/])?[^\\/]+)/.exec(String(entry.command || ''))
        if (!mm) return null
        const dir = join(mm[1], mm[2])
        return existsSync(dir) ? packageDirOf(dir) : null
      })()
      if (direct && isInstalledPackage(direct.dir)) {
        out.local = direct.pkg.version
        out.via = `missing-exe:pkg:${direct.pkg.name}`
        out.upstream = { eco: 'npm', ref: direct.pkg.name }
        out.pkg = direct.pkg.name
        const dr = declaredRepoOf(direct.pkg)
        if (dr) out.pkgRepo = dr
        out.missingExe = String(entry.command)
        // 结论必须能落到**一个可执行的下一步**上，而「建议重装该包」在 2026-12-17
        // 被实测证伪：`rust-anything` 重装两次（直连 registry 一次、走 npmmirror
        // 一次，都是 exit 0）之后 `binaries/**` 依然不存在，因为 5.3.1 起改用
        // `bin/rust-anything.js` 启动器 + `rust-anything-<platform>` 平台子包，
        // 而那个子包**上游从来没发 Windows 版**：
        //     registry.npmjs.org/rust-anything-win32-x64  -> Not found
        //     registry.npmjs.org/rust-anything-linux-x64   -> 200   （阳性对照）
        //     registry.npmjs.org/rust-anything-darwin-arm64-> 200   （阳性对照）
        // 所以「重装」对这条是**无解药方**，反复重装只会让人以为是自己装坏了。
        //
        // 这里改成按 package.json 自己声明的 optionalDependencies 判定：
        // 声明了 `<pkg>-<platform>` 却在本机没装 → 是本机缺件（重装或补齐可解）；
        // 版本里根本没有这个平台子包的痕迹 → 只能换路子（cargo），别叫人重装。
        // 只用包自己的元数据，不发网络请求 —— 探针是离线路径，结论不能依赖联网，
        // 否则断网时它会从「上游没发布」退化成「重装试试」。
        const platSuffix = `${process.platform}-${process.arch}`
        const subPkgName = `${direct.pkg.name}-${platSuffix}`
        const declared = direct.pkg?.optionalDependencies || direct.pkg?.dependencies || {}
        const declaresSubPkg = Object.prototype.hasOwnProperty.call(declared, subPkgName)
        out.missingExe = String(entry.command)
        out.missingExePackage = subPkgName
        out.missingExeDeclared = declaresSubPkg
        // ⚠ 「声明了」不等于「发布过」。rust-anything@5.3.1 就把
        // `rust-anything-win32-x64` 写在 optionalDependencies 里，而那个包
        // 在 registry 上**根本不存在**（同版本的 linux-x64 / darwin-arm64 都是 200）。
        // 所以清单只能区分「压根没这项」，不能证明「装得上」。离线探针无法
        // 区分「上游没发」与「本机带了 --omit=optional」，那就如实说出这两种可能，
        // 并给一个**能自证**的下一步 —— 而不是替用户断言「重装可解」。
        out.note = declaresSubPkg
          ? `配置指向的 ${basename(String(entry.command))} 不存在，但 ${direct.pkg.name}@${direct.pkg.version} 装着；` +
            `它声明了 ${subPkgName} 这个平台子包，而本机没有。两种可能：装的时候带了 --omit=optional（重装不带该参数可解），` +
            `或上游根本没发布这个平台的包（那重装无效，要用 cargo install ${direct.pkg.name}）；` +
            `先去 registry 查 ${subPkgName} 是否 404 即可分辨`
          : `配置指向的 ${basename(String(entry.command))} 不存在，且 ${direct.pkg.name}@${direct.pkg.version} 的清单里` +
            `**没有** ${subPkgName} 这个平台子包 —— 不是本机装坏，是这个版本没给 ${platSuffix} 出预编译包；` +
            `重装无效，请改用 cargo install ${direct.pkg.name} 或换平台`
        return applyOverride(out, ov)
      }
    }

    out.via = 'unknown-command'
    return applyOverride(out, ov)
  }

  if (entry.kind === 'plugin' && entry.dir) {
    const hit = packageDirOf(entry.dir)
    if (hit) { out.local = hit.pkg.version; out.via = `package.json:${hit.pkg.name}` }
    // npm 范围的依赖：上游就是包名本身
    if (entry.npmSpec) out.upstream = { eco: 'npm', ref: entry.npmSpec }
  }
  return applyOverride(out, ov)
}

/**
 * 取 `package.json` 里声明的仓库，归一成 `owner/repo`。
 *
 * 用途只有一个：判断「本地这个版本号」到底属于**哪个仓库**。
 * 实测 `CyberChef-MCP-v11/package.json` 写的是
 * `"version": "11.5.0"` + `"repository": "github:gchq/CyberChef"` ——
 * 那是它 vendor 进来的 CyberChef **本体**版本，而它自己的上游是
 * `doublegate/CyberChef-MCP`（tag `v4.2.1`）。两个数放一起比 semver 会得出
 * 「11.5.0 > 4.2.1 = 已是最新」，而实际落后不知多少 commit。
 * 目录没有 `.git` 时 `gitRemoteOf` 给不出线索，这条声明就是唯一证据。
 */
function declaredRepoOf(pkg) {
  const r = pkg?.repository
  const raw = typeof r === 'string' ? r : (r && typeof r === 'object' ? r.url : null)
  if (!raw) return null
  const m = /github\.com[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[/#?]|$)/i.exec(String(raw))
  return m ? `${m[1]}/${m[2]}` : null
}

export function applyOverride(out, ov) {
  if (!ov) return out
  if (ov.npm) out.upstream = { eco: 'npm', ref: String(ov.npm).trim() }
  else if (ov.pypi) out.upstream = { eco: 'pypi', ref: String(ov.pypi).trim() }
  else if (ov.upstream) {
    const raw = String(ov.upstream).trim()
    const m = /^(?:https?:\/\/github\.com\/)?([\w.-]+\/[\w.-]+?)(?:\.git)?$/.exec(raw)
    out.upstream = { eco: 'github', ref: m ? m[1] : raw }
  }
  // `localVersion` 是**回退值，不是真值**。它存在的理由写在 `rememberUpstream`
  // 里：「将来探针读不出来时，这里还有一份当时的事实」。所以只有探针这一轮
  // 真的没读出 `local` 时，才允许用它 —— 同一函数里 `localFrom` 早就是这个
  // 语义（`if (ov.localFrom && !out.local)`），只有这一行漏了闸。
  //
  // 漏闸的代价是**记录的版本号永远赢过磁盘**。2026-12-17 实测：`upstreams.json`
  // 里 16 条带 `localVersion`，其中 8 条与盘上安装的版本不一致
  // （workbuddy 记 5.38.14、实际 5.40.2；trae 记 4.19.18、实际 4.19.22；…）。
  // 探针明明已经读到了 5.40.2，这一行又把它改回 5.38.14，面板的「本地版本」
  // 于是永远停在**第一次自动记录那一刻**，升级之后也不会变 —— 用户问
  // 「我明明装了新版，为什么面板还说旧版」的回答就是这里。
  //
  // 保住回退能力的同时用一个新 `via` 标出来源，免得「来自缓存」被读成「现场读到」。
  if (ov.localVersion && !out.local) { out.local = String(ov.localVersion); out.via = 'upstreams.json:fallback' }
  if (ov.channel) out.channel = String(ov.channel)
  // 人工归类（upstreams.json 的 `_kind`）。没有发布坐标的条目必须能被明确标成
  // 「自研」或「厂商自带」，否则面板只能把 7 条 MCP 一律显示成「无法确定来源」——
  // 那和「读不出来」是两件事：一个是我不知道，一个是本来就没有上游。
  if (ov._kind) {
    out.classification = String(ov._kind)
    if (ov._reason) out.note = out.note ? `${out.note}；${ov._reason}` : String(ov._reason)
  }
  // 人工确认时记下的 SKILL.md 路径。
  //
  // 没有它，一条**已确认上游**的 skill 仍然判不出「有没有更新」：judge 走的是
  // 「有 upstream 就直接查 commit」那条路，而 skill 没有版本号也常常没有可信的
  // installedAt（mtime 会被任何一次写入改掉），于是停在
  // 「缺少可比的时间/版本锚点」—— 明明查到了上游，却只能报 unknown。
  // 把路径带出来，judge 就能按正文比对判，这正是 record-source 记 path 的意义。
  if (ov._path) out.recordedPath = String(ov._path)
  if (typeof ov._similarity === 'number') out.recordedSimilarity = ov._similarity
  if (ov._localSha) out.recordedLocalSha = String(ov._localSha)
  if (ov._upSha) out.recordedUpSha = String(ov._upSha)
  if (ov._ackAt) out.recordedAckAt = String(ov._ackAt)
  // `localFrom`：厂商二进制自带 MCP 时，版本在同目录的主程序上
  // （`mcp-server.exe` 由 `cmd /c` 拉起，自身不认 `--version`，只说 FormatException）。
  if (ov.localFrom && !out.local) {
    const v = peVersionOf(String(ov.localFrom))
    if (v) {
      out.local = v.version
      out.via = `override-localFrom:${basename(String(ov.localFrom))}`
      const why = `版本取自同目录的 ${basename(String(ov.localFrom))}`
      out.note = out.note ? `${out.note}；${why}` : why
      // 主程序的版本与 MCP 仓库的发行版常常是**两个产品**：
      // Reqable.exe 是 3.3.9，而它自带的 mcp-server 仓库只到 v1.0.5。
      // 并列比 semver 会得出「3.3.9 > 1.0.5 = 已是最新」——看起来完全正常的假阴性。
      // 所以这种来源必须显式声明不可比，由 override 的 localVersionUnreliable 控制。
      if (ov.localVersionUnreliable) out.localVersionUnreliable = true
    }
  }
  // ★ 本地版本号与「要比较的那个上游」是不是同一套命名？
  //
  // 这里只做一件事：声明不一致就**不再相信版本号**，改按 commit 判。
  // 反例（实测）：`cyberchef` 的 package.json 声明 `gchq/CyberChef`、
  // 版本 `11.5.0`，而配置的上游是 `doublegate/CyberChef-MCP`（`v4.2.1`）。
  // 不比，报「按 commit 判」；比了，就会印出 `current 11.5.0 vs v4.2.1`
  // 这种「看起来已是最新、其实永远追不到」的假阴性。
  if (out.upstream?.eco === 'github' && out.pkgRepo && out.pkgRepo !== out.upstream.ref) {
    out.localVersionUnreliable = true
    const why = `package.json 声明的仓库是 ${out.pkgRepo}，与判定的上游 ${out.upstream.ref} 不是同一个`
    out.note = out.note ? `${out.note}；${why}` : why
  }
  return out
}
