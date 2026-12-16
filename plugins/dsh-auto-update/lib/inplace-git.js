#!/usr/bin/env node
/**
 * inplace-git.js —— 给「pip 从 GitHub 直接装进普通 venv」的 MCP 做原地升级。
 *
 * ── 为什么不能用 pip ────────────────────────────────────────────────────────
 * 实测（2026-12-10，`C:\Users\20484\tools\re-venv` 里的 `re-audit`）：
 *   pip install --upgrade --force-reinstall --no-deps --no-cache-dir \
 *       https://codeload.github.com/TLSRUF/re-audit/tar.gz/HEAD
 * 会在写完 `Scripts/re-audit-mcp.exe` 时撞上
 *   `[WinError 32] 另一个程序正在使用此文件，进程无法访问`
 * 然后 **回滚**（`Rolling back uninstall of re-audit`），direct_url.json 仍停在旧
 * commit。原因是 DSH 会把 MCP 的 exe 当进程映像一直占着，而且**杀掉后 1 秒内重生**
 * （实测：kill 后 t=+0s 就有新 PID，之后 20 秒内 PID 不再变化）—— 也就是说
 * 「先杀进程再装」在结构上不可能赢：pip 装一次要 218 秒，而重生只要 1 秒。
 *
 * ── 为什么可以绕开 exe ──────────────────────────────────────────────────────
 * `Scripts/*.exe` 是 pip 生成的 46080 字节通用 launcher，它只嵌入
 * `(entry name, target module:func)` 这一对字符串，**与包内 .py 内容无关**。
 * 实测上游 head 的 entry 映射与本地逐字相同：
 *     re-audit      = re_audit.cli:main
 *     re-audit-mcp  = re_audit.mcp_server:run
 * 所以只要映射没变，pip 重写出来的 launcher 与现有文件内容一致 —— 那次重写
 * 是纯粹多余的、也正是撞锁的那一步。
 *
 * 而 `.py` 不受占用影响：实测在 MCP 进程运行中，`os.replace()` 替换
 * `site-packages/re_audit/analyzers/*.py` **成功**（12 个文件里 10 个内容已变）。
 * Python 只在 import 时读源码，进程映像里早已是旧代码，替换不会破坏运行中的进程。
 *
 * ── 因此本脚本的做法 ────────────────────────────────────────────────────────
 *   1. 用目标 venv 的解释器问出 site-packages，定位 direct_url.json 指向该 repo
 *      的那个 dist-info（不是靠包名猜 —— 同一 venv 可能有多个 git 直装包）。
 *   2. 下载 codeload tarball（本机 git 协议被 TLS 重置，codeload 是唯一通路）。
 *   3. **先比 entry 映射**：上游 pyproject 的 `[project.scripts]` 与本地
 *      `entry_points.txt` 必须逐项相同，否则中止 —— 那种情况需要新 launcher，
 *      而 launcher 会被占用，只能让用户在 DSH 停止时手动跑 pip。宁可不升，
 *      也不留一个「代码新、入口旧」的半坏状态。
 *   4. 逐文件比内容，只对**确实变了**的文件做 tmp + os.replace 原子替换。
 *   5. 更新 dist-info：`direct_url.json` 的 commit_id 换成新 head、`RECORD` 里
 *      被改文件的 sha256/size 重算。**exe 行原样保留**（它没变）。
 *   6. 打印 JSON 摘要（改了哪些文件、旧/新 commit）。
 *
 * ── 诚实边界 ────────────────────────────────────────────────────────────────
 * · 升级后**必须重启 DSH**：运行中的进程还在用内存里的旧代码，本脚本不重启任何东西。
 * · 只处理 `RECORD` 里列出的、位于 site-packages 内的文件。新增文件会写入，但
 *   上游**删除**的文件本脚本不删（删错比漏删更贵；旧文件留着通常无害，且下次
 *   上游若恢复同名文件也不会冲突）。
 * · 不做依赖解析（等价于 pip 的 `--no-deps`）。上游若新增依赖，脚本照常换代码，
 *   然后 import 失败 —— 摘要里会把 `requires` 的变化一并报出来，让人能看见。
 * · 若上游把 entry 映射改了，一律中止并给出可复制的 pip 命令，让用户在 DSH
 *   停止时执行。这是唯一安全的处理方式。
 *
 * 用法（供 dsh-auto-update 调用，也可手工跑）：
 *   node lib/inplace-git.js --python "<venv python>" --repo owner/repo [--dry-run]
 */

import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync, renameSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { tmpdir } from 'node:os'

const UA = 'dsh-auto-update/inplace-git'
const MAX_TARBALL = 512 * 1024 * 1024
const MAX_FILES = 20000

function die(msg, extra = {}) {
  console.log(JSON.stringify({ ok: false, error: msg, ...extra }, null, 2))
  process.exit(1)
}

function parseArgs(argv) {
  const out = { python: null, repo: null, dryRun: false }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--dry-run') out.dryRun = true
    else if (a === '--python') out.python = argv[++i] || null
    else if (a === '--repo') out.repo = argv[++i] || null
    else die(`未知参数：${a}`)
  }
  if (!out.python) die('缺 --python <该 venv 的解释器绝对路径>')
  if (!out.repo) die('缺 --repo <owner/repo>')
  if (!isAbsolute(out.python)) die(`--python 必须是绝对路径：${out.python}`)
  if (!/^[\w.-]+\/[\w.-]+$/.test(out.repo)) die(`--repo 形态不合法：${out.repo}`)
  if (!existsSync(out.python)) die(`解释器不存在：${out.python}`)
  return out
}

/**
 * 用目标解释器问出全部候选 site-packages。
 *
 * **不能只取第一个存在的路径**：Windows 上 `site.getsitepackages()` 返回
 * `["<venv>", "<venv>\Lib\site-packages"]`，而 `<venv>` 根目录本身也存在 ——
 * 取第一个会落到 venv 根，那里没有任何 `.dist-info`，于是报「没有 git 直装包」，
 * 可实际上包就在下一层。所以把「以 site-packages 结尾」的排前面，并返回全部。
 */
function sitePackageCandidates(python) {
  const code = 'import site,json;print(json.dumps(site.getsitepackages()))'
  let raw
  try {
    raw = execFileSync(python, ['-c', code], { encoding: 'utf8', timeout: 60000, windowsHide: true })
  } catch (e) {
    die(`问不出 site-packages：${String(e.message || e).slice(0, 300)}`)
  }
  let list
  try { list = JSON.parse(String(raw).trim()) } catch { die(`site-packages 输出不是 JSON：${String(raw).slice(0, 300)}`) }
  const ok = (list || []).filter((p) => p && existsSync(p))
  if (!ok.length) die(`site-packages 目录都不存在：${JSON.stringify(list)}`)
  // 优先真正的 site-packages 目录（含 .dist-info 的那层），venv 根只是兜底
  return ok.sort((a, b) => {
    const sa = /[\\/]site-packages$/i.test(a) ? 0 : 1
    const sb = /[\\/]site-packages$/i.test(b) ? 0 : 1
    return sa - sb
  })
}

/** 找 direct_url.json 指向该 repo 的 dist-info。同 venv 可能有多个 git 直装包，不能靠包名猜。 */
function findDistInfo(candidates, repo) {
  for (const sp of candidates) {
    const hit = scanDistInfo(sp, repo)
    if (hit) return { sp, dist: hit }
  }
  die(`site-packages 里没有 direct_url 指向 ${repo} 的 dist-info（git 直装才有）`, { searched: candidates })
}

function scanDistInfo(sp, repo) {
  const want = repo.toLowerCase()
  const found = []
  for (const name of readdirSync(sp)) {
    if (!name.endsWith('.dist-info')) continue
    const f = join(sp, name, 'direct_url.json')
    if (!existsSync(f)) continue
    let doc
    try { doc = JSON.parse(readFileSync(f, 'utf8')) } catch { continue }
    const url = String(doc?.url || '')
    const vcs = String(doc?.vcs_info?.vcs || '')
    if (vcs !== 'git') continue
    const m = url.match(/^https?:\/\/(?:www\.)?github\.com\/([\w.-]+\/[\w.-]+?)(?:\.git)?(?:[/?#]|$)/i)
    if (!m) continue
    if (m[1].toLowerCase() !== want) continue
    found.push({
      dir: join(sp, name),
      name,
      commit: String(doc?.vcs_info?.commit_id || ''),
      url,
    })
  }
  if (!found.length) return null
  if (found.length > 1) {
    // 同一 repo 装了两份：不猜哪份是这个 MCP 在用的，直接报出来让人处理。
    die(`${repo} 在 site-packages 里有 ${found.length} 个 dist-info，不代跑`, { candidates: found.map((x) => x.name) })
  }
  return found[0]
}

/**
 * 下载 codeload tarball，解 gzip，返回 tar 字节。
 *
 * **为什么用 Python 下载而不是 Node fetch**（实测，不是偏好）：
 * 同一个 URL `https://codeload.github.com/TLSRUF/re-audit/tar.gz/HEAD`（5.8 MB），
 * 本机 Python `urllib` 两次都成功；Node 的 `fetch`（undici）两次都撞
 * `DOMException [TimeoutError]: The operation was aborted due to timeout`，
 * 即便把预算抬到 300 秒、分成 1 MB 一块读也拿不到完整体。
 * 脚本本来就必须拿到目标 venv 的解释器（`--python`），而 venv 里必有 urllib，
 * 所以用它下载不引入任何新依赖，且走的是已被证明能通的那条路。
 *
 * Node 侧只负责解析 tar —— 那部分是纯字节操作，无网络。
 */
function fetchTarballViaPython(python, repo) {
  const url = `https://codeload.github.com/${repo}/tar.gz/HEAD`
  const tmpOut = join(tmpdir(), `dsh-inplace-${process.pid}-${Date.now()}.tar`)
  // 用 -c 传脚本：不经 shell，路径与 URL 不会被任何一层展开或改写。
  const prog = [
    'import io,sys,urllib.request,gzip',
    'url=sys.argv[1]; out=sys.argv[2]; limit=int(sys.argv[3])',
    'req=urllib.request.Request(url, headers={"User-Agent":"dsh-auto-update/inplace-git","Accept-Encoding":"identity"})',
    'raw=urllib.request.urlopen(req, timeout=300).read()',
    'if len(raw)>limit: sys.stderr.write("too-large %d\\n"%len(raw)); sys.exit(4)',
    'if raw[:2]!=b"\\x1f\\x8b": sys.stderr.write("not-gzip\\n"); sys.exit(3)',
    'data=gzip.decompress(raw)',
    'if len(data)>limit: sys.stderr.write("too-large-inflated %d\\n"%len(data)); sys.exit(4)',
    'f=open(out,"wb"); f.write(data); f.close()',
    'sys.stdout.write("ok %d %d\\n"%(len(raw),len(data)))',
  ].join('\n')
  let stdout
  try {
    stdout = execFileSync(python, ['-c', prog, url, tmpOut, String(MAX_TARBALL)], {
      encoding: 'utf8', timeout: 420000, windowsHide: true, maxBuffer: 1 << 20,
    })
  } catch (e) {
    const err = String(e?.stderr || e?.message || e).slice(0, 300)
    try { if (existsSync(tmpOut)) rmSync(tmpOut, { force: true }) } catch { /* 忽略 */ }
    die(`下载 ${url} 失败：${err}`)
  }
  try {
    const buf = readFileSync(tmpOut)
    return { buf, bytes: buf.length, via: 'python', stamp: String(stdout).trim() }
  } finally {
    try { rmSync(tmpOut, { force: true }) } catch { /* 忽略 */ }
  }
}

/** 极简 tar 解析：只取常规文件。够用即可 —— 不建软链、不处理稀疏/pax 扩展头之外的东西。 */
function readTar(buf) {
  const files = new Map()
  let off = 0
  let count = 0
  while (off + 512 <= buf.length) {
    const hdr = buf.subarray(off, off + 512)
    if (hdr.every((b) => b === 0)) break
    const str = (s, n) => hdr.subarray(s, s + n).toString('utf8').replace(/\0.*$/, '').trim()
    const name = str(0, 100)
    const sizeStr = str(124, 12)
    const typeFlag = hdr.subarray(156, 157).toString('latin1')
    const prefix = str(345, 155)
    const full = prefix ? `${prefix}/${name}` : name
    const size = parseInt(sizeStr, 8) || 0
    off += 512
    if (typeFlag === '0' || typeFlag === '\0' || typeFlag === '7') {
      if (typeFlag !== '7') {
        count++
        if (count > MAX_FILES) die(`归档文件数超过 ${MAX_FILES}`)
        files.set(full, buf.subarray(off, off + size))
      }
    }
    off += Math.ceil(size / 512) * 512
  }
  return files
}

/** 从 pyproject 里抽 [project.scripts] / [tool.poetry.scripts] / entry-points 的 name = "target"。 */
function parseEntryScripts(tomlText) {
  const out = {}
  let inside = false
  for (const raw of tomlText.split(/\r?\n/)) {
    const line = raw.trim()
    if (!line || line.startsWith('#')) continue
    if (line.startsWith('[')) {
      inside = /^\[(project\.scripts|tool\.poetry\.scripts|project\.entry-points[^\]]*)\]$/.test(line)
      continue
    }
    if (!inside) continue
    const m = line.match(/^([A-Za-z0-9._-]+)\s*=\s*["']([^"']+)["']$/)
    if (m) out[m[1]] = m[2]
  }
  return out
}

/** 解析本地 entry_points.txt（ini 形态）为 {section: {name: target}} 再拍平成 console_scripts。 */
function parseEntryPointsTxt(text) {
  const out = {}
  let section = null
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim()
    if (!line || line.startsWith('#') || line.startsWith(';')) continue
    const sec = line.match(/^\[([^\]]+)\]$/)
    if (sec) { section = sec[1]; continue }
    if (section !== 'console_scripts') continue
    const m = line.match(/^([A-Za-z0-9._-]+)\s*=\s*(.+)$/)
    if (m) out[m[1]] = m[2].trim()
  }
  return out
}

function sameMapping(a, b) {
  const ka = Object.keys(a).sort()
  const kb = Object.keys(b).sort()
  if (ka.length !== kb.length) return false
  for (let i = 0; i < ka.length; i++) if (ka[i] !== kb[i] || a[ka[i]] !== b[kb[i]]) return false
  return true
}

function sha256B64(data) {
  return createHash('sha256').update(data).digest('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** 读 RECORD 为有序数组，便于原地改写而不打乱格式。 */
function readRecord(path) {
  if (!existsSync(path)) return []
  return readFileSync(path, 'utf8').split(/\r?\n/).filter((l) => l.length > 0)
}

function recordPathOf(line) {
  const i = line.indexOf(',')
  return i < 0 ? line : line.slice(0, i)
}

/** 从 pyproject 的 [project] 里抽 dependencies（只用于报告变化，不做解析）。 */
function parseRequires(tomlText) {
  const out = []
  let inside = false
  for (const raw of tomlText.split(/\r?\n/)) {
    const line = raw.trim()
    if (line.startsWith('[')) { inside = line === '[project]'; continue }
    if (!inside) continue
    const m = line.match(/^dependencies\s*=\s*\[(.*)$/)
    if (m) {
      const inline = m[1]
      for (const q of inline.matchAll(/["']([^"']+)["']/g)) out.push(q[1])
      inside = false
    }
  }
  return out
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  const candidatesSp = sitePackageCandidates(args.python)
  const hit = findDistInfo(candidatesSp, args.repo)
  const sp = hit.sp
  const dist = hit.dist
  const distRel = relative(sp, dist.dir).split(sep).join('/')

  const before = dist.commit
  const fetched = fetchTarballViaPython(args.python, args.repo)
  const buf = fetched.buf
  const files = readTar(buf)
  if (!files.size) die('tarball 里没有常规文件')

  // GitHub tar.gz 有唯一顶层目录 `repo-HEAD` 或 `repo-<sha>`。
  const tops = new Set()
  for (const k of files.keys()) {
    const i = k.indexOf('/')
    if (i > 0) tops.add(k.slice(0, i))
  }
  if (tops.size !== 1) die(`tarball 顶层目录不唯一：${JSON.stringify([...tops])}`)
  const top = [...tops][0]

  const rel2buf = new Map()
  for (const [k, v] of files) {
    const i = k.indexOf('/')
    if (i < 0) continue
    rel2buf.set(k.slice(i + 1), v)
  }

  // ── 闸 1：entry 映射必须不变，否则需要新 launcher（会被占用），只能人工 ──
  const pyproject = rel2buf.get('pyproject.toml')
  if (!pyproject) die('上游没有 pyproject.toml，不是可识别的 Python 包')
  const upstreamScripts = parseEntryScripts(pyproject.toString('utf8'))
  const epPath = join(dist.dir, 'entry_points.txt')
  const localScripts = existsSync(epPath) ? parseEntryPointsTxt(readFileSync(epPath, 'utf8')) : {}
  if (!Object.keys(upstreamScripts).length) {
    die('上游 pyproject 里读不到 [project.scripts]；无法确认 entry 映射，不代跑')
  }
  if (!sameMapping(upstreamScripts, localScripts)) {
    die('上游 entry 映射与本地不同：需要新的 Scripts/*.exe，而该 exe 正被 DSH 占用', {
      upstream: upstreamScripts,
      local: localScripts,
      manual: `先停止 DSH，再执行："${args.python}" -m pip install --upgrade --force-reinstall --no-deps --no-cache-dir https://codeload.github.com/${args.repo}/tar.gz/HEAD`,
    })
  }

  // ── 闸 2：只动 site-packages 内、RECORD 列出或上游新增的 .py/.pyi 与包内资源 ──
  const recPath = join(dist.dir, 'RECORD')
  const recLines = readRecord(recPath)
  const pkgDirName = Object.keys(localScripts).length
    ? (localScripts[Object.keys(localScripts)[0]].split(':')[0] || '').split('.')[0]
    : ''
  const wantPrefix = pkgDirName ? `${pkgDirName}/` : ''

  const changed = []
  const added = []
  const unchanged = []
  const skipped = []

  const candidates = []
  for (const [rel, data] of rel2buf) {
    if (rel.startsWith('.github/') || rel.startsWith('tests/') || rel.startsWith('docs/')) { skipped.push(rel); continue }
    if (rel === 'pyproject.toml' || rel === 'README.md' || rel === 'LICENSE') { skipped.push(rel); continue }
    if (wantPrefix && !rel.startsWith(wantPrefix)) { skipped.push(rel); continue }
    candidates.push([rel, data])
  }
  if (!candidates.length) die(`上游没有落在 ${wantPrefix || '<包目录>'} 下的文件，不代跑`)

  for (const [rel, data] of candidates) {
    const dst = join(sp, ...rel.split('/'))
    if (!isAbsolute(dst) || !resolve(dst).toLowerCase().startsWith(resolve(sp).toLowerCase())) {
      die(`拒绝越界写入：${rel}`)
    }
    if (!existsSync(dst)) { added.push([rel, data, dst]); continue }
    let old = null
    try { old = readFileSync(dst) } catch (e) { die(`读不了现有文件 ${rel}：${String(e.message || e).slice(0, 200)}`) }
    if (old.equals(data)) unchanged.push(rel)
    else changed.push([rel, data, dst])
  }

  // ── 闸 3：dist-info 里的 requires 变化报出来（不做依赖解析，只为让人看见）──
  const upstreamReq = parseRequires(pyproject.toString('utf8'))
  const metaPath = join(dist.dir, 'METADATA')
  const localReq = existsSync(metaPath)
    ? readFileSync(metaPath, 'utf8').split(/\r?\n/).filter((l) => /^Requires-Dist:/i.test(l)).map((l) => l.replace(/^Requires-Dist:\s*/i, '').trim())
    : []
  const reqAdded = upstreamReq.filter((r) => !localReq.some((x) => x.split(/[<>=!~ ;\[]/)[0] === r.split(/[<>=!~ ;\[]/)[0]))
  const reqRemoved = localReq.filter((r) => !upstreamReq.some((x) => x.split(/[<>=!~ ;\[]/)[0] === r.split(/[<>=!~ ;\[]/)[0]))

  if (args.dryRun) {
    console.log(JSON.stringify({
      ok: true, dryRun: true, repo: args.repo, python: args.python, sitePackages: sp,
      distInfo: distRel, beforeCommit: before,
      entryMapping: 'same', changed: changed.map((x) => x[0]), added: added.map((x) => x[0]),
      unchangedCount: unchanged.length, skippedCount: skipped.length,
      requiresAdded: reqAdded, requiresRemoved: reqRemoved,
    }, null, 2))
    return
  }

  // ── 执行：tmp + rename 原子替换，每成功一个就记下来，失败时能报已改到哪 ──
  const done = []
  try {
    for (const [rel, data, dst] of [...changed, ...added]) {
      const tmp = `${dst}.inplace-new`
      // 新增文件可能落在上游新建的子目录里（re-audit 的 `re_audit/dash/` 就是这样：
      // 4 个新文件全部 ENOENT，而已改的 9 个已成功落盘）。目录必须先建。
      const parent = dirname(dst)
      if (!existsSync(parent)) mkdirSync(parent, { recursive: true })
      writeFileSync(tmp, data)
      renameSync(tmp, dst)   // 同目录 rename：原子（Windows 上 os.rename 覆盖同卷文件是原子的）
      done.push(rel)
    }
  } catch (e) {
    for (const rel of done) {
      // 尽力删掉临时残留，不回滚已替换的文件（回滚需要旧字节，反而更容易把包弄坏）
      const tmp = join(sp, ...rel.split('/')) + '.inplace-new'
      try { if (existsSync(tmp)) rmSync(tmp, { force: true }) } catch { /* 忽略 */ }
    }
    die(`替换到 ${done.length}/${changed.length + added.length} 个文件时失败：${String(e.message || e).slice(0, 300)}`, { replaced: done })
  }

  // ── 更新 RECORD：**对全部条目按磁盘实际内容重算** sha256 与 size ──────────
  //
  // 为什么不能只用内存里 changed/added 两个缓冲区：
  // 第一次运行替换了 9 个 .py 后，在回写 RECORD 之前因「新增文件的父目录不存在」
  // 而中止；RECORD 里那 9 条仍是旧哈希。第二次运行时这 9 个文件已与上游一致，
  // 于是被判进 `unchanged`，`changed` 为空 —— 若只按 changed/added 算，它们
  // **永远**不会拿到新哈希，`pip check` / 任何按 RECORD 校验的工具都会报不一致。
  // 从磁盘重算则天然幂等：跑几次都收敛到同一结果，也能自动修好上一次的半完成态。
  //
  // 边界：只重算「文件确实存在」的行。`../../Scripts/*.exe` 这类逃到 sys.prefix 的
  // 路径用 site-packages 拼接解析；解析不出来的行原样保留，不删不改。
  let recordRehashed = 0
  if (recLines.length) {
    const next = []
    // RECORD 自己的那一行不能带哈希：哈希要先由文件内容算出，再写进文件，是自指。
    // pip 的标准做法就是留空（`re_x-1.0.dist-info/RECORD,,`）。若这里照常重算，
    // 每跑一次都会得到「RECORD 哈希与实际不符」—— 唯一一条恒假的不一致。
    const recSelfRel = `${distRel}/RECORD`
    for (const line of recLines) {
      const rel = recordPathOf(line)
      if (!rel) { next.push(line); continue }
      if (rel === recSelfRel) { next.push(`${rel},,`); continue }
      // 相对 site-packages 解析（RECORD 的基准就是它，`../../Scripts/x.exe` 借此到 sys.prefix）
      const dst = resolve(sp, ...rel.split('/'))
      if (!existsSync(dst)) { next.push(line); continue }   // 缺文件的行保留原样，不抹掉
      let data
      try { data = readFileSync(dst) } catch { next.push(line); continue }
      const want = `sha256=${sha256B64(data)},${data.length}`
      const cur = line.slice(rel.length + 1)
      if (cur !== want) recordRehashed++
      next.push(`${rel},${want}`)
    }
    // 上游新增、RECORD 里原本没有的文件补进去（否则 pip 认为它们不属于这个包）
    const recorded = new Set(next.map((l) => recordPathOf(l)))
    for (const [rel, data] of added) {
      if (recorded.has(rel)) continue
      next.push(`${rel},sha256=${sha256B64(data)},${data.length}`)
    }
    writeFileSync(recPath, next.join('\n') + '\n')
  }

  // ── 更新 direct_url.json 的 commit_id（这是「已升到哪个 head」的唯一证据）──
  const duPath = join(dist.dir, 'direct_url.json')
  let afterCommit = before
  try {
    const du = JSON.parse(readFileSync(duPath, 'utf8'))
    const head = await headCommit(args.repo)
    if (head) {
      du.vcs_info = { ...(du.vcs_info || {}), commit_id: head }
      writeFileSync(duPath, JSON.stringify(du))
      afterCommit = head
    }
  } catch { /* 拿不到 head 就保留旧值，但下面的 committed 会报 false */ }

  console.log(JSON.stringify({
    ok: true, repo: args.repo, python: args.python, sitePackages: sp, distInfo: distRel,
    beforeCommit: before, afterCommit,
    commitRecorded: afterCommit !== before,
    changed, addedFiles: added.map((x) => x[0]), unchangedCount: unchanged.length,
    skippedCount: skipped.length,
    requiresAdded: reqAdded, requiresRemoved: reqRemoved,
    recordRehashed,
    note: '代码已换，但运行中的进程仍在用旧代码：必须重启 DSH 才会加载新版本',
  }, null, 2))
}

async function headCommit(repo) {
  try {
    const res = await fetch(`https://api.github.com/repos/${repo}/commits?per_page=1`, {
      headers: { 'User-Agent': UA, Accept: 'application/vnd.github+json' },
      signal: AbortSignal.timeout(60000),
    })
    if (!res.ok) return null
    const body = await res.json()
    return Array.isArray(body) && body[0]?.sha ? String(body[0].sha) : null
  } catch { return null }
}

main().catch((e) => die(`未捕获异常：${String(e?.message || e).slice(0, 400)}`))
