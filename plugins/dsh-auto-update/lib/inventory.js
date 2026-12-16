/**
 * 已安装面盘点：MCP / Skill / 插件三类，各自从「真实生效的位置」读，而不是只读面板缓存。
 *
 * 为什么不能把 dsh-overall-mcp 的 registry.json 当唯一来源：
 * 它的 lib/scanner.js 只扫 9 个宿主配置文件（Claude Desktop / Code / Cursor / Codex…），
 * DSH 原生的 MCP 行（cordis.patch.yml 里 name: '@deepseek-ai/dsh-mcp-client' 的 insert）
 * 一个都不在里面 —— context-mode / xerj / restack 就是这么整类消失的（25 / 28）。
 *
 * 实测结果（2026-12-09）：原生 4 条（xerj/restack/context-mode/drawio）+ 面板 25 条 = 29。
 */
import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

import { skillInvocationState, splitFrontmatter, readText } from './skillfront.js'

export const DSH_HOME = process.env.DSH_HOME || join(homedir(), '.dsh')
export const PROFILE = process.env.DSH_AUTO_UPDATE_PROFILE || 'desktop'
export const PROFILE_DIR = join(DSH_HOME, 'profiles', PROFILE)

const SEP = String.fromCharCode(92)

const read = (p) => { try { return readFileSync(p, 'utf8') } catch { return null } }
const readJson = (p) => { const t = read(p); if (!t) return null; try { return JSON.parse(t) } catch { return null } }

/** YAML 标量清洗：去引号、去行尾逗号/方括号残留。 */
export const scalar = (s) => String(s ?? '')
  .trim()
  .replace(/[,]\s*$/, '')
  .replace(/^['"]|['"]$/g, '')
  .trim()

function normalisePath(p) {
  let out = String(p || '').trim()
  if (!out) return out
  if (/^[A-Za-z]:\//.test(out)) out = out.replace(/\//g, SEP)
  return out
}

/**
 * 判断一个 profile 依赖 spec 是不是「浮动 URL 依赖」。
 *
 * 定义：http(s) 直链，且**路径部分**里找不到钉死的版本段。
 * 这类依赖没有可比的发布坐标，但每次 pnpm 解析都会重新 HEAD 那个直链 ——
 * 2026-12-09 实测：dsh-purge-community 指向 releases/latest/download/*.tgz，
 * GitHub release-assets 抖动时 pnpm 三次退避耗尽，整次 updateBundle 以
 * `fetch failed` 收场，而被升级的那个包根本没参与。审计必须点名它，
 * 否则「插件升级偶尔失败」永远查不到根因。
 *
 * 只看路径，不看 host：host 里出现 `1.2.3`（`https://1.2.3.4/x.tgz`）不是版本号。
 * 版本段允许被 `/`、`-`、`@` 引出（`/v1.7.25/`、`-1.0.0.`、`@2.0.0`），否则
 * `pkg-1.0.0.tgz` 会被误判成浮动（2026-12-09 门禁第一版就抓到了这个 bug）。
 */
export function isFloatingUrlSpec(spec) {
  const s = String(spec || '')
  if (!/^https?:\/\//i.test(s)) return false
  const path = s.replace(/^https?:\/\/[^/]+/i, '').replace(/[?#].*$/, '')
  if (/\/latest\//i.test(path)) return true
  return !/[/\-@]v?\d+\.\d+/.test(path)
}

/** 从一份 cordis.patch.yml 里抽 @deepseek-ai/dsh-mcp-client 行 —— 按块切，避免跨行串味。 */
export function mcpRowsFromPatch(text) {
  if (!text) return []
  const rows = []
  const blocks = text.split(/\n(?=\s*-\s+id:)/)
  for (const b of blocks) {
    if (!/@deepseek-ai\/dsh-mcp-client/.test(b)) continue
    const g = (re) => { const m = re.exec(b); return m ? scalar(m[1]) : null }
    const row = {
      id: g(/^\s*-\s+id:\s*(.+)$/m),
      serverName: g(/serverName:\s*(.+)$/m),
    }
    // disabled 决定这一行现在跑不跑。bundle 的 patch 里可以出厂就写 true
    // （整个 bundle 默认关），profile patch 的 override 也能写它（用户关过）。
    // 少读这一个字段，面板就会把「已停用」显示成「在跑」，而按钮还叫「停用」。
    const disabledRaw = g(/disabled:\s*(.+)$/m)
    row.disabled = disabledRaw === 'true' || disabledRaw === true
    const command = g(/command:\s*(.+)$/m)
    if (command) row.command = command
    // args 有两种写法：行内 [a, b]，或 YAML 列表（args: 换行后每行 "- xxx"）。
    const argsInline = g(/args:\s*\[(.*)\]\s*,?\s*$/m)
    if (argsInline) {
      row.args = argsInline.split(',').map(scalar).filter(Boolean)
    } else if (/^\s*args:\s*$/m.test(b)) {
      const after = b.split(/^\s*args:\s*$/m)[1] || ''
      const list = []
      for (const line of after.split(/\r?\n/)) {
        const m = /^\s*-\s+(.+?)\s*$/.exec(line)
        if (!m) { if (line.trim() && !/^\s*-\s/.test(line)) break; continue }
        list.push(scalar(m[1]))
      }
      if (list.length) row.args = list
    }
    const url = g(/(?:^|\s)url:\s*(.+)$/m)
    if (url) row.url = url
    if (row.serverName) rows.push(row)
  }
  return rows
}

function profilePackage() {
  return readJson(join(PROFILE_DIR, 'package.json')) || {}
}

function resolveBundleDir(spec) {
  const dep = profilePackage().dependencies?.[spec] || ''
  if (String(dep).startsWith('link:')) {
    const p = normalisePath(String(dep).slice(5))
    return existsSync(p) ? p : null
  }
  const p = join(PROFILE_DIR, 'node_modules', spec)
  return existsSync(p) ? p : null
}

export function readPackageVersion(dir) {
  const p = readJson(join(dir, 'package.json'))
  return p ? { name: p.name, version: p.version || null, private: p.private === true } : null
}

/**
 * 从 bundle 自己的 `locale/*.json` 里读 `meta.title` / `meta.description`。
 *
 * DSH 原生 MCP 的 patch 文件里只有 command/args，没有一句人话 —— 实测三个
 * （`@local/xerj-mcp`、`@local/re-stack-mcp`、`@local/context-mode-mcp`）的
 * `package.json.description` 全是 null。它们的说明写在 locale 里，那是宿主插件详情页
 * 读的同一份文件，所以这里是**唯一**不会和宿主说法冲突的来源。
 *
 * 中文优先（用户读中文），退英文；两处都没有返回 null —— 返回 `''` 会让面板
 * 显示一个空行，比没有更难看出「这条确实没有描述」。
 *
 * @param {string} dir - bundle 目录。
 * @returns {string | null}
 */
export function readBundleMetaDescription(dir) {
  for (const f of ['locale/zh-CN.json', 'locale/zh.json', 'locale/zh_cn.json', 'locale/en.json']) {
    const j = readJson(join(dir, f))
    const d = j?.meta?.description
    if (typeof d === 'string' && d.trim()) return d.trim()
  }
  return null
}

/**
 * 从 `package.json` 的 `description` 读一句人话。
 *
 * 这是 locale 之后的第一道退路：实测 26 个插件里 8 个没写 locale
 * （billion-context / dsh-mobile / dsh-overall-mcp 等），但**这 8 个的
 * package.json 都有 description**。不读它就等于把现成的说明丢掉。
 *
 * @param {string} dir - 包目录。
 * @returns {string | null}
 */
export function readPackageDescription(dir) {
  const p = readJson(join(dir, 'package.json'))
  const d = p?.description
  return typeof d === 'string' && d.trim() ? d.trim() : null
}

/** 目录名归一：小写、非字母数字压成一个连字符，用于「这个名字真的出现在命令行里吗」。 */
const dirKey = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')

/**
 * 从本机安装目录推一句描述 —— 只给**命令行里真的出现了那个目录名**的情况用。
 *
 * 背景：面板账本里 8 条 MCP 的 `about.text` 只是命令行回声（`source:'command'`），
 * 按设计被丢弃（把那串 java.exe 路径当描述显示就是假信息）。但它们**在本机有源码**：
 * `.../mcp-chrome-bridge/package.json` 就写着它是干什么的。
 *
 * 只看 locale 与 package.json：README 首行不做来源 —— 它常常是 `# Title`
 * 或一句项目自述，把它当「这个 MCP 服务是什么」会给出似是而非的一句话，比留空更糟。
 *
 * 三道闸，任何一道不过就返回 null（宁可没有描述，也不要一句猜的）：
 *
 *   1. **只在命令/参数里的路径**上找，不凭空猜位置；
 *   2. 从那个路径**至多上溯 4 层**（`dist/mcp/x.js` → `dist/mcp` → `dist` → 包根）；
 *   3. 找到的那一层不能是**通用目录**（`bin`/`libs`/`dist`/`tools`…）也不能是
 *      **家目录或其任一祖先** —— 否则 `~/.local/bin/foo.exe` 会一路上溯到家目录，
 *      把家目录的东西当成它的描述。
 *
 * 关于「目录名要出现在命令行里」：上溯得到的**祖先**本来就是路径的字符串前缀，
 * 所以这条对祖先恒真，它**不构成机制**（第一版误把它当闸 3，探测脚本当场揭穿：
 * 把这条去掉结果一模一样）。真正起作用的是「非通用层 + 非家目录」。
 *
 * 实测（2026-12-14）：chrome-mcp 命中 `Chrome Native-Messaging host (Node)`；
 * burp / pyghidra-mcp / chrome-devtools 都被拒 —— 它们只有 README，而 README 不算。
 *
 * @param {string | null} command - 启动命令。
 * @param {string[] | null} args - 参数列表。
 * @param {{ readDescription?: (dir: string) => string | null } | null} deps
 *   只为门禁注入探针用。**必须可注入**：本机 `C:\Users\20484` 恰好没有
 *   package.json，于是「家目录闸」在真文件系统上恒无差别 —— 2026-12-14 实测，
 *   把 `isHome` 整个删掉，11 条断言依然全绿（变异体 SURVIVED）。注入一个
 *   「任何目录都返回描述」的假读取器之后，闸门才真正可证伪：删掉 `isHome`
 *   会从家目录返回描述，断言立刻红。
 * @returns {{ text: string, from: string } | null}
 */
export function localToolDescription(command, args, deps = null) {
  const readDescription = deps?.readDescription
    || ((dir) => readBundleMetaDescription(dir) || readPackageDescription(dir))
  const parts = [command, ...(Array.isArray(args) ? args : [])].filter((x) => typeof x === 'string')
  const line = parts.join(' ')
  if (!line.trim()) return null
  // 家目录归一后是 `c-users-20484` 这种整路径键，而每次比较拿到的只是**一层**的
  // basename（`20484`）。第一版直接拿两者比 `!==`，永远不可能相等 —— 家目录闸
  // 实际上是死代码（2026-12-14 探测脚本抓到的）。改成比**整路径**，并额外拒绝
  // 「家目录的祖先」（`C:\Users`）：从 `~/.local/bin` 上溯时它必然经过这两层。
  const homeKey = dirKey(homedir())
  const lineKey = dirKey(line)
  const seen = new Set()
  // 这些层名说得清「在哪个子目录」，说不清「这个包是干什么的」。
  const GENERIC = new Set(['users', 'home', 'bin', 'lib', 'libs', 'dist', 'src', 'build', 'out',
    'appdata', 'local', 'roaming', 'programs', 'tools', 'node-modules', 'node-modules-bin',
    'resources', 'app', 'internal'])

  const candidates = []
  for (const tok of parts) {
    const s = tok.trim()
    // 只认绝对路径；裸命令名（`node`、`java`）没有可上溯的目录。
    if (!/^[A-Za-z]:[\\/]|^\//.test(s)) continue
    let dir = s
    if (existsSync(s) && statSync(s).isDirectory()) dir = s
    else dir = s.replace(/[\\/][^\\/]*$/, '')
    candidates.push(dir)
  }

  for (const start of candidates) {
    let dir = start
    for (let depth = 0; depth < 4 && dir; depth++) {
      if (seen.has(dir)) break
      seen.add(dir)
      const base = dir.replace(/[\\/]+$/, '').replace(/^.*[\\/]/, '')
      const key = dirKey(base)
      const dirNorm = dirKey(dir)
      const isHome = dirNorm === homeKey || homeKey.startsWith(dirNorm + '-')
      if (key && !isHome && !GENERIC.has(key) && lineKey.includes(key)) {
        const text = readDescription(dir)
        if (text) return { text, from: dir }
      }
      const up = dir.replace(/[\\/][^\\/]*$/, '')
      if (!up || up === dir) break
      dir = up
    }
  }
  return null
}

/**
 * 人工撰写的 MCP 描述表。
 *
 * 只收**本机确实在跑、且来源可查**的工具：MCP 的 `about.text` 被上游按设计丢弃后，
 * 剩下的唯二来源就是「从安装目录读包元数据」（`localToolDescription`）和这里。
 * 前者对这 7 条都不成立（它们只有 README，或者连包都不在本机），所以只能人写。
 *
 * 收录规则（很窄，别放宽）：
 *   - 名字必须出现在本工作区 AGENTS.md §0.2 的后端清单或 §3 的服务清单里，
 *     即「文档里有据可查」，不是凭印象写的；
 *   - 只写「这个工具让你做什么」，不写版本、不写端口、不写能力排名；
 *   - 端口/URL 会变，所以描述里不带端口号。
 *
 * 命中时 `aboutSource: 'curated'`，面板能把它和 `local-package` / `bundle-locale`
 * 区分开 —— 人工写的和机器读的不是一个可信等级。
 */
const CURATED_MCP_DESCRIPTIONS = {
  'jadx-mcp': '反编译 Android 的 dex / apk 成 Java 源码，并检索类、方法、字段与资源。',
  'chrome-devtools': '用 Chrome DevTools 协议驱动真实浏览器：导航、点击、截图、读控制台与网络请求。',
  burp: '通过 Burp Suite 的 MCP 扩展下发 HTTP 请求，看代理里的流量与扫描结果。',
  'pyghidra-mcp': '用 Ghidra 的无头分析能力反汇编与反编译二进制，检索函数、符号和交叉引用。',
  ghidra: '连本机 Ghidra 服务做反汇编、反编译与数据类型检索。',
  jeb: '用 JEB 反编译 Android 与 JVM 字节码，做 dalvik 层的方法级分析与解密。',
  'algorithm-aide': '查算法题解与相关实现参考。',
}

/**
 * 原生 MCP：profile 的每个 bundle 自带的 patch 里，name 是 mcp-client 的那些行。 */
export function collectNativeMcp() {
  const bundles = profilePackage().dsh?.profile?.bundles || []
  const rows = []
  for (const spec of bundles) {
    const dir = resolveBundleDir(spec)
    if (!dir) continue
    const pkg = readJson(join(dir, 'package.json'))
    const rel = pkg?.dsh?.bundle?.patch
    const patchFile = rel ? join(dir, String(rel).replace(/^\.\//, '')) : join(dir, 'cordis.patch.yml')
    for (const r of mcpRowsFromPatch(read(patchFile))) rows.push({ ...r, bundle: spec, bundleDir: dir, patchFile })
  }
  return rows
}

/**
 * 从 codex 的 `~/.codex/config.toml` 里抽 `[mcp_servers.X]` 段。
 *
 * 为什么需要它见 `collectPanelMcp()` 的注释：面板账本里 args 是空的，
 * 真实命令只存在于源配置。
 *
 * 按 `[mcp_servers.<name>]` 标题切块；`<name>.env` 这类子表不是服务器本身，跳过。
 * args 支持 TOML 的多行数组，元素单双引号都可能。
 *
 * @param {string} text - config.toml 内容。
 * @returns {Map<string, {command?:string, args?:string[], url?:string}>}
 */
export function codexMcpServers(text) {
  const out = new Map()
  if (!text) return out
  const parts = String(text).split(/^\[mcp_servers\.([\w.\-]+)\]\s*$/m)
  for (let i = 1; i < parts.length; i += 2) {
    const name = parts[i]
    if (name.endsWith('.env')) continue
    const body = (parts[i + 1] || '').split(/\n\[/)[0]
    const rec = {}
    const cmd = /^\s*command\s*=\s*['"]([^'"]+)['"]/m.exec(body)
    if (cmd) rec.command = cmd[1]
    const url = /^\s*url\s*=\s*['"]([^'"]+)['"]/m.exec(body)
    if (url) rec.url = url[1]
    const am = /^\s*args\s*=\s*\[([\s\S]*?)\]/m.exec(body)
    if (am) {
      const list = []
      const re = /['"]([^'"]*)['"]/g
      let m
      while ((m = re.exec(am[1])) !== null) list.push(m[1])
      if (list.length) rec.args = list
    }
    if (rec.command || rec.url) out.set(name, rec)
  }
  return out
}

/**
 * 从 `~/.claude.json` 里抽 `mcpServers`。
 *
 * @param {object|null} doc - 已解析的 claude.json。
 * @returns {Map<string, {command?:string, args?:string[], url?:string}>}
 */
export function claudeMcpServers(doc) {
  const out = new Map()
  const servers = doc?.mcpServers
  if (!servers || typeof servers !== 'object') return out
  for (const [name, v] of Object.entries(servers)) {
    if (!v || typeof v !== 'object') continue
    const rec = {}
    if (typeof v.command === 'string') rec.command = v.command
    if (typeof v.url === 'string') rec.url = v.url
    if (Array.isArray(v.args) && v.args.length) rec.args = v.args.map(String)
    if (rec.command || rec.url) out.set(name, rec)
  }
  return out
}

/**
 * 把所有源配置里的 MCP 命令合成一张表（同名以更完整的那份为准）。
 *
 * codex 与 claude 两份配置经常同时存在同一台机器上（本机就是），
 * 它们对同一个 MCP 的记录详略不同。合并规则只有一条：**args 更长的胜**。
 * 名称相同但 args 都空时保留先出现的，不做任何猜测。
 *
 * @returns {Map<string, {command?:string, args?:string[], url?:string, from:string}>}
 */
export function collectSourceMcp() {
  const merged = new Map()
  const add = (name, rec, from) => {
    const prev = merged.get(name)
    const richer = !prev || (rec.args?.length || 0) > (prev.args?.length || 0)
    if (richer) merged.set(name, { ...rec, from })
  }
  for (const [n, r] of codexMcpServers(read(join(homedir(), '.codex', 'config.toml')))) {
    add(n, r, 'codex:config.toml')
  }
  for (const [n, r] of claudeMcpServers(readJson(join(homedir(), '.claude.json')))) {
    add(n, r, 'claude:.claude.json')
  }
  return merged
}

/**
 * 面板自己的账本：它看得见的那 25 个（source=claude-code / codex-cli / manual）。
 *
 * **账本里的 args 是空的，必须回源配置补。** 2026-12-11 实测：
 * `blitzstrike` 记的是 `{command:"cmd", args:[]}`，真实命令是
 * `cmd /c node .../npm/node_modules/blitzstrike/dist/index.js serve --mcp`；
 * 连 `registry.json.bak-args-20261204-013223` 里也是空数组，
 * 所以不是「某次写入丢了」，而是扫描器从一开始就没把 args 落进账本。
 *
 * 后果不是显示不全，而是**整条上游判定链断掉**：`cmd` 是 INTERPRETERS 成员，
 * probeLocal 只会判成「解释器跑本地脚本」，于是这 8 条永远 local-only、永远查不到更新。
 * 而不补 args 也推不出 blitzstrike 的 npm 坐标（它在 npm 全局包里）。
 *
 * 账本自己记了 `source`（codex-cli / claude-code），正好指路。补上的行带
 * `recoveredFrom`，让面板能说清楚「这条命令是怎么来的」，而不是假装账本本来就是对的。
 */
export function collectPanelMcp() {
  const doc = readJson(join(DSH_HOME, 'overall-mcp', 'registry.json'))
  const src = collectSourceMcp()
  return (doc?.servers || []).map((s) => {
    const row = {
      name: s.name, source: s.source, transport: s.transport,
      command: s.command, args: s.args, url: s.url,
      enabled: s.enabled !== false, updateCheck: s.updateCheck || null,
      // `about.text` 是面板自己写的「这个服务是干什么的」。但它的**可靠度分三档**
      // （实测 26 条：server 12 / command 8 / tools 6），混为一谈会把命令行回显当描述：
      //   - `source:'server'`  → MCP 服务自己通过协议报的说明，是真描述，采信。
      //   - `source:'tools'`   → 面板拼的「工具：a、b 等 N 个」，是工具清单不是目的，
      //                          仍然收（比没有强），但要标明来源，面板才知道别当描述排版。
      //   - `source:'command'` → **只是命令行回声**（`cmd`、`http://127.0.0.1:8080/mcp`、
      //                          一长串 java.exe 路径）。当描述显示就是假信息，丢弃。
      ...(s?.about?.source === 'server'
        ? { description: String(s.about.text), aboutSource: 'server' }
        : s?.about?.source === 'tools'
          ? { description: String(s.about.text), aboutSource: 'tools' }
          : { aboutSource: s?.about?.source || null }),
      toolCount: Number.isFinite(s?.about?.toolCount) ? s.about.toolCount : null,
    }
    const hasArgs = Array.isArray(row.args) && row.args.length > 0
    if (!hasArgs && !row.url) {
      const live = src.get(s.name)
      if (live) {
        if (live.command) row.command = live.command
        if (live.args) row.args = live.args.slice()
        if (live.url && !row.url) row.url = live.url
        row.recoveredFrom = live.from
      }
    }
    return row
  })
}

/** 合并：原生行优先（它才是真正在跑的），面板行补上「看得见但不是 DSH 原生」的。 */
export function mergeMcp(nativeRows, panelRows) {
  const out = []
  const seen = new Set()
  // 原生行来自 bundle 的 cordis.patch.yml，那里只有 command/args，没有一句人话描述。
  // 但**同一个服务**往往在面板账本里也有一条，而那条带 `about.text`。
  // 按名对齐把描述借过来：不借的话，跑得最实的那几条（xerj/restack/context-mode）
  // 在面板上就永远没有说明 —— 恰恰是用户最该知道它们干什么的几条。
  const panelByName = new Map()
  for (const p of panelRows || []) {
    if (p?.name) panelByName.set(p.name, p)
    if (p?.serverName) panelByName.set(p.serverName, p)
  }
  for (const r of nativeRows) {
    if (seen.has(r.serverName)) continue
    seen.add(r.serverName)
    // 原生行的描述只能从 bundle 自己的 locale 读（见 readBundleMetaDescription 的注释）。
    const p = panelByName.get(r.serverName)
    const nativeDesc = r.bundleDir ? readBundleMetaDescription(r.bundleDir) : null
    out.push({
      name: r.serverName, kind: 'mcp', managed: 'dsh-native',
      // loader entry id（`mcp-xerj` 这类）。宿主的 pluginManager.setPluginEnabled
      // 只认 entryId，不认显示名；丢了它，面板上的「关闭」就只是一个永远失败的按钮。
      entryId: r.id || null,
      source: `bundle:${r.bundle}`, transport: r.url ? 'http' : 'stdio',
      command: r.command || null, args: r.args || [], url: r.url || null,
      enabled: r.disabled !== true, patchFile: r.patchFile, bundleDir: r.bundleDir,
      description: nativeDesc || p?.description || null,
      aboutSource: nativeDesc ? 'bundle-locale' : (p?.aboutSource || null),
      toolCount: Number.isFinite(p?.toolCount) ? p.toolCount : null,
    })
  }
  for (const r of panelRows) {
    if (seen.has(r.name)) continue
    seen.add(r.name)
    out.push({
      name: r.name, kind: 'mcp', managed: 'panel', source: r.source || 'manual',
      transport: r.transport || 'stdio', command: r.command || null,
      args: r.args || [], url: r.url || null, enabled: r.enabled !== false, entryId: null,
      panelUpdateCheck: r.updateCheck || null,
      // 面板账本里那 8 条 MCP 的 about.text 只是命令行回声（上游已按设计丢弃），
      // 但它们在本机有源码。从 command/args 里的路径向上找 locale/package.json ——
      // 只在目录名真出现在命令行里时才采信（见 localToolDescription 的三道闸）。
      ...(() => {
        if (r.description) return { description: r.description, aboutSource: r.aboutSource || null }
        const local = localToolDescription(r.command, r.args)
        if (local) {
          return { description: local.text, aboutSource: 'local-package', descriptionFrom: local.from }
        }
        // 人工表是最后一档：托底顺序是「Host 给的 → 本机包元数据 → 人工表」。
        const curated = CURATED_MCP_DESCRIPTIONS[r.name]
        return curated
          ? { description: curated, aboutSource: 'curated' }
          : { description: null, aboutSource: r.aboutSource || null }
      })(),
      toolCount: Number.isFinite(r.toolCount) ? r.toolCount : null,
    })
  }
  return out
}

const skillRoots = () => [
  join(homedir(), '.claude', 'skills'),
  join(homedir(), '.workbuddy', 'skills'),
  join(DSH_HOME, 'skills'),
  join(PROFILE_DIR, 'skills'),
]

/**
 * 所有 skill 扫描根。
 *
 * 导出是因为「卸载 skill」需要一个真实目录去改名，而它必须和 `collectSkills`
 * 扫的是**同一批根** —— 各写一份迟早会出现「面板列出来了但改不到」的偏差。
 * @returns {string[]} 绝对路径列表（可能含不存在的）。
 */
export const skillRootsOf = () => skillRoots()

/**
 * Skill：扫所有真实根，读 SKILL.md frontmatter 与 sidecar 元数据；有版本才谈得上「更新」。
 *
 * @param {string[] | null} [rootsOverride] 只给门禁/测试用的注入点：传了就扫这一批根，
 *   不传就扫 `skillRoots()`。加这个参数是因为判据里必须能构造**容器目录**
 *   （里面放着别的 skill、自己没有 SKILL.md）来验证它被跳过 —— 拿真实
 *   `~/.claude/skills/` 做断言会把「机器上恰好有什么」变成判据的前提。
 */
export function collectSkills(rootsOverride = null) {
  const out = []
  const roots = Array.isArray(rootsOverride) ? rootsOverride : skillRoots()
  for (const root of roots) {
    if (!existsSync(root)) continue
    let names = []
    try {
      names = readdirSync(root, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name)
    } catch { continue }
    for (const name of names) {
      const dir = join(root, name)
      // **没有 SKILL.md 的目录不是 skill，直接跳过。**
      //
      // 宿主的 `discoverRoot` 对目录条目把 locator 写死成
      // `join(entry.path, 'SKILL.md')`：文件不存在 → 那一条根本不注册。
      // 而 `.claude/skills/` 下真实存在 `.system` / `custom` / `market` 这种
      // **把别的 skill 装在里面**的容器目录（实测 2026-12-12）—— 以前这里
      // 读不到 SKILL.md 就当空内容继续往下走，于是把它们也当成 skill 收进清单：
      // 面板上多出 3 行宿主根本不认识的记录（`invocationState=no-frontmatter`，
      // 角标写「无 frontmatter」），而对着它点「关闭」/「卸载」必然失败。
      // 判据取宿主的：文件在不在，而不是内容能不能解析。
      const skillMdPath = join(dir, 'SKILL.md')
      if (!existsSync(skillMdPath)) continue
      let meta = null
      for (const f of ['_skillhub_meta.json', '_meta.json', '_skill_meta.json', '.skill-meta.json']) {
        const m = readJson(join(dir, f))
        if (m) { meta = { file: f, ...m }; break }
      }
      const md = read(skillMdPath) || ''
      const front = {}
      const fm = splitFrontmatter(md)
      if (fm.ok) {
        // 单行标量：name / version / source / repository 这些短值。
        for (const line of fm.head.split(/\r?\n/)) {
          const kv = /^([A-Za-z0-9_-]+):\s*(.+)$/.exec(line)
          if (kv) front[kv[1]] = scalar(kv[2])
        }
      }
      // **description 必须走 readText，不能走上面那条逐行正则。**
      //
      // 2026-12-14 实测 560 个 skill：12 个用块标量（`>` / `>-`）、12 个用缩进续行，
      // 逐行正则会读成字面量 `">"`（`binary-analysis`）或只读第一行
      // （`reverse-engineering-fusion` 只得到 "逆向工程融合技能 -"）。
      // 分类器与面板都靠这段文本，读错就等于这条 skill 没有描述。
      const description = fm.ok ? readText(fm.head, 'description') : null
      let mtime = null
      try { mtime = statSync(dir).mtimeMs } catch {}
      // **SKILL.md 自己的 mtime 才是可信锚点，目录 mtime 不是。**
      //
      // 目录 mtime 会被**任何一次子项写入**改掉 —— 本插件自己写
      // `_skillhub_meta.json` / 宿主写 `.skill-meta.json`、市场更新 sidecar，
      // 全都会把目录 mtime 推到「现在」。于是 judge 拿它当「本地安装时间」，
      // 与上游 commit 日期一比永远是「本地更新」→ 反而更判不出来。
      //
      // 实测 2026-12-12：54 条 skill 报 unknown「分不清上游更新还是本地手改」，
      // 而它们的 SKILL.md 全都在磁盘上、mtime 都读得出来（agent-browser
      // 2026-07-15、android-emulator-qa 2026-11-23 …），却因为没有这个字段
      // 一个都没用上。正文比对只能给「像不像」，mtime 与 commit 日期的先后
      // 才能回答「谁更新」。
      let mdMtime = null
      try { mdMtime = statSync(join(dir, 'SKILL.md')).mtimeMs } catch {}
      // skill 的「开关」是 SKILL.md frontmatter 的 `disable-model-invocation`
      // （宿主 `parseInvocationPolicy()` 只认它）。这里必须**读出来**：
      // 不读的话，一条已关闭的 skill 在审计行上与启用的一模一样，
      // 面板就无从显示「启用」按钮，用户只能靠记忆判断。
      // 解析失败不该让整条 skill 从清单里消失 —— 所以 state 单独一档。
      const invocationState = (() => {
        const st = skillInvocationState(md)
        return { state: st.state, reason: st.reason }
      })()
      out.push({
        name: meta?.slug || front.name || name, kind: 'skill', root, dir,
        // `enabled` 与 mcp/plugin 行同名同义：关闭 = 不再出现在模型的技能目录里。
        enabled: invocationState.state !== 'disabled',
        invocationState,
        // 描述是「这个 skill 是做什么的」的唯一直接陈述，面板与分类器都要它。
        // 可能为 null（8 个 skill 本来就没写 description），那是事实而不是缺陷。
        description: description || null,
        // slug 单独留一份：它是 SkillHub/ClawHub 的唯一键，而 name 可能来自 frontmatter 标题。
        slug: meta?.slug || null,
        // ⚠ slug 在 SkillHub 上**不是唯一键**（同一个 slug 可以被多个 namespace 各发一份）。
        // 旧 sidecar 一律没有 namespace 字段（实测 19/19），所以常见值是 null ——
        // 此时 update.js 只能拿裸 slug 查，而裸 slug 由服务端挑一个返回。
        // 只有在 dsh-auto-update 自己装过一次之后，这个字段才会被写上。
        namespace: meta?.namespace || null,
        metaFile: meta?.file || null,
        version: meta?.version || front.version || null,
        source: meta?.source || front.source || null,
        repo: front.repository || meta?.repo || meta?.repository || null,
        installedAt: meta?.installedAt || null, mtime, mdMtime,
      })
    }
  }
  const byName = new Map()
  for (const s of out) {
    const cur = byName.get(s.name)
    if (!cur || (!cur.version && s.version)) byName.set(s.name, s)
  }
  return [...byName.values()]
}

/** 插件：profile 的 dependencies（link: / github: / npm 范围）+ bundles 成员关系。 */
export function collectPlugins() {
  const pkg = profilePackage()
  const bundles = new Set(pkg.dsh?.profile?.bundles || [])
  const locked = lockfilePinned()
  const out = []
  for (const [spec, dep] of Object.entries(pkg.dependencies || {})) {
    const spec5 = String(dep)
    let dir = null
    if (spec5.startsWith('link:')) {
      const p = normalisePath(spec5.slice(5))
      dir = existsSync(p) ? p : null
    } else {
      const p = join(PROFILE_DIR, 'node_modules', spec)
      dir = existsSync(p) ? p : null
    }
    const own = dir ? readPackageVersion(dir) : null
    out.push({
      name: spec, kind: 'plugin', spec, dep: spec5, dir,
      // 描述：locale 优先（宿主详情页读的同一份），退 package.json。
      // 实测 26 个插件里 18 个有 locale、其余 8 个虽无 locale 但都有
      // package.json.description —— 不读它，面板上 26 行全部显示「无描述」。
      description: dir ? (readBundleMetaDescription(dir) || readPackageDescription(dir)) : null,
      version: own?.version || null,
      // lockfile 里这个包实际被解析到了什么（gitHosted 依赖的唯一 commit 指纹）。
      lockedVersion: locked[spec] || null,
      lockedCommit: commitFromLocked(locked[spec]),
      gitSpec: /^(github:|git\+|https?:.*\.git)/.test(spec5) ? spec5 : null,
      npmSpec: !/^(github:|git\+|https?:|link:|file:)/.test(spec5) ? spec : null,
      bundled: bundles.has(spec),
      // 浮动 URL 依赖：判定逻辑只写一份（isFloatingUrlSpec），避免执行处与审计处
      // 各写一份正则后渐渐分叉 —— 2026-12-09 就因为两处各写一份而各错一处。
      floatingUrl: isFloatingUrlSpec(spec5) ? spec5 : null,
    })
  }
  return out
}

export function inventory() {
  const native = collectNativeMcp()
  const panel = collectPanelMcp()
  const mcp = mergeMcp(native, panel)
  const skills = collectSkills()
  const plugins = collectPlugins()
  return {
    at: new Date().toISOString(), profile: PROFILE, profileDir: PROFILE_DIR,
    counts: { mcp: mcp.length, nativeMcp: native.length, panelMcp: panel.length, skills: skills.length, plugins: plugins.length },
    mcp, skills, plugins,
  }
}

/**
 * 从 profile 的 pnpm-lock.yaml 里读**实际解析到什么**，按包名索引。
 *
 * 为什么必须读它：`github:owner/repo#main` 这类依赖，package.json 里只写「main」，
 * node_modules 里的 package.json 也不会记 commit —— 只有 lockfile 的
 * `version: https://codeload.github.com/.../tar.gz/<sha>` 那一行是唯一指纹。
 * 2026-12-09 之前的实现没读它，于是 dsh-overall-mcp 明明 lockfile 里已经钉在
 * 3d225f333049ca41（与上游 main 同一个 commit），却被判成 unknown，还附了一句
 * 「该 profile 没有 lockfile」—— 而那个 profile 的 lockfile 就在那里。
 *
 * 只认 lockfile v9 的 importer 段：`  .:` 下面每行 6 空格缩进的 `<name>:`，
 * 其 `version:` 子行即解析结果。不引 YAML 库：这个插件没有依赖，也不应该有。
 */
export function lockfilePinned() {
  const text = read(join(PROFILE_DIR, 'pnpm-lock.yaml'))
  const out = {}
  if (!text) return out
  // 只扫 importers 段（到 packages: 为止），避免把 packages 里同名条目串进来。
  const start = text.indexOf('\nimporters:')
  if (start < 0) return out
  const endIdx = text.indexOf('\npackages:', start)
  const section = text.slice(start, endIdx > 0 ? endIdx : undefined)
  const lines = section.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const m = /^ {6}([^\s:][^:]*):\s*$/.exec(lines[i])
    if (!m) continue
    const name = scalar(m[1])
    let version = null
    for (let j = i + 1; j < lines.length; j++) {
      if (!/^ {8,}/.test(lines[j])) break
      const v = /^ {8}version:\s*(.+)$/.exec(lines[j])
      if (v) { version = scalar(v[1]); break }
    }
    if (name && version) out[name] = version
  }
  return out
}

/** 从 lockfile 的解析串里抽 40 位 git commit（gitHosted 依赖的唯一指纹）。 */
export function commitFromLocked(version) {
  const m = /[0-9a-f]{40}/i.exec(String(version || ''))
  return m ? m[0] : null
}
