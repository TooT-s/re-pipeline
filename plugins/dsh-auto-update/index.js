/**
 * dsh-auto-update —— DSH 全局 MCP / Skill / 插件的「检查 + 按需更新」能力。
 *
 * 为什么需要它（本机实测，2026-12-09）：
 *   - 面板的「检查 MCP 更新」只认 npx/uvx 钉死版本（dsh-overall-mcp/lib/updates.js:39-100），
 *     实测 25/25 条 detectable:false —— 点了等于没点。
 *   - 面板的扫描器只看宿主的 9 个配置文件（lib/scanner.js:19-40），DSH 自己的
 *     cordis.patch.yml 一行都看不见，所以 context-mode / xerj / restack 整类不在面板里。
 *   - 市场「搜不到」的真相（2026-12-09 实测，两次才看清）：
 *     ① SkillHub 的搜索参数名是 **`keyword`，不是 `q`**。用 `q` 时服务端静默忽略该参数，
 *        直接回全库（total=259448，连 `q=zzz-no-such-skill-99999` 也回同一批 259448 条）；
 *        用 `keyword` 才是真过滤（`pdf`→6272、`wireshark`→21、伪造串→0）。
 *        `limit` 两种写法都无效，服务端恒回 20 条。
 *     ② ClawHub 的 `?q=` 根本不参与过滤 —— 三个不同查询返回同一批 25 条，
 *        它实质是「按活跃度分页列表」。所以 clawhubSearch 带 `filtered:false`。
 *     所以要「在市场里搜」只有 SkillHub 能用，且必须用 keyword。
 *     （教训：`q=` 返回 200 + 20 条结果，**看起来**搜索是通的；只有拿一个
 *      不存在的关键词做阴性对照，才会发现它根本没过滤。这与 AGENTS.md §0.4
 *      纪律 1 是同型错误 —— 我第一次就是这么误判的，注释里留档。）
 *     即便如此，用本地 276 个 skill 目录名去搜，精确命中仅 1/24：本地 skill 多数
 *     来自 GitHub 仓库与手工放入，本来就不在市场目录里。要升级它们走 GitHub 路线。
 *
 * 分工：
 *   - auto_update_audit  = 盘点（native + panel + skills + plugins）→ 逐条 current/outdated/local-only/unknown
 *   - auto_update_apply  = 只对「包管理器形态」动手，默认 dry-run，每条落收据
 *   - auto_update_report = 不联网读上次结果与收据（新会话先看这个，省 GitHub 配额）
 *   - 定时审计（默认 6h，首次 90s 后）把结果写 $DSH_HOME/auto-update/last-audit.json
 *
 * 三条不妥协的纪律：
 *   1. 没有上游就报 local-only，绝不把「查不到」写成「有更新」。
 *   2. GitHub 匿名限额 60/h/IP —— 上游结果缓存 6h，单次审计有调用预算。
 *   3. dsh plugin add / link: 目录 / 二进制升级一律 auto:never，只给命令不代跑。
 */
import { audit as runAudit, appendReceipt, loadLastAudit, saveLastAudit, loadCache, saveCache, isAutoShaped, ROW_TIMEOUT_MS, RECEIPT_PATH, CACHE_PATH, DATA_ROOT } from './lib/update.js'
import { inventory, DSH_HOME, PROFILE, PROFILE_DIR, isFloatingUrlSpec, skillRootsOf } from './lib/inventory.js'
import { probeLocal, uvToolVersionByName, recordManualSource } from './lib/probe.js'
import { isKnownBad, markBadVersion, loadBadVersions, BAD_VERSIONS_PATH } from './lib/badversions.js'
import { installSkillFromHub, skillhubSearch, clawhubSearch } from './lib/skillhub.js'
import { makeBridgeRoutes, registerBridge, BRIDGE_PATH } from './lib/bridge.js'
import { readAutoUpdateConfig, writeAutoUpdateConfig } from './lib/config.js'
import { createActions } from './lib/actions.js'
import { createAuditJob } from './lib/audit-job.js'
import { resolveSkillSource, readSkillSidecars, findGithubToken, normalizeSkillBody, fetchCandidateBodyDetailed } from './lib/skill-source.js'
import { readFileSync, writeFileSync, mkdirSync, renameSync, existsSync, copyFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { homedir } from 'node:os'
import { exec, execSync } from 'node:child_process'
import { AsyncResource } from 'node:async_hooks'
import { createHash } from 'node:crypto'

export const name = 'dsh-auto-update'
export const inject = ['tools']

const DEFAULT_CONFIG = {
  enabled: true,
  intervalMinutes: 360,
  firstDelaySeconds: 90,
  githubBudgetPerRun: 20,
  // 来源反查（skills.sh / 市场清单 / workbuddy 缓存）不是 GitHub，限额宽得多。
  // 原来这个数字写死在 lib/update.js 的 `maxSourceLookups = 40`，配置里根本没有
  // 对应字段 —— 于是 286 个 skill 里只有 40 个能查来源，剩下 225 条被记成
  // 「本轮来源反查已达上限（没查，不是查不到）」。用户看到的「市场里搜不到」
  // 有一大半其实是这个预算，不是市场真的没有。
  sourceLookupBudgetPerRun: 400,
  // 并发路数。串行实测 7.1 秒/行 → 342 行要 40 分钟，这是「点了立即检查
  // 很久没反应」的主要来源（进度条只解决可见性，不解决时长）。
  // 8 路把全量压到 5-6 分钟；上限 16 是因为再高就会把 skills.sh 与 GitHub
  // 一起打出限流，反而更慢。
  concurrency: 8,
  cacheTtlMinutes: 360,
  // 整轮审计结果的复用窗口（分钟）：这段时间内再点「检查」直接返回上一份结果，
  // 不再重跑 339 条网络查询。
  //
  // 与 `cacheTtlMinutes` 是**两层不同的缓存**，不要合并：
  //   * `cacheTtlMinutes`（360 分钟）挡的是**单条上游**的重复 HTTP 请求；
  //   * 这个挡的是**整轮审计**——即使每条都命中上游缓存，把 339 条重新走一遍
  //     本身也要几秒到几十秒，而且每次都要重新读盘、重算 tally。
  // 默认 10 分钟：足够让「连点两次检查」立刻返回，又不会让一次真实变化等太久。
  // 设 0 关闭复用（每次都真跑）。点「立即检查」（force）永远穿透这一层。
  reuseResultMinutes: 10,
  autoApply: false,
  autoApplyMax: 3,
  autoApplyAllow: [],
  // 无人值守的自动升级只碰这几类。默认只有 skill：
  //   skill 是纯文件，覆盖后下一次会话生效，旧目录留 .bak-autoupdate；
  //   mcp / plugin 是 npm 全局包，宿主正开着它，静默替换后下次启动可能落到半安装。
  // 打开它们等于把「更新」变成「可能更新成砖」，所以必须显式写进配置。
  autoApplyKinds: ['skill'],
  noteOnly: true,
  // 覆盖安装 skill 会吃掉本地对 SKILL.md 的手改，默认关；打开后仍备份 + 失败回滚。
  allowSkillOverwrite: false,
}

/**
 * 取宿主的 PluginManager 服务。必须用 ctx.get 惰性读：本插件只 inject 'tools'，
 * 直接写 ctx.pluginManager 在没加载 plugin-manager 的 profile 上会取到 undefined，
 * 甚至抛「service not declared」。取不到就让 doApply 报明确错误，而不是静默降级。
 */
const pluginManagerOf = (ctx) => {
  // ctx 为 null 是合法输入（门禁、纯 CLI、以及 doAudit 的「不校正 enabled」路径）。
  // 不写这一行也能跑（下面的 try 会吃掉 TypeError），但那样读代码的人会以为
  // 只有异常才会走到 null，而这其实是设计中的一种正常状态。
  if (!ctx) return null
  try {
    return (typeof ctx.get === 'function' ? ctx.get('pluginManager') : null) ?? ctx.pluginManager ?? null
  } catch { return null }
}

/**
 * 判断一段错误文本是不是**瞬时网络**失败（重试有意义），而不是安装本身坏了。
 * 2026-12-09 实测证据：同一批里 cost-meter / mnemon 第一次 `fetch failed`，
 * 30 秒后原样重跑全成功 —— 那不是包的问题，是 pnpm 在解析 profile 里那条浮动
 * URL 依赖时撞上 GitHub release-assets 抖动。
 */
const transientNetwork = (msg) => /ECONNRESET|ETIMEDOUT|EAI_AGAIN|ECONNREFUSED|EPIPE|socket hang up|fetch failed|network timeout/i.test(String(msg || ''))

/**
 * 取宿主的网页搜索服务，包成 `(request) => Promise<{sources}>` 的形状交给来源反查。
 *
 * 用途（用户 2026-12-11 原话）：**找不到 skill 来源就用浏览器搜**。28 条卡在
 * `unknown` 的共同点就是 skills.sh 没收录 + GitHub code search 限流；网页搜索是
 * 唯一不受那个限流影响的通道。
 *
 * 为什么用 `ctx.get('web')` 而不是 `ctx.inject(['web'])`：本插件的 inject 列表只有
 * `['tools']`，把 `web` 加进去会让**没有 web 服务的部署上整个插件加载失败**；
 * 而这条能力本质上是可选的 —— 取不到就返回 null，第 2.7 档静默跳过，
 * 与「这台机器没装搜索 provider」走同一条诚实降级路径（
 * `lib/web-source.js` 会把它报成 `unreachable`，而不是「没搜到」）。
 *
 * 12 秒硬超时：面板是交互式的，一次搜索卡住 342 条审计比搜不到更糟。
 */
const webSearchOf = (ctx) => {
  if (!ctx) return null
  let svc = null
  try {
    svc = (typeof ctx.get === 'function' ? ctx.get('web') : null) ?? ctx.web ?? null
  } catch { return null }
  if (!svc || typeof svc.search !== 'function') return null
  return async (query, { maxResults, signal } = {}) => {
    // 适配层：`lib/web-source.js` 的注入契约是 `(query, { maxResults, signal })`，
    // 而宿主 `ctx.web.search` 是 `(WebSearchRequest, signal)`。两边的签名必须在
    // 这里对齐 —— 2026-12-12 我一度把宿主形状直接传进去：`query` 变成一个对象、
    // `maxResults` 永远丢失，链路会静默失败在搜索 provider 里（不报错、不返回）。
    return await svc.search(
      { query: String(query || ''), maxResults: Number(maxResults) || undefined },
      signal,
    )
  }
}

/**
 * 装完之后的**实测验证** —— 这一步是 2026-12-09 用真事故换来的。
 *
 * 事故：`npm i -g rust-anything@latest` 返回 ok:true（exit 0、"changed 1 package"），
 * 但 5.2.0 把二进制改成 optionalDependencies 分发，而 `rust-anything-win32-x64`
 * 这个平台包**根本没发布**（npm 404）。于是「升级成功」的代价是：旧 exe 被删掉、
 * 新 exe 不存在、MCP server 直接起不来。exit code 与 npm 的措辞都不是判据。
 *
 * 所以：命令成功 ≠ 装好了。升级后必须回到本地实体上，用与审计同一条探针
 * 重新读一遍版本，并与期望值比对。读不到 / 读到旧版本 / 读到非期望版本，
 * 都判 `installed:false`，并把 expected/actual 原样给出。
 *
 * 对 npm 全局包还要额外查「声明的 optionalDependencies 是否真的落地」——
 * 这正是 rust-anything 5.2.0 的形态：package.json 在、launcher 在、exe 没有。
 */
const semverEq = (a, b) => String(a).replace(/^v/, '') === String(b).replace(/^v/, '')

/** npm 全局根（Windows: %APPDATA%\npm；POSIX: 常见 prefix）。只用于读 package.json，不调 npm。 */
const NPM_GLOBAL_ROOT = process.env.npm_prefix
  || (process.platform === 'win32'
    ? join(process.env.APPDATA || join(homedir(), 'AppData', 'Roaming'), 'npm')
    : join(homedir(), '.npm-global'))

/**
 * 直接从 npm 全局根按包名读 package.json —— **不经过 probeLocal**。
 *
 * 为什么必须另开一条路：probeLocal 的第 3 分支先 `existsSync(entry.command)`，
 * 二元制不存在时它返回 `local:null` 且 `via:'none'`。而 rust-anything 事故的形态恰恰是
 * 「package.json 已经是 5.2.0，exe 没了」—— 用 probeLocal 只能得到「读不到」，
 * 分不清是「包装上了但平台二进制缺失」还是「压根没装」。包目录才是那条分界线。
 */
function npmGlobalPkg(name) {
  return npmPkgUnder(join(NPM_GLOBAL_ROOT, 'node_modules'), name)
}

/**
 * 在给定的 node_modules 根下按包名读 package.json。
 * 根是参数而不是常量 —— 插件装在 profile 里，MCP 装在 npm 全局根里，
 * 用同一个根会把另一类永远读成「没装」。
 */
function npmPkgUnder(nodeModulesRoot, name) {
  if (!nodeModulesRoot || !name) return null
  const dir = join(nodeModulesRoot, ...String(name).split('/'))
  const pj = join(dir, 'package.json')
  if (!existsSync(pj)) return null
  try {
    const pkg = JSON.parse(readFileSync(pj, 'utf8'))
    // root 必须一起带出来：pnpm 不把 optional 平台包嵌进 <pkg>/node_modules，
    // 而是当作**同级**包放在同一个 node_modules 根里（实测 dsh-mobile 就是如此：
    // node_modules/dsh-mobile-funnel-win32-x64 与 node_modules/dsh-mobile 并列）。
    // 只查 <pkg>/node_modules 会把已经装好的平台包判成缺失。
    return { dir, root: nodeModulesRoot, pkg, version: pkg.version || null }
  } catch { return null }
}

/**
 * 装完之后的**实测验证** —— 这一步是 2026-12-09 用真事故换来的。
 *
 * 事故：`npm i -g rust-anything@latest` 返回 ok:true（exit 0、"changed 1 package"），
 * 但 5.2.0 把二进制改成 optionalDependencies 分发，而 `rust-anything-win32-x64`
 * 这个平台包**根本没发布**（npm 404）。于是「升级成功」的代价是：旧 exe 被删掉、
 * 新 exe 不存在、MCP server 直接起不来。exit code 与 npm 的措辞都不是判据。
 *
 * 所以：命令成功 ≠ 装好了。装完必须回到本地实体上重读一遍，并与期望值比对。
 * 判据必须**按安装形态分流**，否则会用一个错误的前提去否定一次成功的安装：
 *   - npm-global / uv-tool → 去包管理器自己的目录读（npm 全局根 / uv tools）
 *   - plugin-manager       → 去 profile 的 node_modules 读（插件从不装进 npm 全局根）
 *   - skillhub-zip         → 纯文件，读 SKILL.md 的 sidecar 版本
 * 每种形态都要能区分「没装」「装了但版本没变」「版本对了但入口坏了」。
 */
export function verifyInstalled(entry, expectedVersion, r, applied = null) {
  const expected = expectedVersion || null
  try {
    // Git 直装的 MCP（`reaudit` → TLSRUF/re-audit）期望值不是 semver，是上游 head 的
    // commit 前缀。用 semverEq 比「0.1.0 vs 8753ede8c6eb」永远 false，会把每一次
    // 成功的升级记成 not-installed。这里改用「重跑探针、读回新的 direct_url commit」，
    // 前缀互含即算升到。读不到 commit 才退化成「版本变没变」。
    // ── skill 形态：判据是**回读刚写下的 SKILL.md 正文**，不是 commit ──────────
    //
    // 2026-12-14 真机：面板点「更新 brainstorming」→ 文件确实写对了
    // （note 里给出备份路径、正文已覆盖），但同一行的 verification 却是
    // `{installed:false, expected:"522986dabe61", actual:null, reason:"not-installed"}`。
    // 于是 UI 显示「失败」，而磁盘上明明已经是新版 —— 修完了看起来还是没修。
    //
    // 根因：`skill-raw` 行的 `upstream` 是 `github:owner/repo`，于是它掉进下面的
    // isGithub 分支，那条分支拿 expected（一个 commit 短 sha）去和
    // `probeLocal(...).gitCommit` 比 —— 而 skill 目录是纯文件、没有 .git，
    // gitCommit 恒为 null，永远落到 `reason:'not-installed'`。
    // 函数头注释里写的「skillhub-zip → 纯文件，读 SKILL.md 的 sidecar 版本」
    // 一直没有对应实现。
    //
    // 判据该是什么：这次动作**只写了 SKILL.md**（同目录其它文件不动），
    // 所以唯一诚实的验证就是回读那个文件、按判定阶段同一个归一函数算 sha256，
    // 与动作自己算出的上游 sha 比。读得到且相同才算装上；读不到就是真失败。
    const isSkill =
      r?.kind === 'skill' ||
      r?.remedy?.auto === 'skill-raw' ||
      r?.remedy?.auto === 'skillhub-zip' ||
      String(r?.upstream || '').startsWith('skill:')
    if (isSkill) {
      // 两种 skill 形态的判据**不同**，不能混：
      //
      //   skill-raw     → 只写了 SKILL.md 一个文件，判据是回读正文的 sha256；
      //   skillhub-zip  → 整目录解包 + 写 sidecar（_skillhub_meta.json），
      //                   判据是 sidecar 里声明的 version（原注释说的就是这个）。
      //
      // 混用会两头失真：拿 sha 比 skillhub-zip 会永远失败（它没有正文 sha），
      // 拿 version 比 skill-raw 也会永远失败（它不写 sidecar）。
      if (r?.remedy?.auto === 'skillhub-zip') {
        const tdir = (typeof applied?.targetDir === 'string' && applied.targetDir)
          || (typeof applied?.dir === 'string' && applied.dir) || null
        let gotVersion = null
        let sideErr = null
        if (tdir) {
          for (const f of ['_skillhub_meta.json', '_meta.json']) {
            const p = join(tdir, f)
            if (!existsSync(p)) continue
            try {
              const doc = JSON.parse(readFileSync(p, 'utf8'))
              if (doc && typeof doc.version === 'string') { gotVersion = doc.version; break }
            } catch (e) { sideErr = String(e?.message || e) }
          }
        }
        const want = expected ? String(expected) : null
        const same = Boolean(gotVersion && want && gotVersion === want)
        return {
          installed: same,
          expected: want,
          actual: gotVersion,
          via: tdir ? `sidecar:${join(tdir, '_skillhub_meta.json')}` : 'skill-dir-unknown',
          // 目录对但 sidecar 缺失/读不出，与「版本落后」是两件事，分开报。
          ...(same ? {} : { reason: !tdir ? 'dir-unknown' : gotVersion ? 'version-mismatch' : 'no-sidecar' }),
          ...(sideErr ? { error: sideErr } : {}),
        }
      }
      // 目标目录来自 doApply 刚写盘的那次结果（第 4 参 applied）。
      // 不能读 `res` —— 它是 doApply 的局部量，本函数在模块顶层，
      // 第一版就写成 `res?.dir` 从而 ReferenceError（skill 分支一进去就抛）。
      // 也不能读 `entry` —— 调用点传的是 `{name, kind}` 最小对象。
      const dir = (typeof applied?.dir === 'string' && applied.dir) || null
      const md = dir ? join(dir, 'SKILL.md') : null
      let actual = null
      let actualErr = null
      if (md) {
        try { actual = createHash('sha256').update(normalizeSkillBody(readFileSync(md, 'utf8')), 'utf8').digest('hex') } catch (e) { actualErr = String(e?.code || e?.message || e) }
      }
      // 期望值：动作自己算出来的上游 sha（写盘前它已经拿到 upBody）。
      // 动作没给（例如跳过、或命令形态失败）就退回 expected 里的短 sha 前缀比较。
      const wantFull = typeof applied?.verifiedSha === 'string' && applied.verifiedSha ? applied.verifiedSha : null
      const short = (v) => (v ? String(v).slice(0, 12) : null)
      let same
      if (actual && wantFull) same = actual === wantFull
      else if (actual && expected) same = actual.toLowerCase().startsWith(String(expected).toLowerCase()) || String(expected).toLowerCase().startsWith(actual.toLowerCase().slice(0, 12))
      else same = false
      return {
        installed: same,
        expected: wantFull ? short(wantFull) : (expected ? short(expected) : null),
        actual: short(actual),
        via: md ? `sha256:${md}` : 'skill-dir-unknown',
        ...(same ? {} : { reason: md ? (actual ? 'content-mismatch' : 'unreadable') : 'dir-unknown' }),
        ...(actualErr ? { error: actualErr } : {}),
      }
    }

    const isGithub = /^github:/.test(String(r?.upstream || ''))
    if (isGithub) {
      const probe = probeLocal(entry, null)
      const got = probe.gitCommit ? String(probe.gitCommit) : null
      const want = expected ? String(expected) : null
      // ★ `want` 必须**真是 commit** 才能拿来做前缀比较。
      //
      // 2026-12-18 真机（reaudit）：收据里
      //   verification: { expected: 'v0.1.1', actual: 'b554d1f6…', reason: 'commit-behind' }
      // 而实测本地 commit 与上游 main head **完全相同**（都是 b554d1f6…），
      // 也就是说升级**成功了**，却被判 commit-behind 并写进坏版本台账、
      // 整行变 blocked、从此不再重试。
      //
      // 根因：`expected` 是上游 release 的 **tag 名**（`v0.1.1`），
      // 拿它去和 40 位 sha 做 startsWith 比较，**永远不相等** ——
      // 于是每一次 git 直装的成功升级都会被判成"落后"。
      // 这不是数据问题，是两种度量混用：tag 名与 commit sha 不可比。
      //
      // 判据改成：只有 `want` 形如 sha（hex，≥7 位）时才能按 commit 比；
      // 否则（tag/版本号）**不据此下 commit-behind 结论** —— 要么本轮无法判定
      // 就交给「按版本号」那条路，要么如实报 unknown 而不是谎称落后。
      const wantIsSha = want !== null && /^[0-9a-f]{7,40}$/i.test(want)
      if (got && want && wantIsSha) {
        const same = got.toLowerCase().startsWith(want.toLowerCase())
          || want.toLowerCase().startsWith(got.toLowerCase().slice(0, 12))
        return {
          installed: same, expected: want, actual: got,
          via: got && probe.via ? probe.via : (probe.via || null),
          ...(same ? {} : { reason: 'commit-behind' }),
        }
      }
      // `want` 是 tag/版本号，而手上有 commit：两者不可比。
      //
      // 退到版本号比对（METADATA 的 Version）——它至少与 want 同量纲。
      // 但 inplace-git 只换源码、不重写 METADATA，所以版本可能仍停在旧值；
      // 那种情况**不能判失败**（包其实已经是新的），只报 `installed:true` 会把
      // 谎话说反，所以如实标 `unverifiable`：安装命令成功、commit 已更新、
      // 但无法用 tag 名确认 —— 由调用方决定不据此封禁。
      const verActual = probe.local || null
      if (verActual) {
        const same = String(verActual) === String(want) || semverEq(verActual, want)
        if (same) return { installed: true, expected: want, actual: verActual, via: probe.via || null }
      }
      return {
        installed: false, expected: want, actual: got || verActual,
        via: probe.via || null,
        reason: 'unverifiable-tag-vs-commit',
      }
    }

    // 包名来源按可靠性排序：审计行上的 upstream 坐标（`npm:<pkg>`，这是 probe 算出来的
    // 真实发布坐标，比命令形态可靠）→ 调用方给的 npmSpec → probeLocal 记忆的 pkg。
    // 注意 audit 行里没有 command/args，所以 probeLocal 对多数行只能兜底，不能当主路。
    const fromUpstream = /^npm:(.+)$/.exec(String(r?.upstream || ''))?.[1] || null
    const pkgName = fromUpstream || r?.npmSpec || probeLocal(entry, null).pkg || null

    // 插件装在 profile 里，不在 npm 全局根 —— 用同一个 npmGlobalPkg 会永远读不到，
    // 从而把每一次成功的插件升级都判成 not-installed。必须先按形态选根。
    // 形态取自 remedy.auto（取值：npm-global / uv-tool / plugin-manager / skillhub-zip / never）。
    // 注意不能写成 r.how —— 审计行上没有 how 字段（how 是落盘收据时才拼的），
    // 用它会让这里恒为 undefined，每次都走 else 兜底。
    const via = r?.remedy?.auto || r?.how || null
    const roots = via === 'plugin-manager'
      ? [join(PROFILE_DIR, 'node_modules')]
      : via === 'uv-tool' || via === 'skillhub-zip'
        ? []                                  // uv 走 probeLocal（它认得 uv tools 布局）；skill 是纯文件
        : [join(NPM_GLOBAL_ROOT, 'node_modules'), join(PROFILE_DIR, 'node_modules')]

    const hit = roots.map((root) => npmPkgUnder(root, pkgName)).find(Boolean) || null

    if (!hit) {
      // 没有包目录可读：uv-tool / skillhub / 本地脚本。
      // uv 有**按包名**的专用入口（审计行里只有 upstream 坐标，没有 command，
      // probeLocal 靠命令路径反推 uv 目录，这里读不到）——走它才不会被误判成「没装上」。
      const pypiName = /^pypi:(.+)$/.exec(String(r?.upstream || ''))?.[1] || null
      const uvHit = via === 'uv-tool' ? uvToolVersionByName(pypiName) : null
      if (uvHit?.ver) {
        return {
          installed: !expected || semverEq(uvHit.ver, expected),
          expected, actual: uvHit.ver, via: `dist-info:${uvHit.name}`,
          ...(!(!expected || semverEq(uvHit.ver, expected)) ? { reason: 'still-old' } : {}),
        }
      }
      const probe = probeLocal(entry, null)
      const actual = probe.local || null
      return { installed: Boolean(actual) && (!expected || semverEq(actual, expected)), expected, actual, via: probe.via || null, reason: actual ? null : 'not-installed' }
    }

    const actual = hit.version
    const versionOk = !expected || semverEq(actual, expected)

    // 本平台 optionalDependencies 是否真的落地 —— 5.2.0 的坏就在这里。
    // 查三处：包内嵌套、**同级**（pnpm 与 npm 的常见布局，dsh-mobile 就是同级）、npm 全局根。
    const optional = hit.pkg.optionalDependencies || {}
    const suffix = `${process.platform}-${process.arch}`
    const platformPkgs = Object.keys(optional).filter((n) => n.endsWith(suffix) || n.includes(suffix))
    const missingPlatformPackages = platformPkgs.length
      ? platformPkgs.filter((n) => ![
          join(hit.dir, 'node_modules', ...n.split('/')),
          join(hit.root, ...n.split('/')),
          join(NPM_GLOBAL_ROOT, 'node_modules', ...n.split('/')),
        ].some((p) => existsSync(p)))
      : []

    // 入口是否仍可执行：bin 指向的文件、或 probeLocal 记得的命令。
    const binRel = typeof hit.pkg.bin === 'string' ? hit.pkg.bin : hit.pkg.bin?.[Object.keys(hit.pkg.bin || {})[0]]
    const binFile = binRel ? join(hit.dir, binRel) : null
    const binMissing = Boolean(binFile) && !existsSync(binFile)

    let reason = null
    if (!versionOk) reason = 'still-old'
    else if (binMissing) reason = 'broken-entry'
    else if (missingPlatformPackages.length) reason = 'missing-platform-binary'

    return {
      installed: reason === null,
      expected, actual, via: `package.json:${hit.pkg.name}`,
      ...(reason ? { reason } : {}),
      ...(missingPlatformPackages.length ? { missingPlatformPackages } : {}),
    }
  } catch (err) {
    return { installed: false, expected, actual: null, reason: 'probe-error', error: String(err?.message || err) }
  }
}

/**
 * profile 里所有「浮动 URL 依赖」（判定见 lib/inventory.js 的 isFloatingUrlSpec）。
 * 它们不是本插件能升级的对象 —— 它们是**让每一次插件升级都可能随机失败**的那个变量，
 * 所以审计与失败提示都必须点名。读 profile/package.json，不联网。
 */
function floatingUrlDeps() {
  try {
    const pkg = JSON.parse(readFileSync(join(PROFILE_DIR, 'package.json'), 'utf8'))
    return Object.entries(pkg.dependencies || {})
      .filter(([, dep]) => isFloatingUrlSpec(dep))
      .map(([name]) => name)
  } catch { return [] }
}

/* ── 包管理器升级的执行器 ────────────────────────────────────────────────
 *
 * 为什么要「先结束占用进程再重试」，而不是直接跑命令然后报 in-use：
 *
 * 2026-12-10 实测（本机 Windows 11 / uv 0.x / semble 0.8.0→0.9.0）：
 *   - MCP server 进程由宿主**按需拉起**：杀掉后下一次工具调用立刻重生。
 *     所以「关掉进程再升级」不可能靠人去等一个空闲窗口 —— 我 kill 掉 pid 12624，
 *     0.8 秒内 pid 5412 已经起来了。
 *   - 运行中的 .exe 在 Windows 上**既不能删也不能改名**（实测 Rename-Item 报
 *     "being used by another process"），所以 uv 的 `failed to remove file` 是必然的。
 *   - 但在同一条命令里循环「kill → 立刻 upgrade」可以成功：实测第 3 次通过，
 *     semble 从 0.8.0 升到 0.9.0，随后 MCP 进程自动重生（新 pid），用户无感知。
 *
 * 所以判据不是「命令报 in-use 就放弃」，而是「给它 N 次机会，每次都先把占用者
 * 清掉」。仍失败时保留 in-use 语义（旧版本没动、环境干净），那是真实结论，
 * 不是把失败伪装成成功。
 *
 * 只对 uv/npm 的已知可执行文件名做 stop-process，绝不按名字模糊杀进程：
 * 包的 bin 名取自包名（semble / rust-anything / context-mode），由调用方传入。
 */
const KILL_AND_RETRY_ATTEMPTS = 4

/**
 * 「exit 0 但什么都没做」的识别（2026-12-10 实测，第三次撞上同型问题）。
 *
 * uv 对用精确版本装过的工具，`uv tool upgrade <name>` 回的是：
 *   Nothing to upgrade
 *   hint: `semble` is pinned to `0.8.0` (installed with an exact version pin);
 *         reinstall with `uv tool install semble@latest` to upgrade.
 * 退出码 **0**。npm 侧同型：`up to date` 但版本未变。
 *
 * 只信 exit code 的话，这一类条目会每轮被判成「升级成功」，而实际上永远停在旧版本
 * ——比直接失败更糟：失败有收据、有告警，假成功只留下一条 ok:true。
 * verifyInstalled 能兜底（实测抓住），但那一轮已白跑，且下一轮照旧。
 * 所以这里在**跑命令这一层**就把它标成 noop，并给出真正能升上去的命令。
 */
const NOOP_PATTERNS = [
  /Nothing to upgrade/i,
  /is pinned to .* exact version pin/i,
  // npm 的输出是 "up to date, audited N packages"（带尾巴），不能锚成整行。
  /^\s*up to date\b/im,
  /already installed,? nothing to do/i,
]

function detectNoop(stdout, stderr) {
  const text = `${stdout || ''}\n${stderr || ''}`
  return NOOP_PATTERNS.some((re) => re.test(text))
}

/**
 * 版本钉的解法：uv 只在「requirements 里写的是裸名字」时才会跟随最新。
 * 用 `==X.Y.Z` 装过之后 receipt 就钉死了，`upgrade` 变 no-op。
 * 实测 `uv tool install <name>@latest` 能改写 receipt（0.8.0→0.9.0 成功），
 * 改写后再 `upgrade` 仍是 no-op（因为已经最新），但版本确实跟上了。
 * 所以对 uv 的 noop 情况，改写命令为 install @latest 再跑一次。
 */
function unPinCommand(cmd) {
  const m = /^uv\s+tool\s+upgrade\s+([A-Za-z0-9._\-]+)$/.exec(cmd.trim())
  return m ? `uv tool install ${m[1]}@latest` : null
}

function exeNamesFor(name) {
  // uv/npm 的 bin 名基本都是包名；@scope/pkg 取最后一段。
  // 只用来「精确结束同名进程」，多个候选也无妨（不存在的进程 Stop-Process 静默跳过）。
  const base = String(name || '').split('/').pop().trim()
  if (!base || !/^[A-Za-z0-9._-]+$/.test(base)) return []
  return process.platform === 'win32' ? [`${base}.exe`, base] : [base]
}

/**
 * 从**已探明的本地路径**推可能被占用的可执行文件名。
 *
 * 名字猜不准是这个函数存在的理由：MCP 的显示名、包名、bin 名经常三者不同。
 * `reaudit`（MCP 名）↔ `re-audit`（Python 包）↔ `re-audit-mcp.exe`（真实 exe）。
 * 只用名字前缀去猜，4 次重试全会「没有同名进程」，pip 则在
 * `[WinError 32] ... re-audit-mcp.exe` 上失败并回滚 —— 实测就是这样。
 *
 * 所以先看真路径：`...\re-venv\Scripts\re-audit-mcp.exe` 直接给出精确名字。
 * 猜不到才退回 exeNamesFor。
 */
function exeNamesFromPaths(paths, fallbackName) {
  const out = new Set()
  for (const p of Array.isArray(paths) ? paths : []) {
    const s = String(p || '')
    if (!/^[A-Za-z]:[\\/]/.test(s)) continue
    const base = s.split(/[\\/]/).pop().replace(/\.(exe|cmd|bat)$/i, '')
    if (base && /^[A-Za-z0-9._-]+$/.test(base)) out.add(base)
  }
  if (!out.size) for (const n of exeNamesFor(fallbackName)) out.add(n.replace(/\.(exe|cmd|bat)$/i, ''))
  return [...out]
}

/** 结束占用目标可执行文件的进程（只按精确名字，不模糊匹配）。返回被杀掉的 pid。 */
function releaseExecutableLocks(name, hintPaths = []) {
  if (process.platform !== 'win32') return []
  const names = exeNamesFromPaths(hintPaths, name)
  const killed = []
  for (const n of names) {
    try {
      // Get-Process -Name 接受不带 .exe 的名字；Stop-Process 只杀精确同名进程。
      const out = execSync(
        `powershell -NoProfile -NonInteractive -Command "` +
        `Get-Process -Name '${n}' -ErrorAction SilentlyContinue | ` +
        `ForEach-Object { $_.Id.ToString() + ' ' + $_.Path }"`,
        { encoding: 'utf8', timeout: 15_000, windowsHide: true },
      )
      for (const ln of out.split(/\r?\n/)) {
        const m = ln.trim().match(/^(\d+)\s+(.*)$/)
        if (!m) continue
        const pid = Number(m[1])
        const p = m[2] || ''
        // 只杀包管理器装的 CLI，绝不误伤用户自己起的同名程序。
        // 第三种放行理由是 hintPaths 精确给出的路径：venv 里的入口
        // （`...\tools\re-venv\Scripts\re-audit-mcp.exe`）不在 uv\tools 也不在 npm 下，
        // 但它是**探针上一秒刚读过 dist-info 的那个实体**，比任何前缀匹配都更确定。
        const underUvOrNpm = /\\uv\\tools\\|\\npm\\|\\npm-global\\|AppData\\Roaming\\npm/i.test(p)
        const fromHint = (Array.isArray(hintPaths) ? hintPaths : [])
          .some((h) => h && p && p.toLowerCase().endsWith(String(h).split(/[\\/]/).pop().toLowerCase()))
        if (!underUvOrNpm && !fromHint) continue
        if (pid === process.pid) continue
        try {
          execSync(`powershell -NoProfile -NonInteractive -Command "Stop-Process -Id ${pid} -Force"`,
            { timeout: 10_000, windowsHide: true })
          killed.push(pid)
        } catch { /* 已经退出 */ }
      }
    } catch { /* 没有同名进程 */ }
  }
  return killed
}

/** 单次执行一条安装命令（不含重试），返回结果对象。 */
function runPackageCommandOnce(cmd, pkgName, killedPids = []) {
  return new Promise((resolve) => {
    // shell 是必需的：npm / uv 在 Windows 上是 .cmd 垫片，shell:false 会
    // spawn EINVAL（Node 20+ 直接拒绝 .cmd/.bat）。
    // 用 exec(整条字符串) 而不是 execFile(bin, args, {shell:true}) ——
    // 后者会让 Node 发 DEP0190（args 不转义只拼接，正是注入面）。
    // 注入面本身已由白名单正则封住：命令里不可能出现 ; | & > 等元字符。
    exec(cmd, { timeout: 180_000, encoding: 'utf8', windowsHide: true }, (err, stdout, stderr) => {
      const errText = String(stderr || '')
      // 「文件正被使用」是 MCP 升级最常见、也最容易误读成「工具坏了」的失败：
      // uv 已经把新 wheel 下完，卡在替换正在运行的 <tool>.exe（os error 32）。
      const inUse = Boolean(err) && /os error 32|另一个程序正在使用|being used by another process|EBUSY|failed to remove file/i.test(errText)
      resolve({
        ok: !err,
        code: err?.code ?? 0,
        stdout: String(stdout || '').slice(-1200),
        stderr: errText.slice(-800),
        inUse,
        killedPids,
      })
    })
  })
}

/** 跑一条白名单后的安装命令，遇到「文件被占用」就先释放锁再重试。 */
/**
 * 跑 `lib/inplace-git.js`：GitHub 直装的 Python 包走「原地换包」而不是 pip。
 *
 * 不用 `runPackageCommand` 的 kill-and-retry：那条路的前提是「杀掉占用的进程就能
 * 写过去」，而对 GitHub 直装进普通 venv 的包这个前提不成立（DSH 1 秒内重生 MCP，
 * pip 装一次 218 秒）。原地换包从设计上就不需要杀进程 —— 它只动 site-packages
 * 里的文件，不碰那个被占用的 `Scripts/*.exe`。
 *
 * 判据仍交给 `verifyInstalled`：inplace-git 自己打印 `ok:true` 不算数。
 */
async function runInplaceGit({ python, repo }) {
  // ESM 里没有 __dirname（本文件是 `import` 模块）；Node ≥20.11 用 import.meta.dirname。
  const script = join(import.meta.dirname, 'lib', 'inplace-git.js')
  if (!existsSync(script)) return { ok: false, error: `缺少 ${script}` }
  if (!/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(repo)) {
    return { ok: false, error: `仓库坐标形态不合法：${repo}` }
  }
  const args = [script, '--python', python, '--repo', repo]
  const started = Date.now()
  try {
    const { execFile } = await import('node:child_process')
    const out = await new Promise((resolve) => {
      execFile(process.execPath, args, {
        encoding: 'utf8',
        timeout: 600000,
        windowsHide: true,
        maxBuffer: 8 << 20,
      }, (err, stdout, stderr) => resolve({ err, stdout: stdout || '', stderr: stderr || '' }))
    })
    const ms = Date.now() - started
    let parsed = null
    try { parsed = JSON.parse(String(out.stdout).trim()) } catch { /* 下面按未解析处理 */ }
    if (!parsed) {
      return {
        ok: false, command: `node ${script} --repo ${repo}`,
        error: `输出不是 JSON：${String(out.stdout || out.stderr).slice(0, 400)}`,
      }
    }
    return {
      ok: Boolean(parsed.ok),
      command: `node ${script} --python <venv python> --repo ${repo}`,
      ms,
      inplace: parsed,
      ...(parsed.ok ? {} : { error: parsed.error || '原地换包失败' }),
    }
  } catch (e) {
    return { ok: false, error: `原地换包异常：${String(e?.message || e).slice(0, 300)}` }
  }
}

async function runPackageCommand(cmd, pkgName, hintPaths = []) {
  const runs = []
  let last = null
  for (let attempt = 1; attempt <= KILL_AND_RETRY_ATTEMPTS; attempt++) {
    const killedPids = attempt === 1 ? [] : releaseExecutableLocks(pkgName, hintPaths)
    last = await runPackageCommandOnce(cmd, pkgName, killedPids)
    runs.push({ attempt, ok: last.ok, inUse: last.inUse, killedPids })
    if (last.ok) {
      // exit 0 不等于升上去了（见 detectNoop 注释）。noop 时改成 install @latest
      // 再跑一次：这是唯一能解开版本钉的形态，且仍落在白名单正则内。
      if (detectNoop(last.stdout, last.stderr)) {
        const unPin = unPinCommand(cmd)
        if (unPin && attempt < KILL_AND_RETRY_ATTEMPTS) {
          last.noop = true
          runs[runs.length - 1].noop = true
          await runPackageCommandOnce(unPin, pkgName).then((r2) => {
            last = { ...r2, noopRecovered: true, unPinCommand: unPin }
          })
          runs.push({ attempt: attempt + 1, via: 'unpin', ok: last.ok, inUse: last.inUse })
          if (last.ok) break
        }
      }
      break
    }
    if (!last.inUse) break           // 不是锁冲突（网络/版本不存在），重试没有意义
    if (attempt < KILL_AND_RETRY_ATTEMPTS) await new Promise((r) => setTimeout(r, 250))
  }
  const { inUse, ...out } = last || {}
  return {
    ...out,
    ...(runs.length > 1 ? { attempts: runs.length, attemptLog: runs } : {}),
    ...(out.ok ? {} : (inUse ? {
      blockedBy: 'in-use',
      hint: `目标可执行文件被运行中的 MCP server 占用，已自动结束占用进程并重试 ${runs.length} 次仍失败` +
        `（旧版本没动，环境是干净的）。重启 DSH 后再跑一次，或先手动结束 ${pkgName} 进程。`,
    } : {})),
  }
}

/**
 * 开关一个 MCP server。
 *
 * **为什么不能只改 `config.servers[name].enabled`**：`@deepseek-ai/dsh-mcp-client`
 * 的 Config schema 里根本没有 `enabled` 字段（读过 asar 里的 src/index.ts 确认），
 * 写了也会被 schema 忽略。真正决定它跑不跑的是 **loader entry**：宿主
 * `pluginManager.setPluginEnabled(entryId, enabled)` 往 profile patch 里写一条
 * `- id: mcp-xerj` / `disabled: true` 的 override，Loader 下一轮就不会装载那一行。
 *
 * **为什么必须用 entryId 而不是显示名**：xerj 的显示名是 `xerj`，而它的 entry id 是
 * `mcp-xerj`；pluginManager 只认后者。名称在两个世界之间没有推测规则，所以
 * `inventory()` 必须把 `entryId` 带出来（见 lib/inventory.js 的 mergeMcp）。
 *
 * **为什么未装的行要单独报**：`pluginManager` 不在的 profile（纯 CLI）里这条路径
 * 完全不可用，那時说「关不掉」比弹一个永远失败的错更诚实。
 */
// 导出于测试：门禁要用真实实现跑三条判据（有 id / 无 id / 无 pm），
// 而不是在 actions 层塞一个假实现自己验自己。
export async function toggleMcpServer(ctx, { name, enabled, entryId = null }) {
  const pm = pluginManagerOf(ctx)
  if (!pm || typeof pm.setPluginEnabled !== 'function') {
    return { ok: false, error: '宿主的 pluginManager 不可用，无法开关 MCP（纯 CLI profile 没有它）' }
  }
  // patchId 与 loader entryId 是**两个 id 空间**，不能互相猜：
  //   清单里 `patchId: "mcp-xerj"`、`entryId: "include:mcp-xerj"`，
  //   而 `setPluginEnabled` 只认后者。2026-12-11 实测宿主清单（263 行）确认。
  // 之前的实现直接把 patchId 传进去，于是每次「关闭」都返回
  //   unknown-plugin
  // ——按钮永远失败。所以这里必须回宿主清单里**查一次映射**，不靠字符串拼接：
  // profile 的 include 前缀随版本变，硬编码 `include:` + id 只是把一个 bug 换成
  // 一个会在下次升级时才暴露的 bug。
  const patchId = entryId || inventory().mcp.find((m) => m.name === name)?.entryId || null
  if (!patchId) {
    return {
      ok: false, error: `找不到 MCP「${name}」的 loader entry id，无法开关`,
      hint: '这条只存在于 overall-mcp 面板账本里，不在 DSH 的 loader 里 —— 改它要动那个面板的 registry.json，本插件不代改。',
    }
  }
  let loaderId = patchId
  try {
    if (typeof pm.listPlugins === 'function') {
      const rows = await pm.listPlugins()
      const hit = (rows || []).find((r) => r.patchId === patchId || r.entryId === patchId)
      if (hit?.entryId) loaderId = hit.entryId
      // 宿主自己说这一行不可寻址时，不要硬写：它会以 management-required /
      // unaddressable 拒绝，而那句话对用户没有可操作性。直接给可读原因。
      if (hit?.readOnlyReason) {
        return {
          ok: false, name, entryId: loaderId, readOnlyReason: hit.readOnlyReason,
          error: `宿主的 pluginManager 把这一行标为不可管理（${hit.readOnlyReason}），面板改不了它`,
          hint: hit.readOnlyReason === 'unaddressable'
            ? '该行由 bundle 层直接提供，没有可写的 profile patch 行 —— 要停用它得编辑对应 bundle 的 cordis.patch.yml。'
            : '该行是宿主自身的管理组件，不允许通过管理接口关掉自己。',
        }
      }
    }
  } catch (e) {
    return { ok: false, error: `读宿主插件清单失败，无法确定 loader entry id：${String(e?.message ?? e)}` }
  }
  try {
    const r = await pm.setPluginEnabled(loaderId, enabled === true)
    return { ok: true, name, entryId: loaderId, patchId, enabled: enabled === true, via: 'setPluginEnabled', result: r }
  } catch (e) {
    const msg = String(e?.message || e)
    return {
      ok: false, error: `开关失败：${msg}`, entryId: loaderId, patchId,
      hint: /unknown-plugin/.test(msg)
        ? `宿主的清单里没有 entryId=${loaderId} —— patchId 与 loader entryId 的映射失效了，请把这条发回给插件作者。`
        : /unaddressable|management-required/.test(msg)
          ? '该行被宿主标为不可寻址（bundle 层提供、或与 profile patch 的 id 对不上），面板改不了它，需要直接编辑对应 bundle 的 cordis.patch.yml。'
          : undefined,
    }
  }
}

const textOut = (v) => [{ type: 'text', text: typeof v === 'string' ? v : JSON.stringify(v, null, 2) }]

/**
 * 在一个**空 AsyncLocalStorage store** 的执行域里跑 fn。
 *
 * 为什么需要它：宿主 HMR 的 runExclusive 用 ALS 判定嵌套 ——
 *   runExclusive(op) { if (this.executing.getStore()) reject(
 *     new Error('HMR transactions cannot be nested')); ... }
 * 而 ALS 的 context 会**穿过 setTimeout**（实测：run() 里起的 timer 回调 getStore()
 * 仍是 true，run() 之外是 undefined）。插件的 apply() 常在热重载的 HMR 事务里被调用，
 * 于是 90 秒后的定时轮继承了那个 store，内部任何 updateBundle 都被立刻拒绝。
 * 2026-12-10 22:00:31 的真实收据：
 *   dsh-connect-workbuddy 5.38.11->5.38.13 ok=false err="HMR transactions cannot be nested"
 * 同批 context-mode（npm 路径，不碰 updateBundle）成功 —— 恰好证伪了「网络/包的问题」。
 *
 * 关键细节（2026-12-10 实测，两次才测对）：**AsyncResource 必须在 als.run 之外
 * 预先构造**。在 run 内部 new AsyncResource() 会继承父 store（回调里读到 true）；
 * 在模块顶层（load 期，早于任何 apply）构造好再复用，回调内部读到 null。
 * 第一版探针在 await 之后读 getStore，读的是续体的上下文，才得出「剥离失败」的
 * 错误结论 —— 要在回调**内部**读才算数。
 */
const DETACHED_RESOURCE = (() => {
  try { return new AsyncResource('dsh-auto-update:scheduler') } catch { return null }
})()

async function runDetached(fn) {
  // 拿不到 resource 就照旧跑：剥离失败不该让定时任务罢工，失败会落到收据里。
  return DETACHED_RESOURCE ? DETACHED_RESOURCE.runInAsyncScope(fn) : fn()
}

/* ── 待办队列：HMR 挡住的那一刻，把活记下来等干净上下文 ─────────────────
 *
 * 为什么需要队列（2026-12-10 22:25 实测，这是本文件最贵的一条结论）：
 *   DETACHED_RESOURCE 是在**模块加载时**构造的。插件被 HMR 热重载时，模块加载
 *   本身就发生在 HMR 事务里 → 它继承了那个 AsyncLocalStorage store → runDetached
 *   剥离失败。证据：22:24:15 手动升 dsh-free-search 成功（ok:true，工具调用上下文
 *   是干净的），HMR 重载后 22:25:25/31/36 三条定时轮全部
 *   blockedBy=hmr-nesting（新代码写的字段，证明新代码确实装载了，坏的是 context）。
 *   而且这个 store 会在同一个进程里一直脏下去 —— 除非重启。
 *
 * 所以「定时轮遇到 plugin-manager 就失败」不是可以靠剥离修好的：剥不掉。
 * 正确做法是**承认它、记下来、在干净的上下文里补做**。
 *   ① 定时轮遇到 hmr-nesting → 写进 pending.json
 *   ② 下一次任何 auto_update_apply 工具调用（干净上下文）先看 pending 有没有
 *      同一目标，有就顺手做掉
 *   ③ auto_update_report 把 pending 明确报出来，不让它无声消失
 * 这样「无人值守」的真实形态是：检测无人值守，执行在下一个干净时机。
 */
const PENDING_PATH = join(DATA_ROOT, 'pending.json')

function loadPending() {
  try {
    const doc = JSON.parse(readFileSync(PENDING_PATH, 'utf8'))
    return Array.isArray(doc?.items) ? doc : { version: 1, items: [] }
  } catch { return { version: 1, items: [] } }
}

function savePending(doc) {
  try {
    mkdirSync(DATA_ROOT, { recursive: true })
    const tmp = `${PENDING_PATH}.${process.pid}.tmp`
    writeFileSync(tmp, JSON.stringify({ version: 1, items: (doc.items || []).slice(-40) }, null, 2) + '\n')
    renameSync(tmp, PENDING_PATH)
    return true
  } catch { return false }
}

/** 把「被 HMR 挡下的目标」排队；同一 name 只留最新一条（target 可能已变）。 */
function enqueuePending(items) {
  if (!items?.length) return 0
  const doc = loadPending()
  const now = new Date().toISOString()
  for (const it of items) {
    const i = doc.items.findIndex((x) => x.name === it.name)
    const rec = { name: it.name, kind: it.kind, from: it.from, to: it.to, reason: 'hmr-nesting', queuedAt: now, tries: 0 }
    if (i >= 0) { rec.tries = (doc.items[i].tries || 0) + 1; rec.queuedAt = doc.items[i].queuedAt || now; doc.items[i] = rec }
    else doc.items.push(rec)
  }
  savePending(doc)
  return doc.items.length
}

/** 清掉已经成功的目标（按 name + to 匹配，避免把刚出现的新版本误清）。 */
function dequeuePending(pairs) {
  if (!pairs?.length) return 0
  const doc = loadPending()
  const before = doc.items.length
  doc.items = doc.items.filter((x) => !pairs.some((p) => p.name === x.name && String(p.to) === String(x.to)))
  if (doc.items.length !== before) savePending(doc)
  return before - doc.items.length
}
const jsonOutput = {
  schema: { type: 'object', additionalProperties: true },
  render: (_args, value) => textOut(value),
}

/**
 * 宿主要求工具返回值是 lossless JSON —— `undefined` 字段会让整次调用报
 * "value is not lossless JSON"（2026-12-09 实测，auto_update_report 第一次调用就撞上）。
 * JSON.stringify 会丢 undefined 键，所以先序列化再解析，等于把 undefined 洗干净。
 * 唯一的例外是顶层 true；那时返回 `null` 会把「成功但无内容」说成「失败」。
 */
const lossless = (v) => {
  const s = JSON.stringify(v ?? null)
  return s === undefined ? null : JSON.parse(s)
}

function line(r) {
  // `diverged` 必须有自己的符号：它既不是「可更新」（↑ 会诱导用户点更新，而
  // 覆盖会丢本地改动），也不是「本地自有」（· 会让人以为没有上游）。
  const tag = { current: '✓', outdated: '↑', blocked: '⛔', 'local-only': '·', diverged: '⇄', unknown: '?' }[r.state] || '?'
  const ver = r.latest ? `${r.local ?? '-'} → ${r.latest}` : (r.local ?? '-')
  return `${tag} [${r.kind}] ${r.name}  ${ver}${r.note ? '  // ' + r.note : ''}`
}

function summarise(result) {
  const outdated = result.rows.filter((r) => r.state === 'outdated')
  const unknown = result.rows.filter((r) => r.state === 'unknown')
  const head = [
    `审计 ${result.at}  共 ${result.total} 条  ` +
      Object.entries(result.tally).map(([k, v]) => `${k}=${v}`).join(' '),
    `GitHub 调用 ${result.githubCallsThisRun}` +
      (result.deferredByBudget.length ? `（预算耗尽，另 ${result.deferredByBudget.length} 条留待下次）` : ''),
  ]
  // 浮动 URL 依赖不产生「可更新」条目，但它会让每一次插件升级都可能随机失败，
  // 所以放在汇总顶部而不是埋在某个 row 的 note 里。
  const floating = floatingUrlDeps()
  if (floating.length) {
    head.push('', `⚠ profile 里有浮动 URL 依赖：${floating.join(', ')}`,
      '  每次 pnpm 解析都会重新 HEAD 那个直链；GitHub release-assets 抖动时整次插件安装会以',
      '  ECONNRESET/fetch failed 收场（与被升级的包无关）。钉到具体版本可消除这类失败。')
  }
  if (outdated.length) { head.push('', '可更新：'); for (const r of outdated) head.push('  ' + line(r)) }
  // blocked 单独列：它们「有新版本但不该装」，与 outdated 混在一起会让自动更新去装坏包。
  const blocked = result.rows.filter((r) => r.state === 'blocked')
  if (blocked.length) { head.push('', '已封禁（实测装不成，不再自动尝试）：'); for (const r of blocked) head.push('  ' + line(r)) }
  if (unknown.length) { head.push('', '无法判定：'); for (const r of unknown) head.push('  ' + line(r)) }
  // 分叉单独列：它们有上游、只是本地领先，需要人看一眼 diff 再决定要不要回退。
  // 混进 local-only 会让报告说「全部为本地自有或已是最新」—— 而实际上这几条
  // 上游是存在的，只是两边各走各的。
  const diverged = result.rows.filter((r) => r.state === 'diverged')
  if (diverged.length) { head.push('', '本地领先上游（需人工看 diff）：'); for (const r of diverged) head.push('  ' + line(r)) }
  if (!outdated.length && !unknown.length && !diverged.length) head.push('', '全部为 local-only 或已是最新。')
  return head.join('\n')
}

async function doAudit(cfg, { force = false, type = 'all', ctx: ctxOrNull = null, onProgress = null, deps = null } = {}) {
  // 可注入点（AGENTS.md §0.4 纪律 1）：复用路径里那次 `inventory()` 重读必须能被
  // 人造清单驱动，否则门禁只能撞真实文件系统，而真实清单里每一行都是 boolean ——
  // 删掉整段重读逻辑，断言依然全绿（那是 2026-12-17 实测的 SURVIVED 变异体）。
  const readInventory = deps?.inventory || inventory
  // ── 短期内不重复检查 ───────────────────────────────────────────────
  //
  // 用户要求（2026-12-12）：「检查更新后，短时间内可以不用重复检查更新，直接缓存结果」。
  //
  // 此前每一次 doAudit 都会把 339 条重新走一遍网络（实测全量 5–6 分钟、GitHub
  // 预算 20 次/轮），而其中绝大多数条目在几分钟内不可能变 —— 唯一效果是烧配额、
  // 让面板转圈。这里在**整轮**层面加一层结果复用，与单条上游缓存
  // （`upstreamLatest` 的 ttlMs）互补：那个挡重复 HTTP，这个挡重复整轮审计。
  //
  // 三个必须守住的边界：
  //   1. `force` 必须穿透 —— 用户点「立即检查」的意思就是不信缓存。
  //   2. 只复用**同一 type** 的全量结果：type=mcp 的审计只有 MCP 行，
  //      拿它回答 type=all 会把 skill/plugin 行整段丢掉（那是数据缺失，不是缓存）。
  //   3. 过期结果必须说明它旧了（`cachedResult` + 实际时间），否则「已是最新」
  //      会被读成「刚刚查过」。
  // 注意 `?? 10` 而不是 `|| 10`：`Number(0) || 10` 会回退成 10，于是 0 根本关不掉复用 ——
  // 门禁 `reuse: reuseResultMinutes=0 关闭复用` 捕获的正是这条（0 是 falsy）。
  const reuseRaw = cfg.reuseResultMinutes
  const reuseMin = reuseRaw === undefined || reuseRaw === null || reuseRaw === ''
    ? 10 : Math.max(0, Number(reuseRaw) || 0)
  const reuseMs = reuseMin * 60_000
  if (!force && reuseMs > 0) {
    const last = loadLastAudit()
    const age = last?.at ? Date.now() - Date.parse(last.at) : Infinity
    const sameScope = last?.auditType === type
    if (last?.rows?.length && sameScope && age >= 0 && age < reuseMs) {
      // 复用的行必须**重新**用宿主活状态校正一次 `enabled`：磁盘上那份记的是
      // 上一次审计时的事实，之后用户可能在别处停用/启用了某个 MCP。
      // 直接把旧行返回，面板就会显示一个已经不成立的开关状态。
      //
      // 但先要**把继承下来的 enabled 清掉**：`enabled` 是宿主活状态，不是上游事实，
      // 它不该随缓存传播。宿主这次查不到的行走（比如 moduleName 有歧义、pm 拿不到），
      // 正确结果是 `undefined`（面板显示「未知」），而不是沿用上一轮那个值。
      // 门禁 `doAudit(plugin 歧义)` 抓到的就是这种继承：上一轮 onePm 把 false 写在
      // 行上，这一轮 dupPm 有歧义不写，旧值却因为复用而漏了出来。
      const hostAnswers = (row) => row.kind === 'plugin' || Boolean(row.entryId) || row.managed === 'dsh-native'
      // 宿主答不出的那几类（skill、`entryId` 为 null 的 panel MCP），它们真跑一轮时
      // 的 enabled 本来就来自**文件**（skill 是 SKILL.md frontmatter，panel 是 registry.json）。
      // 所以复用时就该从**当前** inventory() 重读一次——那与真跑一整轮拿到的值**完全等价**，
      // 而留着缓存里那个值是几十分钟前的、剥掉又补不回来（`correctEnabledFromHost`
      // 只写 plugin 与带 entryId 的行，这两类永远 `continue`）。
      // 2026-12-17 A/B 实测：force:true 有 344 行 boolean，force:false 复用后 328 行变 null；
      // 那 26 条 panel 行根本不在宿主可答范围内——“宿主可答”这个说法我当时就猜错了。
      // `inventory()` 返回的是**对象** `{skills, mcp, plugins}`，不是数组 ——
      // 直接 `for (const r of inventory())` 会报 TypeError，而如果再用空 catch 吞掉，
      // 就会变成「每一行都查不到」的静默失败（2026-12-17 就是这么写错一次的：
      // 探针里三类行全回 undefined，看上去像“本来就没有值”）。
      // 失败也不静默：写进 result.enabledCorrection，跟 correctEnabledFromHost 同一套口径。
      let fresh = null
      const freshEnabled = (row) => {
        if (!fresh) {
          fresh = new Map()
          try {
            const inv = readInventory()
            for (const list of [inv.skills, inv.mcp, inv.plugins]) {
              for (const r of list || []) fresh.set(`${r.kind}\u0000${r.name}`, r.enabled)
            }
          } catch (e) {
            result.enabledCorrection = `复用行重读 inventory 失败，enabled 保持未知：${String(e?.message ?? e)}`
          }
        }
        const v = fresh.get(`${row.kind}\u0000${row.name}`)
        return typeof v === 'boolean' ? v : undefined
      }
      const rows = (last.rows || []).map((row) => {
        const { enabled, readOnlyReason, ...rest } = row
        if (hostAnswers(row)) return rest
        const v = freshEnabled(row)
        if (v !== undefined) rest.enabled = v
        return rest
      })
      const revived = { ...last, rows }
      await correctEnabledFromHost(revived, ctxOrNull)
      return {
        ...revived,
        // 让调用方（面板、命令、tool）都能看出这是复用来的，以及它有多旧。
        cachedResult: true,
        cacheAgeSeconds: Math.round(age / 1000),
        reuseWindowMinutes: Math.round(reuseMs / 60_000),
      }
    }
  }

  const inv = inventory()
  const scoped = {
    ...inv,
    mcp: type === 'all' || type === 'mcp' ? inv.mcp : [],
    skills: type === 'all' || type === 'skill' ? inv.skills : [],
    plugins: type === 'all' || type === 'plugin' ? inv.plugins : [],
  }
  const result = await runAudit(scoped, {
    force,
    ttlMs: Math.max(5, Number(cfg.cacheTtlMinutes) || 360) * 60_000,
    maxGithub: Math.max(0, Number(cfg.githubBudgetPerRun) || 20),
    maxSourceLookups: Math.max(0, Number(cfg.sourceLookupBudgetPerRun) || 400),
    // 网页搜索：来源反查的第 2.7 档（skills.sh 没收录时的唯一通道）。
    // 取不到就是 null，`lib/skill-source.js` 会把它当「这台机器没有可用的搜索服务」
    // 报成 unreachable，而不是「搜了没有」。
    webSearch: webSearchOf(ctxOrNull),
    // 并发路数。1 = 退回落单线程（排查问题时用）。
    concurrency: Math.max(1, Math.min(16, Number(cfg.concurrency) || 8)),
    // 进度回调：342 行串行要跑约 4 分钟，没有它面板只能显示「检查中…」，
    // 而「在跑」与「卡死」在界面上完全一样（用户就是这样报「过了很久也没反应」的）。
    onProgress,
  })
  // 记住这一轮到底是哪个范围。`doAudit` 开头的复用层要靠它判断「上次那份结果
  // 能不能回答这次的问题」—— type=mcp 的结果只有 MCP 行，拿来当 type=all 用
  // 会把 skill/plugin 整段丢掉，那是数据缺失而不是缓存命中。
  result.auditType = type
  await correctEnabledFromHost(result, ctxOrNull)

  return finaliseAudit(result)
}

/**
 * 用宿主 `listPlugins()` 的活状态校正 rows 里的 `enabled` / `entryId` / `readOnlyReason`。
 *
 * 为什么必须校正：`lib/inventory.js` 读的是**文件**（bundle 的 cordis.patch.yml +
 * 面板 registry.json）。但真正生效的是 compose 之后的结果 —— profile
 * `cordis.patch.yml` 里的 override 会盖掉 bundle 的出厂值。一个用户停用过的 MCP，
 * 在文件里仍是 `disabled: false`，面板会显示「在跑」、按钮写着「停用」，
 * 点了只是再写一遍同样的 disabled:true。
 *
 * 宿主 `listPlugins()` 给的 `enabled` 才是活的那一份（PluginInventoryEntry 读的是
 * 运行中的 fiber）。拿不到就保持文件值 —— 那是「读不到权威来源」的诚实降级，
 * 不是猜一个值。
 *
 * **必须是独立函数**：整轮结果复用（doAudit 开头那段）会跳过 `runAudit`，如果不
 * 把校正一起跑一遍，复用来的行就会带着**上一次审计时**的 `enabled` —— 用户在别处
 * 停用了某个 MCP，面板却继续显示「在跑」。门禁
 * `doAudit: 有 pm 时把 enabled 校正进 rows（xerj→false）` 抓到的正是这种情况。
 */
async function correctEnabledFromHost(result, ctxOrNull) {
  const pm = pluginManagerOf(ctxOrNull)
  if (!pm || typeof pm.listPlugins !== 'function') return result
  try {
    const live = await pm.listPlugins()
    //
    // 匹配必须两个 id 空间都试，且**不能按 moduleName 兜底**。两条都是真机踩出来的
    // （2026-12-11，plugins-probe.json 263 行实测）：
    //
    //   1. 清单行的 entryId 是 **patchId**（`mcp-xerj`），而宿主 listPlugins()
    //      给的是 **loader entryId**（`include:mcp-xerj`）。只按 entryId 查，恒 miss。
    //   2. 4 条原生 MCP 行的 moduleName **全都是** `@deepseek-ai/dsh-mcp-client` ——
    //      它们是同一个模块的多个 loader 实例。按 moduleName 建索引时后写覆盖先写，
    //      最后只剩下 `mcp-drawio` 那一条，于是 xerj/restack/context-mode 全被标成
    //      drawio 的 enabled。**这个覆盖是静默的，不会报错。**
    //
    // 所以索引一律用「patchId → 行」与「entryId → 行」两张表，查的时候两者都试。
    const byPatchId = new Map()
    const byEntryId = new Map()
    for (const p of live || []) {
      if (!p) continue
      if (p.patchId) byPatchId.set(p.patchId, p)
      if (p.entryId) byEntryId.set(p.entryId, p)
    }
    // plugin 行没有 entryId（它们的 id 是包名），上面两张表对它们恒 miss。
    // 用 moduleName 兜底，但**只认唯一匹配**：本机实测 @deepseek-ai/dsh-agent-preset
    // 出现 8 次、dsh-mcp-client 4 次、dsh-tool-subagent 3 次、
    // dsh-session-query-sqlite 2 次 —— 后写覆盖先写会让多条行共享同一个 enabled，
    // 而且不会报错。有歧义就不写，保持 null：面板显示「未知」，按钮照样能点。
    const moduleCount = new Map()
    for (const p of live || []) {
      if (!p || !p.moduleName) continue
      moduleCount.set(p.moduleName, (moduleCount.get(p.moduleName) || 0) + 1)
    }
    const byModuleName = new Map()
    for (const p of live || []) {
      if (!p || !p.moduleName) continue
      if (moduleCount.get(p.moduleName) === 1) byModuleName.set(p.moduleName, p)
    }
    for (const row of result.rows || []) {
      let hit = (row.entryId && (byPatchId.get(row.entryId) || byEntryId.get(row.entryId))) || null
      if (!hit && row.kind === 'plugin') hit = byModuleName.get(row.name) || null
      if (!hit) continue
      if (typeof hit.enabled === 'boolean') row.enabled = hit.enabled
      // 有 patchId 就写 patchId：它是**写 patch 的键**，也是面板回传给 /toggle 的东西。
      // 没有 patchId（management-required 等）就保留 loader entryId 供展示。
      if (hit.patchId) row.entryId = hit.patchId
      else if (hit.entryId && !row.entryId) row.entryId = hit.entryId
      // readOnlyReason 是宿主明说「这行改不了」的地方。带上它，
      // 面板就能在按钮上直接说明白，而不是等用户点了才报错。
      if (hit.readOnlyReason) row.readOnlyReason = hit.readOnlyReason
    }
    //
    // bundle 级插件要单独查一次 `listBundles()` —— `listPlugins()` **不覆盖它们**。
    // 2026-12-17 真机：5 条 plugin 行恒为 enabled:null，而宿主明明白白知道答案：
    //   @local/xerj-mcp / @local/re-stack-mcp  enabled=true
    //   @next-ai-drawio/dsh / dsh-purge-community  enabled=false
    // 它们的 `listPlugins()` 条目根本不存在（bundle 的 patch 行才有 entryId），
    // 而按 moduleName 兜底同样 miss（bundle 名 ≠ 它插入的行的 moduleName：
    // `@local/xerj-mcp` 的包名与行 moduleName `@deepseek-ai/dsh-mcp-client` 完全不同）。
    // 所以两张表都查不到的行，必须再按**包名**问一次 listBundles。
    //
    // 只对 `kind==='plugin'` 且**尚未拿到 boolean** 的行做，且只认唯一匹配：
    // bundle 名是包名，一个包里可以有多行，但**一行只属于一个包**，重名会让
    // 后写覆盖先写。宁可留 null（面板显示「未知」）也不写错的开关状态。
    if (typeof pm.listBundles === 'function') {
      let byBundleName = null
      for (const row of result.rows || []) {
        if (row.kind !== 'plugin' || typeof row.enabled === 'boolean') continue
        if (!byBundleName) {
          byBundleName = new Map()
          const count = new Map()
          let bundles = []
          try { bundles = (await pm.listBundles()) || [] } catch (e) {
            result.enabledCorrection = `listBundles 失败，bundle 级 enabled 保持未知：${String(e?.message ?? e)}`
            bundles = []
          }
          for (const b of bundles) {
            if (!b || !b.name) continue
            count.set(b.name, (count.get(b.name) || 0) + 1)
          }
          for (const b of bundles) {
            if (!b || !b.name) continue
            if (count.get(b.name) === 1) byBundleName.set(b.name, b)
          }
        }
        const b = byBundleName.get(row.name)
        if (!b) continue
        if (typeof b.enabled === 'boolean') row.enabled = b.enabled
        // bundle 没有 patchId（它是包，不是 patch 行）；`/toggle` 走 setBundleEnabled(包名)，
        // 而面板回传的正是这一行的 name。`removable:false` 的包宿主会拒绝卸载，
        // 把它写进 readOnlyReason，按钮就能提前说明白。
        if (b.readOnlyReason && !row.readOnlyReason) row.readOnlyReason = b.readOnlyReason
        else if (b.removable === false && !row.readOnlyReason) row.readOnlyReason = 'management-required'
      }
    }
  } catch (e) {
    result.enabledCorrection = `listPlugins 失败，enabled 取文件值：${String(e?.message ?? e)}`
  }
  return result
}

/**
 * 把 runAudit 的原始结果收尾成「给人和给定时任务看的那一份」，并落盘。
 *
 * 抽成函数是因为这三件事必须原子：改状态 → 重算 tally → 覆盖 lib/update.js 里
 * 存下的快照。它们曾经分散在两处、且落盘那行在 lib/update.js:425，比状态改写早，
 * 于是 2026-12-09 实测出现：内存里 rust-anything 是 blocked，磁盘上却仍是
 * state:'outdated' + remedy.auto:'npm-global'（命令 `npm i -g rust-anything@latest`），
 * tally 也还是 outdated=3。auto_update_report 读的正是那个文件，所以照着报告干活
 * 的人或下一轮定时任务会把封禁完全绕过去 —— 账面正常，能力未生效。
 *
 * 判据：被挡住的东西必须在它自己被发现的地方显示为被挡住。只改内存返回值不算。
 */
export function finaliseAudit(result) {
  // 已知坏版本必须从「可更新」里摘出来，否则自动更新会一遍遍去装同一个坏包。
  // 不是把它藏起来：状态改成 blocked，note 说明为什么，remedy 去掉 ——
  // 「不再自动尝试」与「看不见」是两件事，这里只做前者。
  const bad = loadBadVersions()
  for (const row of result.rows || []) {
    if (row.state !== 'outdated' || !row.latest) continue
    const rec = bad[`${row.name}@${row.latest}`]
    if (!rec) continue
    row.blockedVersion = row.latest
    row.state = 'blocked'
    row.note = `已知坏版本：${rec.reason}（试过 ${rec.attempts} 次，首次 ${String(rec.firstSeenAt).slice(0, 10)}）` +
      (rec.missingPlatformPackages?.length ? `；缺少 ${rec.missingPlatformPackages.join(', ')}` : '') +
      '。已停止自动尝试；上游修好后删掉 bad-versions.json 里对应条目即可恢复。'
    row.remedy = null
  }
  // tally 必须跟着重算：上面的状态改写发生在 runAudit 内部统计之后，
  // 不改就会报「outdated=3」而实际只有 2 条能升。
  const tally = {}
  for (const r of result.rows || []) tally[r.state] = (tally[r.state] || 0) + 1
  result.tally = tally
  // 现在才落盘：盖掉 lib/update.js 保存的那一份改写前快照。
  saveLastAudit(result)
  return result
}

async function doApply(result, cfg, { confirm, only, dryRun, kinds = null, host = null }) {
  const allow = new Set((cfg.autoApplyAllow || []).map(String))
  const kindSet = Array.isArray(kinds) && kinds.length ? new Set(kinds.map(String)) : null
  const targets = []
  const manual = []
  const heldByKind = []
  // 被坏版本台账挡住的条目必须单独报出来：不加这段，它们在 applied / manual / heldByKind
  // 里全都不出现，看上去像「根本不存在这个包」，而真相是「它被我们主动按住了」。
  const heldByBlocked = []
  // 「上游确实有新版本、但没有安全自动路径」的条目（本地 git checkout、裸二进制）。
  // 必须与 manual（有命令可转）分开，否则面板无法区分「去跑这条命令」与「这个没法代跑」。
  const needsManualStep = []
  for (const r of result.rows) {
    if (r.state === 'blocked') {
      if (!only || !only.length || only.includes(r.name)) {
        heldByBlocked.push({ name: r.name, kind: r.kind, from: r.local, to: r.latest, blockedVersion: r.blockedVersion, reason: r.note })
      }
      continue
    }
    if (r.state !== 'outdated') continue
    if (only && only.length && !only.includes(r.name)) continue
    if (allow.size && !allow.has(r.name)) continue
    const auto = r.remedy?.auto
    // uv-git / venv-pip-git 是 GitHub 直装的两种落盘形态（见 update.js 的 remedyFor）：
    // 命令固定为 `uv tool install --force <codeload tarball>` 或
    // `<venv python> -m pip install --upgrade --no-deps <codeload tarball>`，
    // 仍由下面的 `_pkgCommandAllowed` 正则做二次校验，这里只是放行进入校验。
    // 判据只能有一份：与面板共用 update.js 的 isAutoShaped。
    // 旧写法在这里硬编码一份、面板又用 autoKind !== null 自己算一份，
    // auto === 'never' 时两边结论相反 —— 面板给按钮，这里静默丢弃。
    const safeShaped = isAutoShaped(auto)
    if (safeShaped) {
      // kinds 只由定时任务传入（cfg.autoApplyKinds）。手动 confirm:true 不限类别 ——
      // 那时有人看着，命令形态本身已经保证了安全边界。
      if (kindSet && !kindSet.has(r.kind)) {
        heldByKind.push({ name: r.name, kind: r.kind, from: r.local, to: r.latest, how: auto, reason: 'autoApplyKinds 未包含该类别' })
        continue
      }
      targets.push(r)
      continue
    }
    if (r.remedy?.command) {
      manual.push({ name: r.name, kind: r.kind, from: r.local, to: r.latest, command: r.remedy.command, caveat: r.remedy.caveat })
      continue
    }
    // 第三种结局：既不能代跑、也没有命令可转。实测（2026-12-11）：auto === 'never'
    // 且 command === null 的条目（本地 git checkout / 裸二进制）旧写法下三个列表都不进，
    // 真机点「更新」返回「没有处于 outdated 的条目」—— 而那一行明明就是 outdated。
    // 这句谎要买单，所以单独立一个列表，原样报出来。
    needsManualStep.push({
      name: r.name, kind: r.kind, from: r.local, to: r.latest,
      why: r.remedy?.caveat || '上游存在更新，但这台机器上只能人工升级',
    })
  }
  if (!targets.length) {
    return {
      applied: [],
      manual,
      ...(needsManualStep.length ? { needsManualStep } : {}),
      ...(heldByKind.length ? { heldByKind } : {}),
      ...(heldByBlocked.length ? { heldByBlocked } : {}),
      skipped: manual.length || heldByKind.length || heldByBlocked.length || needsManualStep.length
        ? `${manual.length + heldByKind.length + heldByBlocked.length + needsManualStep.length} 条可更新，但都不在本次允许的自动执行范围内（见 manual / heldByKind / heldByBlocked / needsManualStep）`
        : '没有处于 outdated 的条目',
    }
  }

  // ── 每轮条数上限：只给**定时任务**用，不给用户点按钮时用 ────────────
  //
  // 2026-12-15 真机：15 条 outdated 里有 7 条进 overflow，用户看到「会升级 3 条」
  // 而屏幕上是 15 行「可更新」—— 要点 5 次才轮完。`autoApplyMax` 的用途是
  // 「无人值守时一轮最多动几条」（限速、限制爆炸半径），手动 confirm:true 有
  // 人在旁边看着，逐条决定本来就是他要的语义，再套这个上限就是把限速当成功能。
  //
  // 判据只能是 `kinds`：它**只由定时任务传入**（见上方「手动调用不限类别」那段
  // 与本函数头部 `kindSet`），所以 `kindSet === null` 恰好等于「人工触发」。
  // 比另加一个 `interactive` 参数可靠 —— 那个参数漏传时会静默退回旧行为。
  const limit = kindSet ? Math.max(1, Number(cfg.autoApplyMax) || 3) : targets.length
  const planned = targets.slice(0, limit)
  const overflow = targets.slice(planned.length).map((r) => r.name)
  if (dryRun || !confirm) {
    return {
      dryRun: true,
      wouldRun: planned.map((r) => ({
        name: r.name, kind: r.kind, from: r.local, to: r.latest,
        how: r.remedy.auto, command: r.remedy.command, risk: r.remedy.risk, caveat: r.remedy.caveat,
      })),
      manual,
      ...(needsManualStep.length ? { needsManualStep } : {}),
      ...(heldByKind.length ? { heldByKind } : {}),
      ...(heldByBlocked.length ? { heldByBlocked } : {}),
      overflow,
      // 这句曾经写「传 confirm:true 才会真正执行」——在 **HTTP 通道上没有任何调用方能传**。
      // bridge 的 rejectUnknownKeys 只放行 names/type/dryRun，confirm 会被当未知字段拒掉；
      // 面板与 agent 工具各走一条路：
      //   · 面板（/api/dsh-auto-update/apply）：去掉 dryRun 就是真执行（actions.applyInner
      //     里写的是 confirm: dryRun === true ? false : true），不需要 confirm；
      //   · 工具（auto_update_apply）：confirm:true。
      // 2026-12-16 真机：按旧文案传 confirm:true 直接回 unknown field(s): confirm，
      // 而删掉 confirm 反而是真升级的路径 —— 文案把用户推向失败，还掩盖了真路径。
      hint: '这是试运行，什么都没执行。去掉 dryRun 才是真执行（面板点「全部升级」即可）；'
        + '工具调用用 auto_update_apply(confirm:true)。本通道不接受 confirm 字段。',
    }
  }

  const applied = []
  for (const r of planned) {
    const startedAt = Date.now()
    let res
    // ── 执行前复检：审计快照里的 local 可能已经过时 ──────────────────────────
    //
    // 事故（2026-12-10 收据）：dsh-free-search 在 17:04:54 从 1.0.6 升到 1.0.7
    // （`verification.actual: "1.0.7"`），27 秒后的 17:05:21 又升了一次，
    // 收据的 `from` 仍是 **1.0.6**、耗时 80196ms。也就是说：本来已经最新，
    // 却又跑了一遍 80 秒的 pnpm。
    //
    // 根因：`from: r.local` 直接取自审计行的快照，而 doApply 不重新探测。
    // 面板上的「可更新」是几分钟前的结论 —— 用户点一次、等两分钟、再点一次，
    // 就重复执行。这不是重复扣钱的问题，是**把一次已经成功的升级报成又一次升级**，
    // 而用户看到的是「更新暂未完成」，因为市场那边此刻已经是最新。
    //
    // 判据：本地已经是 latest（或比 latest 更新）就跳过，并把结论写进 applied，
    // 而不是静默丢弃 —— 「为什么没执行」必须能被看到。
    if (r.kind !== 'skill' && r.local && r.latest) {
      const fresh = probeLocal({ ...r, kind: r.kind }, null)
      const nowLocal = fresh?.local ?? null
      if (nowLocal && nowLocal === r.latest) {
        // 结构必须与下面真正执行过的 entry 一致：面板按 `verified`/`ok` 渲染，
        // 形状不同会让它把这一条当成「没有结果」而漏显示。
        const entry = {
          name: r.name, kind: r.kind, from: nowLocal, to: r.latest,
          how: r.remedy?.auto ?? null,
          ok: true,
          skippedBecause: 'already-latest',
          verification: { installed: true, expected: r.latest, actual: nowLocal, via: fresh?.via ?? null },
          note: `执行前复检：本地已是 ${nowLocal}（审计快照记的是 ${r.local}），无需再升 ` +
            '—— 快照过时通常是因为上一次升级刚完成，或市场/其它入口已经升过。',
          ms: Date.now() - startedAt,
        }
        appendReceipt({ action: 'upgrade', ...entry })
        applied.push(entry)
        continue
      }
    }
    if (r.remedy?.auto === 'skillhub-zip') {
      if (!cfg.allowSkillOverwrite) {
        res = { ok: false, error: '技能覆盖安装需要 config.allowSkillOverwrite=true 才会执行（会覆盖本地改动）' }
      } else {
        // namespace 必须跟着走：同一个 slug 在市场上有多个身份（各版本不同），
        // 只传 slug 时服务端会自己挑一个 —— 那等于「装了什么不由我们决定」。
        res = await installSkillFromHub({
          slug: r.slug || r.name,
          targetDir: r.dir,
          version: r.latest,
          namespace: r.remedy.namespace || null,
        })
      }
    } else if (r.remedy?.auto === 'skill-raw') {
      // skill 的「已知 repo+path、正文确已更新」形态。
      //
      // 2026-12-12 真机：30 条 outdated 里 25 条 skill 全是 auto:'never'，
      // 检测得出、一条也执行不了 —— 用户原话就是「目前没有自动更新功能」。
      // 判据侧（lib/update.js 的 delta>容差 分支）现在产出 auto:'skill-raw'
      // 并带 repo/path；这里负责落地。
      //
      // 三个安全边界（与 skillhub-zip 的差异）：
      //   ① 只写 SKILL.md 一个文件，同目录下用户放的其它文件不受影响；
      //   ② 覆盖前把原文改名 SKILL.md.bak-<stamp>，可一键改回（不是 rm）；
      //   ③ 归一后与本地逐字相同就跳过，不为了「写入成功」而写盘。
      const repo = r.remedy?.repo || null
      const path = r.remedy?.path || null
      const describe = (e) => (e && (e.message || e.code)) ? String(e.message || e.code) : String(e)
      if (!repo || !path) {
        res = { ok: false, error: `skill-raw 需要 repo 与 path，实际 repo=${repo} path=${path}` }
      } else {
        // `findSkillDir` 来自 lib/actions.js 的闭包（它要 deps.skillRoots()），
        // 由调用点通过 host 注入。doApply 是顶层函数，看不到 apply() 里的
        // `actions` 局部量 —— 直接写 `actions.findSkillDir` 会在真执行时
        // ReferenceError: actions is not defined（2026-12-12 真机）。
        const findSkillDirFn = host?.findSkillDir || null
        const dir = typeof findSkillDirFn === 'function' ? findSkillDirFn(r.name) : null
        if (!dir) {
          res = { ok: false, error: `找不到 skill 目录：${r.name}（无法确定往哪儿写）` }
        } else {
          const md = join(dir, 'SKILL.md')
          if (!existsSync(md)) {
            res = { ok: false, error: `${dir} 下没有 SKILL.md（宿主本来就不会扫描它）`, dir }
          } else {
            let localBody = ''
            try {
              localBody = readFileSync(md, 'utf8')
            } catch (e) {
              localBody = null
              res = { ok: false, error: `读不了 ${md}：${describe(e)}`, dir, file: md }
            }
            if (localBody !== null) {
              // 走 lib/skill-source.js 的同一条取正文链路：raw 优先、有 token 时
              // 才用 api-contents 兜底，并带三轮退避 —— 那条链路的参数是实测标定的
              // （raw.githubusercontent.com 对本机 Node 会按时间窗口掐线），
              // 不要在这里另写一份 fetch。
              let fetched = null
              try {
                fetched = await fetchCandidateBodyDetailed({ repo, path })
              } catch (e) {
                fetched = { body: null, reason: describe(e) }
              }
              const upBody = fetched?.body ?? null
              if (!upBody) {
                res = {
                  ok: false,
                  error: `取不到上游 ${repo}/${path} 的正文（${fetched?.reason || 'unknown'}）`,
                  dir, file: md,
                }
              } else if (normalizeSkillBody(upBody) === normalizeSkillBody(localBody)) {
                // 与判定阶段判 current 用的是同一个归一函数：否则会出现
                // 「审计说 outdated、执行说没变」的分裂，用户没法判断信谁。
                res = {
                  ok: true, skipped: true, skippedBecause: 'already-latest',
                  note: `上游 ${repo}/${path} 的正文与本地 SKILL.md 归一后逐字相同，无需写入`,
                  dir, file: md,
                }
              } else {
                const stamp = new Date().toISOString().replace(/[:.]/g, '-')
                const backup = join(dir, `SKILL.md.bak-${stamp}`)
                try {
                  copyFileSync(md, backup)
                  writeFileSync(md, upBody, 'utf8')
                  // **写完必须回读**，而不是信 writeFileSync 没抛异常。
                  // 这条 sha 是 verifyInstalled 的期望值来源：没有它，那边只能拿
                  // `r.latest`（一个 commit 短 sha）去和正文 sha256 比，两者永不相等，
                  // 于是每一次成功的 skill 更新都被记成 not-installed
                  // （2026-12-14 真机就卡在这里，文件写对了、UI 显示失败）。
                  const shaOf = (t) => createHash('sha256').update(normalizeSkillBody(t), 'utf8').digest('hex')
                  let readback = null
                  let readbackErr = null
                  try { readback = readFileSync(md, 'utf8') } catch (e) { readbackErr = String(e?.code || e?.message || e) }
                  const wantSha = shaOf(upBody)
                  const gotSha = readback === null ? null : shaOf(readback)
                  const written = Boolean(gotSha) && gotSha === wantSha
                  res = {
                    ok: written, via: 'skill-raw', dir, file: md, backup,
                    verifiedSha: wantSha,
                    ...(written ? {} : {
                      error: readbackErr
                        ? `写后回读失败（${readbackErr}）：${md}`
                        : `写后回读的正文与上游不一致（期望 ${wantSha.slice(0, 12)}，实际 ${gotSha ? gotSha.slice(0, 12) : '读不到'}）`,
                    }),
                    note: written
                      ? `已用上游 ${repo}/${path} 的正文覆盖 SKILL.md 并回读校验（sha256 ${gotSha.slice(0, 12)}）；原文备份在 ${backup}` +
                        '（改回只需把它 rename 成 SKILL.md）。下一次技能目录刷新即生效，不需要重启 DSH。'
                      : `已写入 ${md}，但回读校验未通过；原文备份在 ${backup}`,
                  }
                } catch (e) {
                  res = { ok: false, error: `写 ${md} 失败：${describe(e)}`, dir, file: md, backup }
                }
              }
            }
          }
        }
      }
    } else if (r.remedy?.auto === 'plugin-manager') {
      // 插件走宿主自己的 PluginManager.updateBundle：它持有 profile 写锁、用 pnpm 按
      // pnpm-lock 落地、HMR 下先移除目标再装、失败回滚（src/index.ts:738-800）。
      // 这是唯一不破坏 profile 的插件升级路径；绕开它去 npm i 会与 pnpm 的目录布局打架。
      if (!host?.pluginManager) {
        res = { ok: false, error: '宿主没有暴露 pluginManager 服务（该 profile 未加载 @deepseek-ai/dsh-plugin-manager）' }
      } else if (typeof host.pluginManager.updateBundle !== 'function') {
        res = { ok: false, error: 'pluginManager.updateBundle 不可用' }
      } else {
        // profile 里只要有一个「浮动 URL 依赖」，pnpm 每次 install 都会重新 HEAD 那个
        // 直链。2026-12-09 实测：dsh-purge-community 指向
        // releases/latest/download/*.tgz，GitHub release-assets 抖动 → pnpm 三次退避
        // 耗尽 → 整次 updateBundle 以 fetch failed 收场，而被升级的那个包根本没参与
        // （它的 tarball 早下完了）。这类失败是**瞬时**的，重试一次就能过 —— 上面同
        // 一批里 cost-meter / mnemon 第一次全失败、30 秒后原样重跑全成功，就是这个。
        const transient = transientNetwork
        const attempt = async () => {
          const u = await host.pluginManager.updateBundle(r.name, r.latest)
          const inner = u?.result || {}
          return {
            ok: inner.changed === true && inner.application !== 'failed',
            from: u?.from ?? r.local, to: u?.to ?? r.latest, step: u?.step,
            application: inner.application, stage: inner.stage,
            ...(inner.error ? { error: inner.error.diagnostic || inner.error.code || String(inner.error) } : {}),
            ...(u?.restore ? { rollback: u.restore.application } : {}),
          }
        }
        try {
          res = await attempt()
          // HMR 嵌套是宿主的设计约束，不是命令失败：热重载后 apply() 在 HMR 事务里
          // 被调用，ALS 上下文穿过 setTimeout 让定时轮继承了它 → updateBundle 被
          // runExclusive 立刻拒绝（2026-12-10 22:00:31 真实收据）。
          // 先试一次剥离后的重跑（resource 若在 boot 期创建就是干净的），
          // 仍失败则如实归类，不再当「网络问题」误导下一个人。
          if (!res.ok && /HMR transactions cannot be nested|HMR is disposed/i.test(String(res.error))) {
            res = await runDetached(attempt).catch((e) => ({ ok: false, error: String(e?.message || e) }))
            if (!res.ok) res.hmrNested = true
          }
          if (!res.ok && transient(res.error)) {
            res = { ...(await attempt()), retriedAfterTransient: true }
          }
        } catch (err) {
          const m = err?.message || String(err)
          if (transient(m)) {
            try { res = { ...(await attempt()), retriedAfterTransient: true } }
            catch (e2) { res = { ok: false, error: `updateBundle 抛错（重试后仍失败）：${e2?.message || e2}` } }
          } else {
            res = { ok: false, error: `updateBundle 抛错：${m}` }
          }
        }
        // HMR 嵌套要单独标出来：否则这条会被当成「命令失败」重试三次然后静默放弃。
        if (!res.ok && /HMR transactions cannot be nested/i.test(String(res.error))) {
          res.blockedBy = 'hmr-nesting'
          res.hint = '插件升级被宿主的 HMR 事务保护挡住了：热重载本插件后，定时任务继承了 HMR 的 ' +
            'AsyncLocalStorage 上下文，宿主 runExclusive 会拒绝任何 updateBundle（"transactions cannot be nested"）。' +
            '不是包的问题、也不是网络问题。解法：重启 DSH 让本插件在启动期装载（那时不在 HMR 事务里），' +
            '或在面板「插件 → 版本」里点升级（走宿主自己的 UI 路径）。MCP / skill 不受影响。'
        }
        // 失败时把「谁拖垮了这次 install」讲明白：否则下一个人会去查被升级的包。
        if (!res.ok && res.stage === 'remove' && transient(res.error)) {
          const floating = floatingUrlDeps()
          res.blockedBy = 'transient-network'
          res.hint = floating.length
            ? `pnpm 在解析 profile 时对浮动 URL 依赖 ${floating.join(', ')} 发 HEAD 被重置/超时，重试一次仍不过。这与被升级的 ${r.name} 无关；把它钉到具体版本（改成 .../download/v1.7.25/<file>.tgz）后这类失败就消失。`
            : 'pnpm 在解析 profile 依赖时网络被重置/超时，重试一次仍不过。稍后重跑即可，与被升级的包无关。'
        }
      }
    } else if (r.remedy?.auto === 'venv-pip-git') {
      // ── GitHub 直装进普通 venv：走「原地换包」，不走 pip ──────────────────
      //
      // 实测（2026-12-11，`C:\Users\20484\tools\re-venv` 的 re-audit）：
      //   pip install --upgrade --force-reinstall --no-deps --no-cache-dir \
      //       https://codeload.github.com/TLSRUF/re-audit/tar.gz/HEAD
      // 写完 `Scripts/re-audit-mcp.exe` 时必撞
      //   `[WinError 32] 另一个程序正在使用此文件，进程无法访问`，
      // 然后 **回滚**（`Rolling back uninstall of re-audit`），direct_url 停在旧 commit。
      // 而且「先杀进程再装」结构上赢不了：DSH 在 1 秒内重生 MCP，pip 装一次要 218 秒。
      //
      // `Scripts/*.exe` 只是 pip 生成的 46080 字节通用 launcher，字节由
      // `(entry name, target)` 决定，与包内 .py 内容无关；实测上游 entry 映射
      // 与本地逐字相同（`re-audit-mcp = re_audit.mcp_server:run`）。所以那次重写
      // 是纯粹多余的 —— 撞锁的正是它。而 `.py` 不受占用影响（运行中进程只占 exe 映像）。
      //
      // lib/inplace-git.js 因此只替换 site-packages 里的文件、更新 RECORD 与
      // direct_url.json 的 commit，**完全不碰 exe**。entry 映射一旦变化它自己会中止
      // 并给出「先停 DSH 再 pip」的手工命令（那种情况确实需要新 launcher）。
      const m = String(r.remedy.command || '').match(/^"([^"]{1,200})" -m pip install .*?(https:\/\/codeload\.github\.com\/([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)\/tar\.gz\/HEAD)$/)
      if (!m) {
        res = { ok: false, error: '无法从 remedy 命令解析出解释器与仓库坐标，拒绝执行', command: r.remedy.command }
      } else {
        res = await runInplaceGit({ python: m[1], repo: m[3] })
      }
    } else {
      const cmd = String(r.remedy.command || '').trim()
      // 白名单形态（注入面封闭的边界，不是便利）：
      //   npm i -g <pkg>[@latest]
      //   uv tool upgrade <pkg>
      //   uv tool install <pkg>@latest   ← 2026-12-10 加：解版本钉的唯一形态。
      //     uv 对 `==X.Y.Z` 装过的工具，upgrade 会回 "Nothing to upgrade"（exit 0）
      //     永不推进；只有 install <name>@latest 能改写 receipt。两处都限定
      //     [A-Za-z0-9._\-]，不可能出现 ; | & > 等元字符。
      //   <python> -m pip install --upgrade --no-deps <codeload tarball>  ← GitHub 直装
      //   uv tool install --force <codeload tarball>                      ← 同上（uv 形态）
      //     tarball 必须是 https://codeload.github.com/<owner>/<repo>/tar.gz/HEAD，
      //     主机与路径形状都写死在正则里；owner/repo 限 [A-Za-z0-9._-]，
      //     python 路径限无元字符（引号内不含 " 与 shell 元字符）。
      const TARBALL = 'https://codeload\\.github\\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/tar\\.gz/(?:HEAD|[A-Za-z0-9._-]+)'
      const allowed =
        /^(npm\s+(i|install)\s+(-g\s+)?[A-Za-z0-9@/._\-]+(@latest)?|uv\s+tool\s+(upgrade\s+[A-Za-z0-9._\-]+|install\s+[A-Za-z0-9._\-]+@latest))$/.test(cmd)
        || new RegExp(`^uv tool install --force ${TARBALL}$`).test(cmd)
        // --force-reinstall 与 --no-cache-dir 是 GitHub 直装能和 head 对齐的前提
        // （详见 update.js 的 remedyFor 注释）；顺序固定，不接受任意排列。
        || new RegExp(`^"[^"\\r\\n]{1,200}" -m pip install --upgrade --force-reinstall --no-deps --no-cache-dir ${TARBALL}$`).test(cmd)
      if (!allowed) {
        res = { ok: false, error: '命令不在白名单形态内，拒绝执行', command: cmd }
      } else {
        // hintPaths：把**真实可执行路径**交给"释放占用"那一步。
        // 名称不可靠（`reaudit` ↔ `re-audit` ↔ `re-audit-mcp.exe` 三名不同），
        // 只有路径能精确指出「哪个进程在占这个文件」。audit 行带 command 就直接用；
        // 拿不到就让 releaseExecutableLocks 退回按名字猜（旧行为）。
        const hintPaths = typeof r.command === 'string' && r.command ? [r.command] : []
        res = await runPackageCommand(cmd, r.name, hintPaths)
      }
    }
    // ── 判据翻转：命令成功不算成功，实测装上了才算 ─────────────────────────
    // 2026-12-09 rust-anything 事故：`npm i -g` exit 0、"changed 1 package"，
    // 而 5.2.0 的 Windows 平台二进制包从未发布（npm 404）→ 旧 exe 被删、
    // 新 exe 不存在、MCP server 起不来。若只信 exit code，这里会写进收据
    // `ok:true`，下一次审计还会报 outdated（因为 package.json 已是 5.2.0，
    // 反而变 current）—— 「升级成功」把环境弄坏了，而账面上一切正常。
    //
    // ★ 必须把 command/args 一起交出去（2026-12-18 真机事故，reaudit）。
    //
    // 原来这里只传 `{ name, kind }`。而 `verifyInstalled` 的 git 分支要重跑
    // `probeLocal(entry)` 去读 `direct_url.json` 里的新 commit —— 没有 command
    // 就定位不到那个 venv，`gitCommit` 恒为 null，于是退化到「按版本号比」：
    // 拿 `0.1.0`（METADATA 里的 Version，inplace-git 只换源码不重写 METADATA）
    // 去比 `v0.1.1`，必然不等 → 判 `not-installed`。
    //
    // 真机后果：reaudit 的 inplace-git **真的成功了**（8753ede → b554d1f，
    // 9 个文件落地，包 exit 0 能跑），收据却写 `ok:false`，面板于是显示失败，
    // 用户点完等 5 分钟看到「没反应」—— 而东西其实已经装好了。
    // 这是最坏的一类：**把成功报成失败**，用户会反复重装。
    const verified = verifyInstalled(
      {
        name: r.name, kind: r.kind,
        // 判据要用到它才能回到正确的安装根；缺失时 probe 只能四处猜。
        ...(r.command ? { command: r.command } : {}),
        ...(Array.isArray(r.args) && r.args.length ? { args: r.args } : {}),
      },
      r.latest, r, res,
    )
    const finalOk = res.ok && verified.installed
    const verification = !res.ok
      ? { installed: false, expected: r.latest, actual: verified.actual, reason: 'command-failed' }
      : verified
    const entry = {
      name: r.name, kind: r.kind, from: r.local, to: r.latest, how: r.remedy?.auto,
      ...res,
      ok: finalOk,
      verification,
      ...(!finalOk && res.ok ? {
        // 命令成功了但环境没到位 —— 必须显式说出来，否则这就是「假 ok」。
        // 措辞要能自解释：missing-platform-binary 时 expected 与 actual 同为 5.2.0 是正常的
        // （package.json 确实升上去了），坏的是它指向的二进制没落地。写成「期望 X 实际 X」
        // 会让人以为判据写错了，所以按 reason 分开说。
        error: verification.reason === 'missing-platform-binary'
          ? `包已装到 ${verification.actual}，但它依赖的平台二进制缺失（${(verification.missingPlatformPackages || []).join(', ')}）——命令返回成功，实际不可用`
          : verification.reason === 'broken-entry'
            ? `包已装到 ${verification.actual}，但入口文件不存在（bin 指向的文件缺失）——命令返回成功，实际不可用`
            : `安装命令返回成功，但实测未生效（${verification.reason}）：期望 ${verification.expected}，实际 ${verification.actual ?? '读不到'}`,
        ...(verification.missingPlatformPackages ? {
          hint: `该包把二进制放在 optionalDependencies 的平台包里，而 ${verification.missingPlatformPackages.join(', ')} 在本机（${process.platform}-${process.arch}）没有落地。通常是上游没发布这个平台的包，不是网络问题。先回滚到上一个可用版本（npm i -g <pkg>@<旧版本>），或改用其它安装方式；不要留着这个状态，MCP server 会起不来。`,
        } : {}),
      } : {}),
      ms: Date.now() - startedAt,
    }
    appendReceipt({ action: 'upgrade', ...entry })
    // 记住「命令成功但装不成」的版本：否则下一轮审计会再报 outdated、
    // 下一次自动更新会再装一遍，环境每轮坏一次。只记这一类，命令失败不记
    // （网络/占用不是包的错，记下来会永久封杀一个好版本）。
    //
    // 还要排除 `unverifiable-tag-vs-commit`（2026-12-18）：那是**判据自身
    // 无法确认**——上游 release 是 tag 名、本地只有 commit，两者不可比，
    // 而安装命令已经成功。把它记进坏版本台账就是「因为我看不懂，所以封杀它」，
    // reaudit 就是这样被误封的（本地 commit 与上游 head 其实完全一致）。
    // 分不清「装坏了」与「验不了」时，宁可不封禁 —— 下一轮会再试一次，
    // 而误封是只需要一次的永久损伤。
    const unverifiable = verification?.reason === 'unverifiable-tag-vs-commit'
    if (res.ok && !finalOk && verification?.reason
      && verification.reason !== 'command-failed' && !unverifiable) {
      markBadVersion(r.name, r.latest, verification.reason, {
        missingPlatformPackages: verification.missingPlatformPackages,
        platform: `${process.platform}-${process.arch}`,
      })
    }
    applied.push(entry)
  }
  // 「跳过」不算真升过一次，否则会谎报 restartRequired。
  // 用户点了按钮、什么都没装，却被要求重启 —— 下一次重启就没有理由了。
  const anyOk = applied.some((a) => a.ok && !a.skippedBecause)

  // ── 升级成功后，就地修正 `last-audit.json` 里那几行 ─────────────────────
  //
  // 2026-12-18 真机：`chrome-devtools` 点更新 → 等了读秒 → 「没什么反应」，
  // 那一行**还在**，再点更新直接秒完成。
  //
  // 根因不是升级失败，是**升级后的重跑审计命中了复用窗口**：
  //   · 客户端升级完调 `runAudit(false)`（force=false）；
  //   · `doAudit` 的整轮结果复用（reuseResultMinutes 默认 10）发现 4 分钟前
  //     那份快照还在窗口内，于是**原样返回升级前的结果**；
  //   · 那一行自然还是 outdated，用户看到"没反应"；再点一次，doApply 的
  //     执行前复检发现已是最新，秒回「无需重启」—— 这就是"直接完成"。
  //
  // 两种修法里选了**就地修正**而不是"升级后强制 force 重跑一次全量"：
  // 全量实测 5–13 分钟，而升级这个动作**已经知道结果**了 —— `applied[]` 里
  // 带着 `verification.actual`（重跑探针实测到的版本）。拿这个事实去改快照，
  // 与真跑一轮得到的结论**完全等价**，且是即时的。
  //
  // 只改**成功**的条目；失败的保持原样（下一轮还会如实报 outdated）。
  // 改完把 `at` 刷新成现在，这样窗口内再点检查拿到的是修正后的快照。
  if (anyOk) {
    try {
      const last = loadLastAudit()
      const { changed, snapshot } = patchSnapshotAfterApply(last, applied)
      if (changed && snapshot) saveLastAudit(snapshot)
    } catch { /* 修正失败不影响升级结论本身 */ }
  }

  return {
    applied,
    manual,
    ...(needsManualStep.length ? { needsManualStep } : {}),
    // 被类别闸挡下的条目必须原样出现：静默丢弃会让「没做」看起来像「没事」。
    ...(heldByKind.length ? { heldByKind } : {}),
    ...(heldByBlocked.length ? { heldByBlocked } : {}),
    overflow,
    restartRequired: anyOk,
    note: applied.length && applied.every((a) => a.skippedBecause === 'already-latest')
      // 全部跳过时说清楚「没动任何东西」：否则用户以为点了按钮就等于升过了。
      ? '没有执行任何安装：这些条目在执行前复检时已是最新（审计快照过时）。无需重启。'
      : anyOk
        ? '已安装新版本。MCP server 进程与插件代码由宿主持有，必须重启 DSH 才会生效；技能是纯文件，下一次会话读到的就是新内容。'
        : (applied.some((a) => a.blockedBy === 'in-use')
          ? '没装成，但不是命令出错：目标可执行文件正被运行中的 MCP server 占用（旧版本未变动）。关掉该进程或重启 DSH 后重跑即可。'
          : '没有任何条目成功；详见 applied[].error / stderr。'),
  }
}

/**
 * 把「刚装成功的条目」就地写回最后一次审计快照。
 *
 * 单独抽出来是为了**可测**：整段逻辑埋在内联块里时，门禁只能靠跑真 doApply
 * （会触发真实安装）来覆盖，那不现实；导出来之后可以喂假快照与假 applied 直接验。
 *
 * @param {object|null} last - `loadLastAudit()` 的结果（会被修改并返回）。
 * @param {Array<object>} applied - doApply 的 applied[]，每项含 name/kind/ok/verification。
 * @returns {{changed:number, snapshot:object|null}} 改了几行、改后的快照。
 */
export function patchSnapshotAfterApply(last, applied) {
  if (!last?.rows?.length || !Array.isArray(applied)) return { changed: 0, snapshot: last || null }
  const byKey = new Map()
  for (const a of applied) {
    // 只收**成功且没被跳过**的；装成功的判据是验证读到的**实际版本**。
    // 拿不到 actual 就不动那一行 —— 猜一个值会把快照改成假的。
    if (!a?.ok || a.skippedBecause) continue
    const actual = a?.verification?.actual ?? null
    if (actual) byKey.set(`${a.kind}\u0000${a.name}`, String(actual))
  }
  if (!byKey.size) return { changed: 0, snapshot: last }
  let changed = 0
  const rows = last.rows.map((row) => {
    const v = byKey.get(`${row.kind}\u0000${row.name}`)
    if (v === undefined) return row
    if (String(row.local) === v && row.state === 'current') return row
    changed += 1
    // 版本已等于刚装上的那一版且验证通过 → current；remedy 必须一起清掉，
    // 否则面板还会画一个「更新」按钮（那正是用户点下去"直接完成"的原因）。
    return {
      ...row,
      local: v,
      state: 'current',
      latest: row.latest ?? null,
      note: `已于本轮升级到 ${v}（由安装后的实测验证确认）`,
      remedy: null,
    }
  })
  if (!changed) return { changed: 0, snapshot: last }
  const tally = {}
  for (const r of rows) tally[r.state] = (tally[r.state] || 0) + 1
  const now = new Date().toISOString()
  return {
    changed,
    snapshot: {
      ...last,
      rows,
      tally,
      at: now,
      patchedByApply: { at: now, rows: changed },
    },
  }
}

export function apply(ctx, config) {
  const cfg = { ...DEFAULT_CONFIG, ...(config || {}) }
  const log = ctx.logger?.('auto-update') ?? ctx.logger

  const auditTool = {
    name: 'auto_update_audit',
    description:
      '审计 DSH 全局的 MCP / Skill / 插件版本：盘点真实生效位置（含 DSH 原生 cordis.patch.yml 里的 mcp-client 行 —— 市场面板看不见这些），' +
      '逐条判定 current / outdated / local-only / unknown，并给出可执行的升级命令。只读，不安装任何东西。' +
      '本地版本从命令实际指向的实体推出来（package.json / dist-info / --version），不是从面板登记的版本号猜的。' +
      '上游结果缓存 6h；GitHub 匿名限额内串行查询，单次有调用预算。',
    parameters: {
      type: 'object',
      properties: {
        type: { type: 'string', enum: ['all', 'mcp', 'skill', 'plugin'], description: '只审计某一类，默认 all' },
        force: { type: 'boolean', description: '忽略缓存重新查询上游（消耗 GitHub 配额）' },
        detail: { type: 'boolean', description: '返回逐条明细；默认只返回汇总' },
      },
    },
    output: jsonOutput,
    async execute(args = {}) {
      // 与面板共用同一个作业单例：agent 触发的审计与面板触发的**不会并发**，
      // 也不会因为面板正好在跑而让这里凭空多跑一遍 342 行。
      const outcome = await auditJob.run({ force: args.force === true, type: args.type || 'all' })
      if (outcome.error) throw new Error(outcome.error)
      const result = outcome.result
      return args.detail ? lossless(result) : { summary: summarise(result), tally: result.tally, at: result.at, rows: result.rows.length, joined: outcome.joined === true }
    },
  }

  const applyTool = {
    name: 'auto_update_apply',
    description:
      '对审计里处于 outdated 的条目执行升级。默认 dry-run 只返回将要执行的命令；传 confirm:true 才真正跑 npm/uv/宿主 PluginManager。' +
      '只处理包管理器形态（remedy.auto = npm-global / uv-tool / npm-plugin / plugin-manager / skillhub-zip）；link: 目录、裸二进制一律列进 manual 不代跑。每次动作写收据。',
    parameters: {
      type: 'object',
      properties: {
        confirm: { type: 'boolean', description: '真正执行（默认 false = 试运行）' },
        only: { type: 'array', items: { type: 'string' }, description: '只升级这些名字' },
        type: { type: 'string', enum: ['all', 'mcp', 'skill', 'plugin'], description: '先按类别重跑审计再升级，默认 all' },
        force: { type: 'boolean', description: '重跑审计时忽略缓存' },
      },
    },
    output: jsonOutput,
    async execute(args = {}) {
      const outcome = await auditJob.run({ force: args.force === true, type: args.type || 'all' })
      if (outcome.error) throw new Error(outcome.error)
      const result = outcome.result
      // 手动调用不限类别（有人看着）；kinds 只在定时任务里用。
      const out = await doApply(result, cfg, { confirm: args.confirm === true, only: args.only || null, dryRun: args.confirm !== true, host: { pluginManager: pluginManagerOf(ctx), findSkillDir: findSkillDirSafe } })
      // 干净上下文补做：工具调用不在 HMR 事务里，正是定时轮做不了事的地方。
      // 只有确认执行时才消费队列 —— dry-run 不该把待办吞掉。
      if (args.confirm === true) {
        const done = (out.applied || []).filter((a) => a.ok).map((a) => ({ name: a.name, to: a.to }))
        const cleared = dequeuePending(done)
        if (cleared) out.pendingCleared = cleared
        const still = loadPending().items
        if (still.length) out.pending = still
      } else {
        const pend = loadPending().items
        if (pend.length) out.pending = pend
      }
      return lossless(out)
    },
  }

  const reportTool = {
    name: 'auto_update_report',
    description:
      '不联网读取上一次审计结果（含逐条明细）与执行收据。新会话先看这个，避免重复消耗 GitHub 配额。数据目录 $DSH_HOME/auto-update。',
    parameters: {
      type: 'object',
      properties: {
        receipts: { type: 'boolean', description: '同时返回最近的执行收据' },
        limit: { type: 'integer', description: '收据条数，默认 10' },
        rows: { type: 'boolean', description: '返回上次审计的全部逐条明细' },
      },
    },
    output: jsonOutput,
    execute(args = {}) {
      const last = loadLastAudit()
      const lastAudit = last
        ? {
            at: last.at,
            tally: last.tally,
            total: last.total,
            summary: summarise(last),
            ...(args.rows ? { rows: last.rows } : {}),
          }
        : null
      const out = {
        dataDir: DATA_ROOT,
        cacheFile: CACHE_PATH,
        receiptFile: RECEIPT_PATH,
        pendingFile: PENDING_PATH,
        lastAudit,
      }
      // 待办必须无条件报出来：这些是「有新版本、但定时轮被 HMR 挡下」的条目。
      // 不报的话它们会永远躺在 pending.json 里，看起来像「没有可更新的」。
      const pend = loadPending().items
      if (pend.length) {
        out.pending = pend
        out.pendingHint = `${pend.length} 条插件升级被 HMR 事务挡下并排队：${pend.map((x) => `${x.name} ${x.from}->${x.to}`).join(', ')}。` +
          '下一次 auto_update_apply(confirm:true) 会自动补做（工具调用在干净上下文里），或重启 DSH 后由定时轮完成。'
      }
      if (args.receipts) {
        try {
          const raw = readFileSync(RECEIPT_PATH, 'utf8').trim().split(/\r?\n/).filter(Boolean)
          const n = Math.max(1, Math.min(200, Number(args.limit) || 10))
          out.receipts = raw.slice(-n).map((l) => { try { return JSON.parse(l) } catch { return { raw: l } } })
        } catch { out.receipts = [] }
      }
      if (!last) out.hint = '还没有审计记录；调用 auto_update_audit 跑第一次。'
      return lossless(out)
    },
  }

  const searchTool = {
    name: 'skill_market_search',
    description:
      '在市场里按关键词搜技能（补上「市场里搜不到」这一环）。默认查 SkillHub 与 ClawHub 两家。' +
      '⚠ SkillHub 的过滤参数是 keyword（已由本工具处理），ClawHub 的 ?q= 实测不参与过滤，' +
      '所以 ClawHub 结果带 filtered:false —— 那是「按活跃度分页列表」，不能当作「搜到了」。' +
      'SkillHub 分页用 pageSize(1..100)/page，limit 与 offset 被服务端忽略。' +
      '本工具只做检索，不安装；要装某一条用 auto_update_apply（skillhub-zip 形态）或面板安装。',
    parameters: {
      type: 'object',
      properties: {
        query: { type: 'string', description: '关键词，例如 pdf / wireshark / 论文' },
        market: { type: 'string', enum: ['skillhub', 'clawhub', 'all'], description: '默认 all' },
        force: { type: 'boolean', description: '忽略 6h 缓存' },
        pageSize: { type: 'number', description: 'SkillHub 每页条数 1..100（默认 20；服务端 >100 直接 400）' },
        page: { type: 'number', description: 'SkillHub 页码，1 基（默认 1）' },
        sortBy: { type: 'string', enum: ['score', 'downloads'], description: 'SkillHub 排序键。实测只有 score/downloads 有效（sort=/orderBy= 都无效）；不传则用服务端默认相关度' },
      },
      required: ['query'],
    },
    output: jsonOutput,
    async execute(args = {}) {
      const q = String(args.query || '').trim()
      if (!q) return lossless({ ok: false, error: 'query 不能为空' })
      const market = args.market || 'all'
      const cache = loadCache()
      const ttl = Math.max(5, Number(cfg.cacheTtlMinutes) || 360) * 60_000
      const out = { query: q, market }
      if (market === 'skillhub' || market === 'all') {
        const r = await skillhubSearch(q, {
          cache, ttlMs: ttl, force: args.force === true,
          pageSize: args.pageSize ?? 20, page: args.page ?? 1,
          sortBy: args.sortBy ?? null,
        })
        out.skillhub = r.ok
          ? {
            ok: true, total: r.total, count: r.items.length, filtered: true,
            page: r.page, pageSize: r.pageSize, hasMore: r.hasMore, remaining: r.remaining,
            sortBy: args.sortBy ?? null,
            // 同一个 slug 出现多次 = 有多个发布身份。不点出来的话，用户看到 7 条
            // 同名条目只会以为重复，而实际上是「版本号互不相同的不同人发的包」。
            ambiguousSlugs: [...new Set(r.items.map((i) => i.slug))].filter((s) =>
              r.items.filter((i) => i.slug === s).length > 1),
            items: r.items,
          }
          : { ok: false, error: r.error }
      }
      if (market === 'clawhub' || market === 'all') {
        const r = await clawhubSearch(q, { cache, ttlMs: ttl, force: args.force === true })
        out.clawhub = r.ok
          ? { ok: true, count: r.items.length, filtered: false, note: 'ClawHub 的 ?q= 不参与过滤，这是活跃度列表，不是检索结果', items: r.items }
          : { ok: false, error: r.error }
      }
      // 缓存只在真查到东西时才有意义；saveCache 幂等。
      try { saveCache(cache) } catch { /* 缓存写失败不该让检索失败 */ }
      return lossless(out)
    },
  }

  const disposers = [auditTool, applyTool, reportTool, searchTool].map((d) => ctx.tools.register(d))

  // ── HTTP bridge：右侧栏面板的数据与操作通道 ──────────────────────────────
  //
  // 为什么面板需要一条 bridge：它要显示「哪些格该更新」并能点按钮升级/停用/卸载，
  // 而这些都是本插件私有的操作（不属于任何宿主 Remote 命名空间）。具体为什么
  // 选 HTTP 而不是自建 Typert Remote，见 lib/bridge.js 的文件头。
  //
  // `webServer` 是**可选**服务：拿不到就不挂 bridge，工具面完全不受影响。
  // 这符合 practices.md 的「把可选服务放进 ctx.inject，让插件在没有它的
  // profile 里保持不活跃，而不是抛错」。
  // 诊断探针（临时）：把「这一代代码是否被加载、bridge 是否挂上」写进文件。
  // 宿主替换已装包的 JS 模块代需要重启，仅 install_bundle 才有 HMR 快路径 ——
  // 所以必须有一条能区分「代码没加载」与「代码加载了但 webServer 拿不到」的证据。
  //
  // 探针路径必须可重定向，且必须自报「是谁写的」：
  //
  //   1. smoke.mjs 用**假 ctx** 驱动 apply()，那个 ctx 没有 inject，于是探针
  //      写下的 `hasInject:false` 与真实宿主无关 —— 它只是测试替身不完整。
  //   2. 探针文件是**固定路径**，任何一次 smoke 都会覆盖真实宿主的证据。
  //      上述两条合起来曾让「宿主有 inject、bridge 正常」被读成
  //      「0.3.0 去掉了 ctx.inject」——一次完整的误诊。
  //
  // 所以：路径可由 DSH_AU_PROBE_FILE 重定向（smoke 指向临时文件），
  // 并记录 origin，使「测试写的」与「宿主写的」在文件里就能分辨。
  //
  // 2026-12-22 二次修正 —— `origin` 只回答了「有没有设环境变量」，没回答
  // 「这一进程是不是宿主」。实测踩到：一个**不带** DSH_AU_PROBE_FILE 的
  // 一次性插桩脚本（pid 57500）写了 origin:'host'，然后进程退出，留下的
  // 文件与宿主写的一模一样。判断依据不能只有环境变量，还要能验证写者仍在。
  // 所以同时记 `execPath` 与 `ppid`：宿主是 Electron/DSH 主进程，一次性
  // 测试脚本是 node + 一个已消失的父进程，两者在落盘内容上即可区分。
  const PROBE_FILE = process.env.DSH_AU_PROBE_FILE
    || join(homedir(), '.dsh', 'auto-update', 'bridge-probe.json')
  const PROBE_ORIGIN = process.env.DSH_AU_PROBE_FILE ? 'test' : 'host'
  const __probe = (stage, extra = {}) => {
    try {
      mkdirSync(dirname(PROBE_FILE), { recursive: true })
      writeFileSync(PROBE_FILE, JSON.stringify({
        pid: process.pid, stage, at: new Date().toISOString(),
        origin: PROBE_ORIGIN,
        // 写者的身份：`process.execPath` 区分 Electron 宿主与裸 node，
        // `ppid` 让读的人能反查「这个 pid 早就退出了」。
        execPath: process.execPath,
        ppid: process.ppid,
        argv1: process.argv[1] ?? null,
        hasInject: typeof ctx.inject === 'function',
        ...extra,
      }, null, 2))
    } catch { /* 探针失败不影响插件 */ }
  }
  __probe('apply-enter', { hasBridgeImport: typeof makeBridgeRoutes === 'function' })
  // ── 网页搜索服务探针 ────────────────────────────────────────────────
  //
  // 第 2.7 档（网页搜 skill 来源）靠 `ctx.get('web').search` 拿搜索结果。
  // 这条链路有两个会**静默失能**的前提：① 宿主装了 dsh-web 服务；② 有插件往它注册
  // 了 search provider（本机是 dsh-free-search，provider id `ddg`，见
  // `~/.dsh/profiles/desktop/cordis.patch.yml:1975`）。
  //
  // 两者缺一个，第 2.7 档就只会返回 unreachable —— 若不落盘，就分不清
  // 「没装服务」与「装了但没 provider」与「都有但搜索坏了」。
  //
  // 用 `ctx.inject(['web'], ...)` 而不是 `ctx.get`：本插件 apply 可能早于 web 就绪，
  // 同步 get 会稳定拿到 null，把「还没就绪」误记成「没有」。这个 inject 只在服务
  // 存在时才回调，所以它本身**不**能把插件搞挂。
  try {
    ctx.inject(['web'], (wctx) => {
      const out = { pid: process.pid, at: new Date().toISOString() }
      let svc = null
      try {
        svc = (typeof wctx.get === 'function' ? wctx.get('web') : null) ?? wctx.web ?? null
      } catch (e) { out.error = String(e?.message ?? e) }
      out.hasWeb = Boolean(svc)
      out.hasSearch = Boolean(svc && typeof svc.search === 'function')
      try {
        const map = svc?.searchProviders ?? svc?.providers ?? null
        if (map && typeof map.keys === 'function') out.searchProviders = [...map.keys()]
      } catch (e) { out.providersError = String(e?.message ?? e) }
      out.acceptsWebSearchFn = typeof webSearchOf(wctx) === 'function'
      try {
        writeFileSync(join(homedir(), '.dsh', 'auto-update', 'web-probe.json'), JSON.stringify(out, null, 2))
      } catch { /* 探针失败不影响插件 */ }
    })
  } catch (e) {
    __probe('web-probe-failed', { error: String(e?.message ?? e) })
  }
  // ── 一次性诊断：把宿主的真实清单落盘 ──────────────────────────────
  // 目的只有一个：确认「MCP 那一行能不能被宿主开关」。
  //   pluginManager.listPlugins() 给每一行 entryId；只有带 patchId 的行才可写。
  //   读不到 patchId 就说明该行不可控（readOnlyReason 会说为什么），
  //   那时面板上的「关闭」按钮必须诚实地报不可用，而不是弹一个永远失败的错。
  // 不能用 ctx.get('pluginManager') 同步取：本插件的 apply 可能早于它装载。
  // ctx.inject 会等到服务就绪再回调，这正是它的用途。
  try {
    ctx.inject(['pluginManager'], async (pctx) => {
      const out = { at: new Date().toISOString(), pid: process.pid, plugins: [], mcp: [] }
      const pm = (typeof pctx.get === 'function' ? pctx.get('pluginManager') : null) ?? pctx.pluginManager ?? null
      out.hasPm = Boolean(pm)
      try {
        if (pm && typeof pm.listPlugins === 'function') {
          out.plugins = (await pm.listPlugins()).map((p) => ({
            entryId: p.entryId, moduleName: p.moduleName, enabled: p.enabled,
            patchId: p.patchId ?? null, readOnlyReason: p.readOnlyReason ?? null,
          }))
        }
      } catch (e) { out.pluginsError = String(e?.message ?? e) }
      try {
        const mm = (typeof pctx.get === 'function' ? pctx.get('mcpManager') : null) ?? pctx.mcpManager ?? null
        out.hasMcpManager = Boolean(mm)
        if (mm && typeof mm.list === 'function') {
          out.mcp = mm.list().map((m) => ({ name: m.name, enabled: m.enabled, managed: m.managed }))
        }
      } catch (e) { out.mcpError = String(e?.message ?? e) }
      try {
        writeFileSync(join(homedir(), '.dsh', 'auto-update', 'plugins-probe.json'), JSON.stringify(out, null, 2))
      } catch { /* 探针失败不影响插件 */ }
    })
  } catch (e) {
    __probe('plugins-probe-failed', { error: String(e?.message ?? e) })
  }
  // 审计作业单例：**必须建在 inject 之外**，让定时任务、agent 工具、面板
  // 三条路共用同一份「谁在跑」的事实。建在 inject 里的话，定时任务跑的那次
  // 面板看不见，界面就会显示「空闲」而实际正在联网 —— 反之亦然。
  const auditJob = createAuditJob((opts, onProgress) => doAudit(cfg, { ...opts, ctx, onProgress }))

  // `actions` **必须建在 apply() 的外层作用域**，不能建在 inject 回调里。
  //
  // 2026-12-15 真机：auto_update_apply 报 `actions is not defined`。三个使用点里
  // 只有 bridge（同一个 inject 回调内）在作用域内，另外两个 —— applyTool 的
  // execute（:1572 调用时的 `findSkillDir: actions.findSkillDir`）与定时任务的
  // tick（`host: { findSkillDir: actions.findSkillDir }`）—— 都在 apply() 的
  // 直接作用域，只见得到这里。inject 回调是**延迟/条件**执行的（webServer 存在
  // 时才回调），把 actions 建在里面意味着：① 无 webServer 的 profile 里它永远
  // 不存在；② 回调尚未触发的窗口期里它也不存在。两种情况都直接抛 ReferenceError，
  // 而不是「面板不可用」这种可降级的结果。
  //
  // createActions 本身不做 IO（它只是一组闭包），提前建没有副作用。
  let actions = null
  try {
    actions = createActions({
      cfg, ctx, doAudit, doApply, summarise, loadLastAudit, pluginManagerOf,
      auditJob,
      skillRoots: skillRootsOf,
      // MCP 的开关走宿主 pluginManager（loader entry 的 disabled），
      // 不是改 mcp-client 的 config —— 那个 schema 里没有 enabled 字段。
      toggleMcp: (payload) => toggleMcpServer(ctx, payload),
    })
  } catch (e) {
    log?.warn?.(`auto-update: createActions 失败（findSkillDir 等能力降级为不可用）：${e?.message ?? e}`)
  }
  /** 取 findSkillDir；actions 没建起来时返回 null，让 doApply 走「找不到目录」分支而不是抛。 */
  const findSkillDirSafe = (n) => {
    try {
      return typeof actions?.findSkillDir === 'function' ? actions.findSkillDir(n) : null
    } catch { return null }
  }

  // ── 自动更新开关的读写 ────────────────────────────────────────────
  //
  // 逻辑本身在 `lib/config.js`，这里只把宿主对象与**装配快照**绑进去。
  // 之所以搬出去：闭包里的函数无法从外部构造对照，门禁只能靠「源码里有没有这句
  // 话」来断言 —— 2026-12-16 的变异自检证明那种判据是假的（把复验条件改成
  // `if (false)`，门禁依然全绿）。搬成纯函数后门禁可以注入假 ctx 直接驱动，
  // 包括「edit() 成功但读回仍是旧值」这种真机确实会发生的情形。
  //
  // `snapshot: cfg` 是退路：没有 configEditor 的 profile（纯 CLI / 精简体）只能在
  // 这里取到值，返回里会标 `source:'snapshot'`，面板据此显示「只读」。
  const configCtx = {
    get: (name) => ctx.get(name),
    get fiber() { return ctx.fiber },
    snapshot: cfg,
    defaults: DEFAULT_CONFIG,
    log,
  }

  let bridgeMounted = false
  try {
    ctx.inject(['webServer'], (sctx) => {
      const home = homedir()
      const routes = makeBridgeRoutes({
        status: actions.status,
        audit: actions.audit,
        apply: actions.apply,
        toggle: actions.toggle,
        remove: actions.remove,
        // 中止当前审计。协作式：返回时**请求已发出**，但已发出的那几行要收尾。
        // 面板必须继续轮询 status.job.running 才能知道真的停了。
        cancel: async () => auditJob.abort(),
        // 把人工确认的来源写回 upstreams.json（find-source 的落点）。
        // 不做任何推断 —— 这里只负责把面板传来的事实落盘，
        // 推断在 find-source / recordManualSource 内部完成。
        recordSource: async (rec) => recordManualSource(rec.name, rec),
        // skill 来源反查：sidecar 优先，其次 SKILL.md frontmatter，最后 GitHub code search。
        findSource: async ({ name }) => {
          const dir = actions.findSkillDir(name)
          if (!dir) return { verdict: 'unknown', reason: `找不到 skill 目录：${name}`, repo: null, candidates: [] }
          const { meta } = readSkillSidecars(
            dir,
            (p) => existsSync(p),
            (p) => readFileSync(p, 'utf8'),
          )
          let md = ''
          try { md = readFileSync(join(dir, 'SKILL.md'), 'utf8') } catch { /* 没有 SKILL.md 也能查 sidecar */ }
          const token = findGithubToken(home, (p) => existsSync(p), (p) => readFileSync(p, 'utf8'))
          // workbuddy 的市场缓存：265 条 local-only 里 215 条连 sidecar version 都没有，
          // 它们的来源唯一线索就在这里（`filePath` 是绝对路径，可直接与目录对上）。
          // 两个候选：当前用户目录 + 环境变量指向的位置（便携/多用户安装）。
          const marketCaches = []
          const push = (q) => { if (q && !marketCaches.includes(q)) marketCaches.push(q) }
          push(join(home, '.workbuddy', '.skill-list-cache.json'))
          if (process.env.WORKBUDDY_HOME) push(join(process.env.WORKBUDDY_HOME, '.skill-list-cache.json'))
          // 整行预算放在第一位：它与审计主循环同一口径（`lib/update.js:1729` 的
          // `rowDeadline = Date.now() + ROW_TIMEOUT_MS`）。
          //
          // 事故（2026-12-16）：这条按钮路径**从来没传过 deadline**，而
          // `pickByContent` 的收手判据是 `exhausted() = deadline > 0 && ...`，
          // 恒假 → 每一档、每一个候选都真读完再收工。实测同一份 skill：
          // 无 deadline 282 396 ms / 真实 90 s 预算 82 617 ms（3.4 倍）。
          // 复用常量而非写死 90_000：两条路径改一处另一处会静默漂移。
          const sourceDeadline = Date.now() + ROW_TIMEOUT_MS
          const resolved = await resolveSkillSource(
            { name, dir, meta, md, slug: meta?.slug ?? null },
            {
              deadline: sourceDeadline,
              token,
              marketCachePaths: marketCaches,
              // 第 2.7 档：宿主网页搜索（用户原话「找不到 skill 来源就用浏览器搜」）。
              // 这个按钮路径之前没接它 —— 审计主循环接了，而用户真正会点的
              // 是这个按钮，两者必须走同一条能力。`webSearchOf` 取不到时返回
              // null，`lib/skill-source.js` 会把它当「没注入 → unreachable」而不是
              // 「搜过了没找到」。
              webSearchFn: webSearchOf(ctx),
            },
          )
          return { name, dir, ...resolved }
        },
        // 自动更新开关的读写。写只走宿主的 configEditor（configuration.md 里
        // 唯一被认可的方式）：它持有 profile 锁、校验整份候选、保留注释与
        // !!js 表达式、失败回滚，最后 runExclusive 交给 HMR。**绝不自己写
        // cordis.patch.yml** —— 那会把别家插件的 settings 行一起烧进去。
        readConfig: async () => readAutoUpdateConfig(configCtx),
        writeConfig: async (patch) => writeAutoUpdateConfig(configCtx, patch),
      })
      // 逐条注册，并把真实结果回报出来：注册成功不等于路由可用（path 少了前导
      // 斜杠时照样不抛错却永不命中），这条证据必须落盘，否则下次还是只能靠猜。
      const reg = registerBridge(sctx, routes)
      bridgeMounted = reg.mounted.length > 0
      __probe('bridge-mounted', { path: BRIDGE_PATH, routes: routes.length, ...reg })
      if (reg.failed.length > 0) {
        log?.warn?.(`auto-update: ${reg.failed.length} 条 bridge 路由注册失败：${reg.failed.map((f) => `${f.path} (${f.error})`).join('; ')}`)
      }
      log?.info?.(`auto-update: 面板 bridge 已挂载于 /${BRIDGE_PATH}/（status / audit / apply / toggle / remove / find-source）`)
    })
  } catch (error) {
    __probe('bridge-threw', { error: String(error?.message ?? error) })
    // 没 webServer 的 profile（例如纯 CLI）不该因为面板起不来就整体失败。
    log?.warn?.(`auto-update: 面板 bridge 未挂载（${error?.message ?? error}），工具面照常可用`)
  }


  // ── 定时审计 ────────────────────────────────────────────────────────────
  let disposed = false
  let timer = null
  const stop = () => {
    disposed = true
    if (timer) { clearTimeout(timer); timer = null }
    for (const d of disposers) { try { d?.() } catch { /* 已经卸了 */ } }
  }
  if (typeof ctx.effect === 'function') ctx.effect(() => stop)
  else if (typeof ctx.on === 'function') ctx.on('dispose', stop)

  // ── 定时轮：创建不再依赖 intervalMinutes ────────────────────────────────
  //
  // 这里原本是 `const enabled = cfg.enabled && Number(cfg.intervalMinutes) > 0`
  // 然后把整段包进 `if (enabled)`。两个缺陷都能让「自动更新」在用户已经打开
  // 开关之后一动不动：
  //
  //   1. `cfg` 是**装配快照**。HMR 会为本插件重解析配置，但不保证重跑 apply()。
  //   2. 更硬：`intervalMinutes: 0` 表示关闭定时检查。若 apply 正好发生在该
  //      配置下，定时器**根本不会被创建**，之后改任何配置都不会有 tick ——
  //      连「每轮现读配置」的机会都没有。这正是「功能存在但从不触发」。
  //
  // 改法分两层：
  //   · 只要总开关 `enabled` 就建定时器，**醒来后再决定干不干活**；
  //   · 醒来的间隔与实际审计周期分开：轮询恒为 ≤10 分钟（读几个 YAML 的成本），
  //     真正审计由 `nextDue` 门控。这样把 intervalMinutes 从 6 小时改成 30 分钟
  //     之后，最多 10 分钟就生效 —— 而不是等旧周期走完那 6 小时。
  const enabled = cfg.enabled !== false
  if (enabled) {
    /** 审计周期毫秒；≤0 视为「用户暂停了定时检查」。 */
    const periodMs = (v) => {
      const n = Number(v)
      if (!Number.isFinite(n) || n <= 0) return Infinity
      return Math.max(30, n) * 60_000
    }
    /** 轮询上限：配置多久能被察觉。不是审计频率。 */
    const POLL_MS = 10 * 60_000
    let period = periodMs(cfg.intervalMinutes)
    const first = Math.max(10, Number(cfg.firstDelaySeconds) || 90) * 1000
    // 到点才审计。首次延迟沿用 firstDelaySeconds（默认 90s，避开宿主装配）。
    let nextDue = Date.now() + first
    // 「暂停」必须记成一个**独立状态**，不能只把 nextDue 设成 Infinity：
    // 那样用户在运行期把间隔改回正数时，`Date.now() < Infinity` 恒真，
    // 定时轮就永久失聪了 —— 开关是开的、间隔也对，却再也不会审计。
    // 2026-12-16 我自己写出过这个 bug，靠这条断言钉住。
    let paused = false
    const tick = async () => {
      if (disposed) return
      try {
        // 现读配置：HMR 不保证重跑 apply()，快照里的 autoApply/interval 会过期。
        const live = (await readAutoUpdateConfig(configCtx)).config ?? cfg
        const interval = Number(live.intervalMinutes)
        period = periodMs(interval)
        if (!(period > 0)) {
          // 间隔 ≤ 0 = 用户暂停了定时检查。保持轮询，等他改回来。
          paused = true
          return
        }
        // 从暂停恢复：立刻补审一次，而不是等一个完整周期（那是 Infinity 的老 bug）。
        if (paused) { paused = false; nextDue = Date.now() }
        // 还没到点：本轮只更新间隔（这就是「改小立即生效」的实现），不审计。
        if (Date.now() < nextDue) return
        // 先占到点标记再干活：审计可能跑几分钟，期间不重复进入。
        nextDue = Date.now() + period
        // ── 下面的审计必须跑在干净的 async 上下文里 ──────────────────────
        // 宿主 HMR 用 AsyncLocalStorage 做「事务不可嵌套」判定：
        //   runExclusive(op) { if (this.executing.getStore()) reject(
        //     new Error('HMR transactions cannot be nested')); ... }
        // 而 AsyncLocalStorage 的 context 会**穿过 setTimeout**（2026-12-10 实测）。
        // 所以 apply() 若是在一次 HMR 事务里被调用的，90 秒后这个 tick 依然带着
        // 那个 store —— 里面任何 pluginManager.updateBundle 都会被立刻拒绝：
        //   dsh-connect-workbuddy 5.38.11->5.38.13 ok=false err="HMR transactions cannot be nested"
        // 同批的 context-mode（npm 路径，不碰 updateBundle）成功，证伪了「网络问题」。
        // 修法：用 runInNewContextAsync 派生一个**空 store** 的执行域再干活。
        await runDetached(async () => {
          // 也走作业单例：定时任务跑起来时面板必须显示「检查中」，
          // 否则用户在这个窗口点「立即检查」会再起一条 342 行的循环。
          // runDetached 的上下文仍然生效 —— runFn 是在这个 async 域里被 await 的。
          const timerOutcome = await auditJob.run({ force: false, type: 'all' })
          if (timerOutcome.error) { log?.warn?.(`auto-update: 定时审计失败 ${timerOutcome.error}`); return }
          const result = timerOutcome.result
          const stale = result.rows.filter((r) => r.state === 'outdated')
          if (!stale.length) { log?.info?.('auto-update: 无需更新'); return }
          log?.info?.(`auto-update: ${stale.length} 条可更新（${stale.map((r) => r.name).join(', ')}）`)
          // 开关用的是外层 tick 顶部**现读**的 live：那里已经做过一次
          // configuration()，不必在内层再读一遍（同一轮两次读同一个文件）。
          if (!(live.autoApply && !live.noteOnly)) {
            log?.info?.(`auto-update: 自动升级未开启（autoApply=${live.autoApply}, noteOnly=${live.noteOnly}）—— 只检查`)
            return
          }
          const kinds = Array.isArray(live.autoApplyKinds) ? live.autoApplyKinds : ['skill']
          const r = await doApply(result, live, { confirm: true, only: null, dryRun: false, kinds, host: { pluginManager: pluginManagerOf(ctx), findSkillDir: findSkillDirSafe } })
          log?.info?.(`auto-update: autoApply → ${JSON.stringify((r.applied || []).map((a) => [a.name, a.ok]))}`)
          // 被 HMR 挡下的目标不能就这么消失：排进 pending，下一次干净的
          // auto_update_apply（工具调用上下文）会顺手补做。
          // 见 runDetached 上方那段注释 —— 剥离在热重载后不可行，只能延后。
          const hmrBlocked = (r.applied || []).filter((a) => a.blockedBy === 'hmr-nesting')
          if (hmrBlocked.length) {
            enqueuePending(hmrBlocked.map((a) => ({ name: a.name, kind: a.kind, from: a.from, to: a.to })))
            log?.warn?.(`auto-update: ${hmrBlocked.length} 条插件升级被 HMR 事务挡住，已排队等待下一次干净上下文`)
          } else if ((r.applied || []).length) {
            dequeuePending((r.applied || []).filter((a) => a.ok).map((a) => ({ name: a.name, to: a.to })))
          }
        })
      } catch (err) {
        log?.warn?.(`auto-update: 定时审计失败 ${err?.message || err}`)
      } finally {
        if (!disposed) {
          timer = setTimeout(tick, POLL_MS)
          if (typeof timer.unref === 'function') timer.unref()
        }
      }
    }
    timer = setTimeout(tick, Math.min(first, POLL_MS))
    if (typeof timer.unref === 'function') timer.unref()
  }

  log?.info?.(
    `auto-update: 已装（interval=${enabled ? cfg.intervalMinutes + 'm' : 'off'}, autoApply=${cfg.autoApply}, ` +
      `kinds=${(cfg.autoApplyKinds || []).join('+') || '-'}, profile=${PROFILE}, data=${DATA_ROOT}）`,
  )
}

/** 供 tmp/gate_*.mjs 用的内部入口；插件装配只依赖上面的 apply()。 */
export const _internal = { doApply, doAudit, finaliseAudit, summarise, lossless, DEFAULT_CONFIG, transientNetwork, correctEnabledFromHost, floatingUrlDeps, verifyInstalled, loadBadVersions, markBadVersion, isKnownBad, BAD_VERSIONS_PATH, saveLastAudit, loadLastAudit, releaseExecutableLocks, runPackageCommand, runPackageCommandOnce, exeNamesFor, detectNoop, unPinCommand, runDetached,
  loadPending, savePending, enqueuePending, dequeuePending, PENDING_PATH }


