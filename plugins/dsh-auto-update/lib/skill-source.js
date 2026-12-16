/**
 * skill 来源反查 —— 「找不到 skill 来源就用浏览器搜，或者读 workbuddy 里面的
 * skill 市场看看」的那一半实现。
 *
 * ## 本机实测过的三条候选路径，只有一条能用
 *
 * 1. **sidecar 元数据**（最可信）：`_skillhub_meta.json` / `_skill_meta.json` /
 *    `_meta.json` 里带 `source`、`slug`、`namespace`。有它就别猜。
 * 2. **SkillHub 搜索接口**（`GET /api/v1/search?q=`）—— **不可用**：
 *    实测对任何查询都返回同样的 5 条（`dev-god` / `dev-expert` ×2 /
 *    `software-expert` / `dev-expert-pro`），完全没有相关性。它是个列表端点
 *    被当成搜索用，不是搜索。用它反查会把每个 skill 都「找到」同一个仓库。
 * 3. **GitHub code search** 按 `filename:SKILL.md` + skill 名 —— **可用**：
 *    实测 `apk-redteam-pipeline` → `sickn33/agentic-awesome-skills`
 *    （`skills/apk-redteam-pipeline/SKILL.md`），命中的是**路径**而不是全文，
 *    所以不会被「某篇文章提到过这个名字」污染。
 *
 * 仓库搜（`/search/repositories`）也不行：`apk-redteam-pipeline` total=0，
 * `audit-loop` total=2302 但前几条全是无关项目 —— 相关性太差，不能当证据。
 *
 * ## 为什么结果分三档而不是「找到/没找到」
 *
 * - `local`：sidecar 明确写了 `source.type === 'local'`，或根本没有上游痕迹。
 *   用户说过「有一小部分 skill 是自己的」，这一档**是正常终态**，不是失败。
 * - `found`：拿到了可以钉住的坐标（repo + 子目录）。
 * - `unknown`：既没 sidecar 也没搜到。这时只能说「没查到」，不能说「没有上游」。
 */

/** GitHub code search 单次最多查几条；多了没意义，面板只要一个候选。 */
const CODE_SEARCH_LIMIT = 5

import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import { splitFrontmatter, readScalar } from './skillfront.js'

/** 网络超时：面板是交互式的，宁可报超时也不要让人干等。 */
const REQUEST_TIMEOUT_MS = 15_000

/**
 * 这个候选**路径**是不是指向一份 SKILL.md。
 *
 * ## 为什么需要这道闸
 *
 * 2026-12-14 实测：`hindsight-coding-agent` 被定源到
 * `Tejeswini2305/hindsight` 的 `hindsight-docs/docs-integrations/skills.md`，
 * 相似度 0.557 —— 刚越过 `CONTENT_MATCH_MIN = 0.55`。但那份文件是
 * **Docusaurus 文档站的一个页面**，正文讲的是「skill 是什么、放在哪个目录」，
 * 与 skill 正文的二元组重合度天然就能到 0.55+。
 *
 * 相似度判据回答的是「像不像」，回答不了「这是不是同一类东西」。一份**关于**
 * skill 的文档，本来就应该和 skill 正文很像 —— 这不是判据太松，是判据问错了
 * 问题。所以结构判定必须排在内容比对**之前**。
 *
 * ## 为什么判据是路径，而不是 frontmatter 里的 `name:`
 *
 * 我最初写的是「候选必须有 `name:` frontmatter」，标定之后被推翻了：
 *
 * - 本机 293 个 SKILL.md 里 287 个带 `name:`（够用），但**上游**不是这样 ——
 *   `Claude-Red` 那批 skill 是 `# SKILL: OAuth Security Testing` + `## Metadata`
 *   的旧格式，正文**逐字等于**本地（sim 0.989–0.998），却没有 frontmatter。
 * - 拿 202 条已定源记录标定：`name:` 规则会**误杀 6 条真命中**
 *   （`offensive-ai-security` 0.996、`offensive-edr-evasion` 0.998、
 *   `offensive-fuzzing-course` 0.998、`offensive-mitigations` 0.997、
 *   `offensive-oauth` 0.989、`triage-validation` 0.939）。
 * - 路径规则在同一次标定上 **0 误杀**，并抓住那个已知负例。
 *
 * 所以判据取「basename 是不是 `SKILL.md`」：它恰好是宿主的注册契约
 * （`discoverRoot` 把 locator 写死成 `join(entry.path,'SKILL.md')`），
 * 也是 `candidatePaths()` / `skillPathsFor()` 唯一会生成的形态。
 *
 * ## 诚实的边界
 *
 * 这条闸只否证「结构上不是 SKILL.md」，不证明「就是这个 skill」——
 * 内容比对仍然要做。它也**不**用来分辨同名不同 skill。
 *
 * 路径缺失时返回 true：没有证据就不能否决，否则一个新调用方传 `{repo}` 而来
 * 带 path 就会被静默丢掉。真正的「取不到」由下游的 fetch 结果报。
 *
 * @param {string | null | undefined} path - 候选项在仓库内的相对路径。
 * @returns {boolean} true = 路径结构上是一份 SKILL.md。
 */
export function pathLooksLikeSkillMd(path) {
  const p = String(path ?? '').trim()
  if (!p) return true
  const base = p.split('/').filter(Boolean).pop() || ''
  // **basename 必须恰好等于 `SKILL.md`，不是「以它结尾」。**
  //
  // 实测反例 `skills/working-with-codex/references/imagegen-SKILL.md`：
  // 它是 `imagegen` 这个 skill 的参考文档，`imagegen` 拿到 0.888 被定源过去。
  // 用「以 SKILL.md 结尾」会放它进来。而 `candidatePaths()` 与
  // `skillPathsFor()` 只会生成 `<dir>/SKILL.md` 这一种形态 ——
  // 精确相等恰好与候选生成方式同构，收紧不误伤任何真命中。
  return base.toLowerCase() === 'skill.md'
}

/**
 * 取候选路径里的**目录名**（skill 名所在的那一段）：`skills/foo/SKILL.md` → `foo`。
 *
 * 只取倒数第二段，不取全路径：仓库结构各异（`skills/x/SKILL.md`、
 * `plugins/dev-workflow/skills/x/SKILL.md`、`x/SKILL.md`），但「skill 目录名」
 * 在所有这些形态里都是 basename 的前一段。
 *
 * 路径只有一段（裸 `SKILL.md`）时返回 **null** —— 没有目录名可判。
 * 这与 `pathLooksLikeSkillMd(null) === true` 同一立场：没有证据不能否决。
 *
 * @param {string | null | undefined} path
 * @returns {string | null}
 */
export function skillPathStem(path) {
  const segs = String(path ?? '').trim().split('/').filter(Boolean)
  if (segs.length < 2) return null
  return segs[segs.length - 2] || null
}

/** 切词用的停用词：这些词在目录名里出现得太多，算共同词没有意义。 */
const STEM_STOPWORDS = new Set(['skill', 'skills', 'md', 'the', 'and', 'of', 'a', 'to'])

/**
 * 把一个字符串切成小写词集，用于目录名与 skill 名的交集判定。
 * @param {string} s
 * @returns {Set<string>}
 */
function stemTokens(s) {
  const out = new Set()
  for (const t of String(s ?? '').toLowerCase().split(/[-_.\/: ]+/)) {
    if (t && !STEM_STOPWORDS.has(t)) out.add(t)
  }
  return out
}

/**
 * 候选路径的目录名与本地 skill 名是否**至少共享一个词**。
 *
 * ## 为什么是「共享一个词」而不是「相等」
 *
 * 同一个 skill 的目录名与 frontmatter 名常有出入：`implicits` 的目录叫
 * `implicit-cad`、`skill-creator` 在市场里叫 `skill-creator-king`。要求相等会
 * 误杀这些合法行。词交集能容忍它们（共享 `implicit` / `skill`），同时挡住
 * 毫无关系的仓库。
 *
 * ## 标定（2026-12-16，`~/.dsh/auto-update/upstream-cache.json` 全量 277 条）
 *
 * - 有共同词的 **272 条**，全部真命中，相似度最低 0.56
 * - **零共同词的 5 条**，相似度 0.629~0.696，**全部是误配**：
 *   `jeb-headless-mcp-boot` → `minecraft-jev`、`marvis-upstream-model-...` →
 *   `work-item-router`、`native-addon-source-rebuild-hotswap` → `nodejs-core`、
 *   `gcode` → `print3d`、`sdf` → `implicit-cad`
 *
 * 所以「零共同词」是一个**只有假阳性、没有假阴性**的判据，单用即成立。
 * 调用方仍会再叠一道 `PATH_NAME_TRUST_SCORE`，给「改名重发」留余地。
 *
 * @param {string | null} stem - 候选路径的目录名
 * @param {Set<string>} acceptNames - 本地 skill 名（可含别名）
 * @returns {boolean}
 */
export function pathNameAgrees(stem, acceptNames) {
  if (!stem || !acceptNames || acceptNames.size === 0) return true
  const cand = stemTokens(stem)
  if (cand.size === 0) return true
  for (const name of acceptNames) {
    for (const t of stemTokens(name)) {
      if (cand.has(t)) return true
    }
  }
  return false
}

/**
 * 内容比对档的门限。
 *
 * ## 为什么不能靠哈希相等
 *
 * 本机实测（2026-12-11）：`~/.claude/skills/apk-redteam-pipeline/SKILL.md`
 * 是 17754 字节，而它在 GitHub 上的候选
 * `sickn33/agentic-awesome-skills`: 21340 字节、
 * `majiayu000/claude-skill-registry`: 640 字节（那只是一份注册表索引桩）。
 * 库里的副本会随上游迭代漂移（加章节、改步骤），**同一个 skill 的两个版本
 * 哈希永远不等**。所以判据只能是「相似度显著高于其它候选」，不是「相等」。
 *
 * ## `CONTENT_MATCH_MIN`（绝对门限）
 *
 * 先归一化（去行尾空白、压空行、去 BOM）再算，去掉纯格式差异。实测同一份
 * 内容的格式漂移通常落在 0.97 以上；而「仅正文提及同一个词」的无关文件
 * 相似度通常 <0.10。
 *
 * 取 0.55：本地实测最弱的一个真命中是 `android-emulator-qa` 的 0.717
 * （上游改过结构），而注册表桩一律落在 0.06 附近 —— 门限落在两者中间，
 * 两侧都有余量。**低于它一律不算命中**，宁可 unknown 也不钉错来源。
 *
 * ## `CONTENT_TIE_EPSILON`（同分判定，不是「必须领先」的门槛）
 *
 * 这里踩过一个坑，值得写下来：最初把「最高分必须比次高分高 0.15」当作
 * **能否下结论**的门槛，结果是 `android-emulator-qa` 的两个候选内容完全
 * 相同（0.717 vs 0.717，它们是同一 skill 的两个镜像仓库）被判成
 * ambiguous。那是个错误 —— 内容相同的镜像仓库指向的是**同一个 skill**，
 * 选哪个都能正确回答「这东西从哪来」，放弃才是真的没有结论。
 * 同理 `skill-creator` 0.917 vs 0.882 是同一 skill 的两个版本副本，
 * 最高分那份就是本地这一版。
 *
 * 所以 margin 只做一件事：**分数相差小于它视为同分**，走确定性 tie-break
 * （路径浅 → repo 字典序），让结果可复现，而不是随机取 `scored[0]`。
 */
const CONTENT_MATCH_MIN = 0.55
const CONTENT_TIE_EPSILON = 0.02

/**
 * 路径目录名与本地 skill 名毫无共同词时，正文相似度需要达到多少才算**同一个** skill。
 *
 * 标定（2026-12-16，`~/.dsh/auto-update/upstream-cache.json` 全量 277 条 found-with-path）：
 *   · 目录名与 skill 名有共同词的 272 条，相似度最低 **0.56**（都是真命中）
 *   · 毫无共同词的 5 条，相似度 **0.629 / 0.642 / 0.645 / 0.656 / 0.696**，全部是误配
 *
 * 所以阈值必须 > 0.696（否则拦不住任何一条误配）且 < 1.0 才有意义。取 0.90：
 * 高于它意味着两边正文几乎逐字相同（改名重发的真同源），那是「目录名不同
 * 也可能是同一份」的合理余地；低于它而名字对不上的，一律不认定身份。
 * 与上界 0.696 之间留 0.204 余量，与真命中下界 0.56 也留了 0.34。
 */
const PATH_NAME_TRUST_SCORE = 0.9

/**
 * 文案里出现这些就证明它出自**有缺陷的渲染器**（把 JS 内部值插进了给人看的句子里）。
 *
 * 目前拦三样：
 *   · `undefined` / `NaN` —— 裸插值的典型残渣（直接插 `picked.best` 而它并没有该字段时）
 *   · `[object Object]`  —— 把一个对象隐式转成字符串（漏了一个 `.x`）
 *   · `"null"` 单独出现在这里**不收**：cell 里用「null」二字说事是合法的（比如
 *     “上游 name 写成 null”），拦它会把正确文案也判成脏。
 *
 * 用途：`cachedSourceIsStale()` 拿它判「这条缓存是否出自旧代码」，命中就重查，
 * 而不是让用户在面板上一直看到 `undefined` 直到 7 天 TTL 到期。
 */
const REASON_LEAK_RE = /\bundefined\b|\bNaN\b|\[object Object\]/

// 导出给门禁用：门禁必须能断言这两个数字本身，否则「把门限改成 0」这种
// 变异无法被发现（所有用例都会因为「随便谁都够像」而 PASS，看起来更绿）。
export { CONTENT_MATCH_MIN, CONTENT_TIE_EPSILON, PATH_NAME_TRUST_SCORE }

/** 内容比对最多拉几个候选的 raw 文件；多了只是浪费配额与时间。 */
const CONTENT_FETCH_MAX = 3

/** raw 文件最多读多少字节；SKILL.md 极少超过 100KB，超了只比前缀。 */
const CONTENT_MAX_BYTES = 200_000

/**
 * 取 GitHub token，按可信度依次试三处。
 *
 * 顺序有意为之：
 *   1. 环境变量 —— 用户显式设的优先；
 *   2. `~/.dsh/overall-mcp/github-auth.json` 的 `token` 字段（本机实测有）；
 *   3. `~/.dsh/.credentials.yaml` 的 `GITHUB_TOKEN`（dsh-github-repo-search 用的那个）。
 *
 * 401 是**匿名被拒**的典型表现：GitHub code search 一直要求认证，
 * 不带 token 直接回 401，而不是空结果。所以拿不到 token 时必须说清楚
 * 「是没凭证」而不是「没搜到」——两者的下一步完全不同。
 *
 * @param {string} home - 用户主目录。
 * @param {(p: string) => boolean} exists - 存在性判定。
 * @param {(p: string) => string} readText - 读文本。
 * @returns {string | null} token 或 null。
 */
export function findGithubToken(home, exists, readText) {
  const fromEnv = process.env.GITHUB_TOKEN || process.env.GH_TOKEN
  if (fromEnv && String(fromEnv).trim()) return String(fromEnv).trim()

  const authJson = join(home, '.dsh', 'overall-mcp', 'github-auth.json')
  if (exists(authJson)) {
    try {
      const d = JSON.parse(readText(authJson))
      if (d && typeof d.token === 'string' && d.token.trim()) return d.token.trim()
    } catch { /* 坏文件就当没有 */ }
  }

  const cred = join(home, '.dsh', '.credentials.yaml')
  if (exists(cred)) {
    try {
      const m = /^\s*GITHUB_TOKEN\s*:\s*(.+)$/m.exec(readText(cred))
      if (m) {
        const v = m[1].replace(/^["']|["']$/g, '').trim()
        if (v) return v
      }
    } catch { /* 同上 */ }
  }
  return null
}

/**
 * 从 SKILL.md 的 frontmatter 里取 `repository`。
 *
 * 这是本地能拿到的**最强**线索之一：有些 skill 的作者会在自己的 SKILL.md
 * 里写 `repository:`，那比按名字去 GitHub 猜准得多。
 *
 * @param {string} md - SKILL.md 内容。
 * @returns {string | null} `owner/repo` 形状，或 null。
 */
export function repoFromFrontmatter(md) {
  // **先剁 BOM。**
  //
  // 2026-12-15 实测：`normalizeSkillBody` 首行就 `.replace(/^\uFEFF/, '')`，
  // 但这里没有 —— 于是同一份文件在一条路径上是「配了仓库的」、
  // 在另一条路径上是「没配仓库的」。本机 292 个 SKILL.md 里有 3 个带 BOM
  // （`syslab-code-style` / `syslab-digital-filter-design` / `syslab-testing`），
  // 它们恰好都没有 `repository:` 键，所以现在报错没露头 —— 但这是
  // 「判据在同一份输入上给出两个答案」，迟早会以「frontmatter 里明明写了
  // 仓库却定不到源」的形态出现，而且看不出来。
  const fm = /^---\r?\n([\s\S]*?)\r?\n---/.exec(String(md || '').replace(/^\uFEFF/, ''))
  if (!fm) return null
  for (const line of fm[1].split(/\r?\n/)) {
    const m = /^(?:repository|repo|homepage|source):\s*(.+)$/i.exec(line.trim())
    if (!m) continue
    const raw = m[1].replace(/^["']|["']$/g, '').trim()
    const hit = /github\.com[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[/#?]|$)/i.exec(raw)
    if (hit) return `${hit[1]}/${hit[2]}`
    if (/^[\w.-]+\/[\w.-]+$/.test(raw)) return raw
  }
  return null
}

/**
 * 一份**已缓存的来源结论**是不是已经过期。
 *
 * ## 为什么单独抽成函数
 *
 * 它回答的是一件和 `pickByContent` 不同的事：`pickByContent` 管「这一轮能不能
 * 定出源」，这里管「上次定出来的源还算不算数」。两者必须是**同一套判据**，
 * 否则会出现「新代码拦住了坏坐标，面板却继续按缓存里的坏坐标展示」——
 * 2026-12-15 就是这样：`imagegen` / `hindsight-coding-agent` 在结构闸上线
 * **之前**写进缓存，TTL 7 天，新代码跑完仍然把两条假来源原样送给用户。
 *
 * 抽出来也是为了可测：闭在 `resolveSkillUpstream` 里只能靠静态字符串断言，
 * 那是「代码里有这行」而不是「这行得出对的结论」。
 *
 * @param {object|null} hit - `upstream-cache.json` 里的一条 skillsrc 记录。
 * @returns {boolean} true = 这条缓存不能用，当作未命中重查。
 */
export function cachedSourceIsStale(hit) {
  if (!hit) return false
  // ── 渲染器泄漏的判据：reason 里出现 JS 内部值，说明这条是**旧版代码**写的 ──
  //
  // 2026-12-16 真机：v3 缓存里有 38 条 reason 挫成
  // `…读到的正文都不够像（最高 undefined < 门限 0.55）` —— `identity-mismatch`
  // 没有 `best` 字段，而旧版四处拼接都写了裸插值。写侧已修（统一走
  // `describeRejection()`），但**已写进缓存的坏措辞会在 7 天 TTL 内继续显示
  // 在面板上**。缓存是结论的搬运工，不是坏文案的保管员：文案里出现
  // `undefined` / `NaN` / `[object Object]` 就证明它出自一个已修掉的缺陷，
  // 判过期、走真实反查。
  //
  // 放在 verdict 判定**之前**：`unknown` 分支同样要重查（那 38 条的
  // verdict 本身是对的，错的是给人看的那句话）。
  // 只对字符串型号的 reason 生效，非字符串不作判断（无证据不否决）。
  if (typeof hit.reason === 'string' && REASON_LEAK_RE.test(hit.reason)) return true
  if (hit.verdict !== 'found') return false
  // `path` 为空的 found 不算过期：那是「只知道仓库、不知道具体文件」，
  // 与 `pathLooksLikeSkillMd(null) === true` 同一立场 —— 没有证据不能否决。
  if (!hit.path) return false
  if (!pathLooksLikeSkillMd(hit.path)) return true
  // ── 路径名重验：缓存是「结论的搬运工」，不是免检通道 ──
  //
  // 与 `pickByContent` 的路径名闸是**同一条判据的读侧**。典型场景：旧版代码
  // 把 `jeb-headless-mcp-boot` 钉到了 `skills/minecraft-jev/SKILL.md`，这条
  // 错误结论已写进 `upstream-cache.json`（TTL 7 天）。修了写侧之后，缓存命中
  // 仍会把它原样送给面板 —— 与 `imagegen` / `hindsight-coding-agent` 那两条
  // 已记录过的事故是同一类错误。
  //
  // 重验只用字符串运算，无网络、无磁盘读，TTL 照旧生效。
  //
  // 名字来源：`hit.name`（新版记录）或调用方传入。**两者都没有时不否决** ——
  // 没有证据不能下定论，否则老缓存里没存 name 的正确行会被整批抛弃。
  const stem = skillPathStem(hit.path)
  const who = String(hit.name ?? hit.skillName ?? '').trim()
  if (stem !== null && who) {
    if (!pathNameAgrees(stem, new Set([who]))) {
      // 例外：正文几乎逐字相同（改名重发）。老缓存里 `similarity` 缺失时
      // 按 0 处理 —— 没有证据支持「同一份」，就按判据否决。
      const sim = Number(hit.similarity ?? hit.score ?? 0) || 0
      if (sim < PATH_NAME_TRUST_SCORE) return true
    }
  }
  return false
}

/**
 * 一个 skill 名在一个「装着多个 skill 的仓库」里可能的相对路径。
 *
 * 顺序 = 可能性从高到低，前几个覆盖本机实测到的全部布局：
 *   · `skills/<name>/SKILL.md`        —— text-to-cad、anthropics/skills 这类多 skill 仓
 *   · `<name>/SKILL.md`               —— 仓库根下平铺（repo 就是这一个 skill）
 *   · `SKILL.md`                      —— 仓库本身就是一个 skill
 *   · `.claude/skills/<name>/SKILL.md` —— Claude Code 项目的 skill 目录
 *   · `plugins/<name>/skills/SKILL.md` —— 插件式布局
 *
 * 只用来**生成候选**，命中与否由 `pickByContent` 逐份取正文比对决定 ——
 * 名字对上不等于内容对上（`implicits` vs `implicit-cad` 就是一例）。
 *
 * @param {string} name - skill 名（目录名）。
 * @returns {string[]} 相对路径列表，最多 5 条。
 */
export function skillPathsFor(name) {
  const n = String(name || '').trim()
  if (!n || !/^[\w.@-]+$/.test(n)) return []
  return [
    `skills/${n}/SKILL.md`,
    `${n}/SKILL.md`,
    'SKILL.md',
    `.claude/skills/${n}/SKILL.md`,
    `plugins/${n}/skills/SKILL.md`,
  ]
}

/**
 * 从 SKILL.md 正文里挖 `https://github.com/owner/repo` 形式的引用。
 *
 * 注意这是**弱证据**：本机实测 118 个 skill 正文里有 GitHub 链接，但几乎全是
 * 它引用的第三方工具（比如某 skill 提到 `yt-dlp/yt-dlp`），不是自己的来源。
 * 所以这个函数只作为「候选提出来让人确认」，不能直接写成已确认的来源。
 *
 * @param {string} md - SKILL.md 内容。
 * @returns {string[]} 去重后的 `owner/repo`，上限 8 条。
 */
export function reposReferencedIn(md) {
  const out = []
  const seen = new Set()
  const re = /https?:\/\/github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?=[/\s)"'#?]|$)/gi
  let m
  while ((m = re.exec(String(md || ''))) !== null) {
    const slug = `${m[1]}/${m[2]}`
    if (seen.has(slug)) continue
    seen.add(slug)
    out.push(slug)
    if (out.length >= 8) break
  }
  return out
}

/**
 * 用 GitHub code search 反查「哪个仓库里有 `skills/<name>/SKILL.md`」。
 *
 * 为什么不搜仓库名：实测相关性太差（见文件头）。code search 命中的是
 * 文件路径，`filename:SKILL.md` + 名字几乎只在真来源里成立。
 *
 * @param {string} name - skill 名。
 * @param {object} opts - `{ token, fetchImpl }`。
 * @returns {Promise<{ candidates: Array<{repo:string, path:string, url:string}>, error: string|null }>}
 */
/**
 * 读一个 skill 目录的全部 sidecar，合并成一个对象。
 *
 * **不能「找到一个就 break」**。本机 `binary-analysis` 实测：目录里同时存在
 * `_meta.json`（只有 ownerId/slug/version/publishedAt）和 `_skill_meta.json`
 * （才有 `source.type: 'local'` 这个权威字段）。先读到 *_meta.json 就停，
 * 会把「明确标注为本地自有」误判成「来源缺失」——而这正是用户说的
 * 「有一小部分 skill 是自己的」那一类。
 *
 * 合并顺序按**信息量从少到多**：`_meta.json` < `_skillhub_meta.json` <
 * `_skill_meta.json`，后写的覆盖前面的同名字段。
 *
 * @param {string} dir - skill 目录。
 * @param {(p: string) => boolean} exists - 存在性判定（便于门禁注入）。
 * @param {(p: string) => string} readText - 读文本（便于门禁注入）。
 * @returns {{ meta: object | null, files: string[] }} 合并后的 sidecar 与命中文件列表。
 */
export function readSkillSidecars(dir, exists, readText) {
  const ORDER = ['_meta.json', '_skillhub_meta.json', '.skill-meta.json', '_skill_meta.json']
  const files = []
  let meta = null
  for (const f of ORDER) {
    const p = join(dir, f)
    if (!exists(p)) continue
    let parsed = null
    try { parsed = JSON.parse(readText(p)) } catch { continue }
    if (parsed === null || typeof parsed !== 'object') continue
    files.push(f)
    meta = { ...(meta || {}), ...parsed }
  }
  return { meta, files }
}

/**
 * 读 workbuddy 的 skill 市场缓存，给一个 skill 目录找「登记名 + 版本 + 来源」。
 *
 * 为什么需要它：本机 265 条 local-only skill 里只有 13 条带 sidecar 版本，
 * 215 条连 version 都没有 —— 它们来源的唯一线索就在这份缓存里，而缓存用的是
 * **绝对 filePath**，可以直接和 skill 目录对上，不需要任何猜测。
 *
 * 实测（2026-12-11）`C:/Users/20484/.workbuddy/.skill-list-cache.json`：
 * `{ version, results: [...299], watch, signature, scopeKey, savedAt }`。
 * 顶层就有 `results`（**不是** `data.results`，按后者读会得到 0 条）。
 * 每条含 `name / slug / version / filePath / source / type / marketplaceSource
 * / installedAt / isMarketContentEdited`。
 *
 * ## 为什么必须过 realpath（本机实测，这一步不做则匹配率 100% 落空）
 *
 * 缓存里的 `filePath` 全部写成 `C:/Users/x/.workbuddy/skills/<name>/SKILL.md`，
 * 而审计枚举的根是 `C:/Users/x/.agents/skills/<name>` —— 它们是**同一个目录**
 * （`.workbuddy/skills`、`.claude/skills` 都是指向 `.agents/skills` 的 junction），
 * 但字符串不相等。实测：不做 realpath 时 258 个无 sidecar 的 skill **一个都对不上**；
 * 做了之后才对得上。所以这里必须把两侧都过一遍 realpath 再比。
 *
 * 归一化只做两件事：统一分隔符、去掉尾随分隔符。**不做大小写折叠之外的兜底猜测**
 * —— 前缀相同、名字相近都不算命中，只有 realpath 之后的目录全等才算。
 *
 * @param {string[]} cachePaths - 候选缓存文件绝对路径，按优先级。
 * @param {(p: string) => boolean} exists - 存在性判断（可注入，便于门禁）。
 * @param {(p: string) => string} readText - 读文本（可注入）。
 * @param {string|null} dir - 要匹配的 skill 目录绝对路径。
 * @param {(p: string) => string} [realpath] - 解析 junction/符号链接（可注入）。
 *   不传则退化为不做解析（门禁里没有真实 junction 时用得上）。
 * @returns {{ hit: object|null, cacheFile: string|null, entries: number }}
 */
export function readWorkbuddyMarket(cachePaths, exists, readText, dir, realpath = null) {
  const out = { hit: null, cacheFile: null, entries: 0 }
  if (!dir) return out
  const norm = (x) => String(x || '').replace(/[/\\]+/g, '/').replace(/\/+$/, '').toLowerCase()
  // realpath 可能因目标不存在而抛；抛了就退回原串 —— 宁可判不出，也不许瞎命中。
  const canon = (x) => {
    if (!realpath) return norm(x)
    try { return norm(realpath(x)) } catch { return norm(x) }
  }
  const want = canon(dir)
  if (!want) return out
  for (const p of cachePaths) {
    if (!exists(p)) continue
    let parsed = null
    try { parsed = JSON.parse(readText(p)) } catch { continue }
    const rows = Array.isArray(parsed?.results) ? parsed.results
      : (Array.isArray(parsed?.data?.results) ? parsed.data.results : null)
    if (!rows) continue
    out.cacheFile = p
    out.entries = rows.length
    for (const r of rows) {
      if (!r || typeof r !== 'object' || !r.filePath) continue
      // filePath 指向 `<dir>/SKILL.md`；先 dirname 掉再 realpath —— 顺序不能反，
      // 反了会把 SKILL.md 本身当目录解析（文件 realpath 成功但目录不同）。
      const fpRaw = String(r.filePath)
      const sep = Math.max(fpRaw.lastIndexOf('/'), fpRaw.lastIndexOf('\\'))
      const fpDirRaw = sep > 0 ? fpRaw.slice(0, sep) : fpRaw
      if (canon(fpDirRaw) !== want) continue
      out.hit = {
        name: r.name ?? null,
        slug: r.slug ?? null,
        version: r.version ?? null,
        marketplaceSource: r.marketplaceSource ?? null,
        installedAt: r.installedAt ?? null,
        isMarketContentEdited: r.isMarketContentEdited === true,
        source: r.source ?? null,
        type: r.type ?? null,
        // `source` 是 WorkBuddy 自己记录的**来源类别**，与 `marketplaceSource`
        // 是两个不同的东西：前者说「这条是怎么进到 WorkBuddy 里的」
        // （userSettings / builtin / connector / plugin），后者才说
        // 「来自哪个 skill 市场」。实测（2026-12-12）299 条里 276 条
        // `source: "userSettings"` —— 那是用户在 WorkBuddy 设置里自己加的目录，
        // 不是市场安装。只有 `marketplaceSource` 非空才是真市场条目。
        // 这个判定由调用方做（此处只如实上报，不在读取层丢信息）。
      }
      return out
    }
  }
  return out
}

export async function searchGithubForSkill(name, { token = null, fetchImpl = fetch } = {}) {
  const q = `"${name}" filename:SKILL.md`
  const url = 'https://api.github.com/search/code?q=' + encodeURIComponent(q) + `&per_page=${CODE_SEARCH_LIMIT}`
  const headers = {
    // text-match 让响应带上命中片段，但这里主要图它同时返回 repository/path。
    accept: 'application/vnd.github.text-match+json',
    'user-agent': 'dsh-auto-update/0.2',
  }
  if (token) headers.authorization = `Bearer ${token}`

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS)
  try {
    const res = await fetchImpl(url, { headers, signal: controller.signal })
    if (res.status === 403 || res.status === 429) {
      return { candidates: [], error: 'GitHub 限流：稍后再试，或给插件配一个 token 提高额度' }
    }
    if (!res.ok) {
      return { candidates: [], error: `GitHub 返回 HTTP ${res.status}` }
    }
    const data = await res.json()
    const items = Array.isArray(data?.items) ? data.items : []
    // 同一个仓库会有多条命中（skills/、plugins/.../skills/ 各一份），按 repo 去重，
    // 保留路径最短的那条 —— 它最接近「这个 skill 在这里的正本」。
    const byRepo = new Map()
    for (const it of items) {
      const repo = it?.repository?.full_name
      const path = it?.path
      if (typeof repo !== 'string' || typeof path !== 'string') continue
      const prev = byRepo.get(repo)
      if (!prev || path.length < prev.path.length) {
        byRepo.set(repo, { repo, path, url: `https://github.com/${repo}/blob/HEAD/${path}` })
      }
    }
    return { candidates: [...byRepo.values()], error: null }
  } catch (error) {
    const aborted = error?.name === 'AbortError'
    return { candidates: [], error: aborted ? `GitHub 查询超时（${REQUEST_TIMEOUT_MS / 1000}s）` : String(error?.message ?? error) }
  } finally {
    clearTimeout(timer)
  }
}

/**
 * 归一化一份 SKILL.md，只留下有意义的正文。
 *
 * 去掉的东西都是**纯格式差异**，不承载身份：
 *   - BOM 与行尾空白（`\r\n` vs `\n`、编辑器自动 trim）
 *   - 连续空行（Markdown 里 2 个和 3 个空行渲染一样）
 *   - 首尾空白
 *
 * 保留的东西恰恰是身份所在：正文措辞、章节顺序、示例代码。上游改一个词就
 * 会让哈希变、但相似度仍然很高，这正是我们要的。
 *
 * @param {string} text - 原文。
 * @returns {string} 归一化文本。
 */
export function normalizeSkillBody(text) {
  return String(text ?? '')
    .replace(/^\uFEFF/, '')
    .replace(/\r\n?/g, '\n')
    .split('\n')
    .map((line) => line.replace(/[ \t]+$/, ''))
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim()
}

/**
 * 两段文本的相似度，0..1。
 *
 * 用的是「二元组 Dice 系数」而不是编辑距离：SKILL.md 动辄上万字，编辑距离是
 * O(n·m)，几个候选跑下来面板就卡住了；Dice 是 O(n+m) 且对**局部插入**不敏感
 * —— 上游加一节教程不会把相似度打到地板上，而无关文件因为二元组几乎不重合，
 * 相似度自然趋近 0。
 *
 * @param {string} a - 归一化后的文本 A。
 * @param {string} b - 归一化后的文本 B。
 * @returns {number} 0..1 的相似度。
 */
export function similarity(a, b) {
  const x = String(a ?? '')
  const y = String(b ?? '')
  if (!x || !y) return 0
  if (x === y) return 1

  /** 取二元组多重集；中文与代码都按码元切，不做分词。 */
  const grams = (s) => {
    const map = new Map()
    for (let i = 0; i + 1 < s.length; i += 1) {
      const g = s.slice(i, i + 2)
      map.set(g, (map.get(g) ?? 0) + 1)
    }
    return map
  }

  const ga = grams(x)
  const gb = grams(y)
  if (ga.size === 0 || gb.size === 0) return 0

  // 交集按「两边出现次数的较小值」计，避免长文本靠重复把分数撑起来。
  let inter = 0
  let total = 0
  for (const [g, n] of ga) {
    total += n
    const m = gb.get(g)
    if (m) inter += Math.min(n, m)
  }
  for (const [, n] of gb) total += n

  return (2 * inter) / total
}

/**
 * 取一个候选在 GitHub 上的 raw SKILL.md 原文。
 *
 * 走 `raw.githubusercontent.com` 而不是 API：raw 不限流、不消耗配额，而
 * `/repos/{owner}/{repo}/contents/...` 每次都要一个 rate-limit 名额。
 *
 * 网络在这台机器上是**间歇性**坏的（实测同一个 URL：curl 成功、python urllib
 * 连续两次 `WinError 10054`），所以这里重试 3 次并退避，仍失败只记 0 分，
 * 不让一个候选拖垮整次判定。
 *
 * @param {{repo:string, path:string}} candidate - 候选。
 * @param {object} opts - `{ token, fetchImpl }`。
 * @returns {Promise<string|null>} 原文，失败为 null。
 */
export async function fetchCandidateBody(candidate, opts = {}) {
  const r = await fetchCandidateBodyDetailed(candidate, opts)
  return r.body
}

/**
 * 与 fetchCandidateBody 同路，但把「为什么没拿到」也交出来。
 *
 * 三态必须分开，混成一个 null 会把两件性质完全不同的事写成同一句话：
 *   - `not-found`：404。**确定的事实** —— 这个仓库里没有这个路径。
 *     它可以被排除，不构成任何不确定性。
 *   - `network`：连接被重置/超时。**未知** —— 正文可能就在那儿，只是没读到。
 *     这种候选必须计入「未读」，否则「读到的那个就赢」就成了抽签。
 *   - `bad-input`：调用方传了空的 repo/path，属于编程错误。
 *
 * 实测依据（2026-12-11，skill-creator 的 8 个候选）：3 个 ECONNRESET、
 * 3 个 404、2 个 200。混算成 unreachable=6 会让「97 个候选只读到 2 个」
 * 看起来像网络全线崩，而真相是其中一半是干净的「不在这个仓库」。
 *
 * @returns {Promise<{body:string|null, reason:'ok'|'not-found'|'network'|'bad-input'}>}
 */
export async function fetchCandidateBodyDetailed(candidate, { token = null, fetchImpl = fetch, deadline = 0 } = {}) {
  const repo = String(candidate?.repo ?? '')
  const path = String(candidate?.path ?? '')
  if (!repo || !path) return { body: null, reason: 'bad-input' }
  // **`deadline` 是整行的预算，不是这一个候选的预算。**
  //
  // 不传它的时候，单次调用最坏要 2 通道 × 3 轮 × (15s 超时 + 退避) ≈ 93.6 秒，
  // 已经超过 `ROW_TIMEOUT_MS = 90_000`；而 `pickByContent` 一次最多探 8 个候选。
  // 2026-12-12 真机就是这样让 3 个 skill 在「判定期抛错：单行审计超时（90 秒）」，
  // 单独跑却 1 秒就能出结果 —— 差别只在有没有排队。
  //
  // 判据：剩余不足一轮（15s 超时 + 0.6s 退避）时不再开新轮，
  // 把「没读到」如实报成 `deadline`，让上层按 unknown 处理而不是整行被丢掉。
  const exhausted = () => deadline > 0 && Date.now() + REQUEST_TIMEOUT_MS + 600 > deadline

  const headers = { 'user-agent': 'dsh-auto-update/0.2' }
  // raw 用 Bearer 也接受；私有仓库候选才需要它，公开仓库给了也无害。
  if (token) headers.authorization = `Bearer ${token}`

  // 两条通道，**顺序有实测依据**（2026-12-11 本机）：
  //
  // `raw.githubusercontent.com` 对 Node 的 OpenSSL 栈做选择性重置：
  // 同一时刻 curl(Windows/Schannel) 拿到 200 / 21340B / 0.26s，Node 连跑三次
  // 全部 `ECONNRESET`；而 `api.github.com` 与 `github.com` 在 Node 下都 200。
  // 所以这不是 IP 封锁，是「按客户端 TLS 栈」挑着掐 —— 单靠重试救不回来。
  //
  // 备用通道 `api.github.com/repos/.../contents?ref=HEAD` 带
  // `Accept: application/vnd.github.raw` 返回同样的正文，实测 200 / 21216B。
  // 代价是吃 API 配额（每文件 1 次）。因此先试 raw（免费、无限），
  // 只有它失败且**有 token** 时才走 API（没 token 的 API 调用只会拿到
  // 60 次/小时 的匿名配额，比 raw 更容易撞墙）。
  const attempts = [
    { url: `https://raw.githubusercontent.com/${repo}/HEAD/${path}`, headers, via: 'raw' },
  ]
  if (token) {
    attempts.push({
      url: `https://api.github.com/repos/${repo}/contents/${path}?ref=HEAD`,
      headers: { ...headers, accept: 'application/vnd.github.raw' },
      via: 'api-contents',
    })
  }

  for (const attempt of attempts) {
    // 3 轮退避，不是 2 轮。实测（2026-12-11 本机，分组抽样）：
    //   rounds=2 delay=400ms -> 4/6 成功
    //   rounds=3 delay=600ms -> 6/6 成功
    // 这条链路被掐是按**时间窗口**发生的（同一时刻连打 20 次 plain UA 也 20/20，
    // 换个时刻连打 12 次全 ECONNRESET），所以「多熬一轮」比「换 UA」有效。
    for (let round = 0; round < 3; round += 1) {
      // 预算见函数头：攒不到一轮就别开，否则挤掉的是整行。
      if (exhausted()) return { body: null, reason: 'deadline' }
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS)
      try {
        const res = await fetchImpl(attempt.url, { headers: attempt.headers, signal: controller.signal })
        // 404 是**确定的事实**（这个路径不存在），换通道也没用。
        if (res.status === 404) return { body: null, reason: 'not-found' }
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        const buf = Buffer.from(await res.arrayBuffer())
        return { body: buf.subarray(0, CONTENT_MAX_BYTES).toString('utf8'), reason: 'ok' }
      } catch {
        // 退避后重试同一个通道；三轮都失败就换下一个通道。
        if (round < 2) await new Promise((r) => setTimeout(r, 600 * (round + 1)))
      } finally {
        clearTimeout(timer)
      }
    }
  }
  return { body: null, reason: 'network' }
}

/**
 * 多个候选时，用**内容相似度**挑出最像本地那一份的来源。
 *
 * 这是第 3 档之后、第 4 档之前的「第 3.5 档」。存在理由：本机 272 个 skill
 * 里 248 个只有 `SKILL.md` 一个文件、没有 sidecar，而 code search 常常同时
 * 命中「真上游」和「注册表索引桩」两个仓库，光看路径分不出来 ——
 * `apk-redteam-pipeline` 就是这种情况（21340B 的正本 vs 640B 的桩）。
 *
 * ## 判据只有一条绝对门限
 *
 * `best.score >= CONTENT_MATCH_MIN` 即命中。**不要求领先第二名**，理由见
 * `CONTENT_TIE_EPSILON` 的注释：内容相同的多个候选是同一 skill 的镜像，
 * 指向同一个答案；要求领先只会把它们判成「没有结论」。
 *
 * 分数在 `CONTENT_TIE_EPSILON` 内视为同分，按「路径浅 → repo 字典序」
 * 排定，保证同一个输入每次都给出同一个候选（可复现，不是随机）。
 *
 * @param {Array<{repo:string, path:string, url:string}>} candidates - 候选列表。
 * @param {string} localBody - 本地归一化前的 SKILL.md 正文。
 * @param {object} opts - `{ token, fetchImpl }`。
 * @returns {Promise<object|null>} 命中返回带证据的结果；一个都取不到或全不够像返回 null。
 */
/**
 * 读一份 SKILL.md 正文里 frontmatter 的 `name:`。
 *
 * ## 为什么要读它（2026-12-15 实测定的判据）
 *
 * 本机 206 条已定源 skill 逐条抓上游正文：**174 条 name 与本机完全一致，
 * 0 条不一致**。所以「名字不符 → 定源到别的 skill」这个失败形态在本库上
 * 未发生。但它在**结构上**确实可能发生：集合仓库里同名目录很多
 * （`offensive-windows-boundaries` 在 6 个 Claude-Red 集合仓库里各有一份），
 * 目前全靠 0.55 的正文相似度阈值挡着，而余量只有 0.002：
 * 实测 `offensive-windows-mitigations` 最高分 **0.548**，差 0.002 就会被钉住。
 *
 * ## 为什么不是「必须有 name: 才参与比对」
 *
 * 那是错的，会把 26 条合法坐标全部误杀 —— `Dark-Night0/Claude-Red` 下的
 * SKILL.md **本体就没有 frontmatter**（实测 26/26），而它们是正确来源。
 * 所以只能反向用：**两边都写了 name 且不同 → 拒绝**；一边没写就退回正文判。
 *
 * @param {string} body - 上游 SKILL.md 原文。
 * @returns {string|null} 归一化后的名字；没写或读不出返回 null。
 */
export function upstreamSkillName(body) {
  const fm = splitFrontmatter(body)
  if (!fm.ok) return null
  const name = readScalar(fm.head, 'name')
  if (name === null) return null
  const trimmed = String(name).trim()
  return trimmed === '' ? null : trimmed
}

/**
 * 把 pickByContent 的失败拆成人话。
 *
 * 为什么单独写一个：2026-12-12 真机上 `find-source` 报出
 * 「内容全部取不到（0/4 失败，本机网络间歇性重置）」——
 * `0/4 失败` 与「网络重置」不可能同时成立：那 4 个候选是同一个仓库里的
 * 猜测路径，实际全是 **404**。把「路径不存在」写成「网络不好」是把事实
 * 降级成不确定，下游会一直重试一件本来就不存在的东西。
 * @param {{unreachable?: number, notFound?: number, attempted?: number}} picked
 */
export function describeMisses(picked) {
  const attempted = Number(picked?.attempted) || 0
  const net = Number(picked?.unreachable) || 0
  const gone = Number(picked?.notFound) || 0
  const parts = []
  // 顺序有意：先说事实（404），再说不确定（网络）。
  // 两者都不存在时不能留空，否则理由会变成一句没有信息量的套话。
  if (gone) parts.push(`${gone}/${attempted} 个候选是 404（这些路径本来就不存在，不是没读到）`)
  if (net) parts.push(`${net}/${attempted} 个候选网络取不到（本机到 raw.githubusercontent.com 会被时间窗口掐断）`)
  if (!parts.length) parts.push(`${attempted} 个候选都没取到正文（原因未分类）`)
  return parts.join('；')
}

/**
 * 把 `pickByContent` 的**否定型** verdict 翻成一句人话，用于拼理由。
 *
 * ## 为什么单独写一个
 *
 * 2026-12-16 真机：三条自研 skill 被路径名闸拒后，reason 里直接报了
 * `最高 undefined < 门限 0.55` —— 因为 `identity-mismatch` 这个 verdict
 * **没有 `best` 字段**（它是在 sort 之前就把候选剔光的，根本还没产生 best）。
 * 四处拼接都写成「最高 + picked.best」的裸插值，于是四个调用点、四种
 * verdict 只要有一个不匹配就会漏 `undefined` 给用户看。
 *
 * 那是用户可见的文案，不是日志：面板上会出现「最高 undefined」。修法不是
 * 在每处补 `?? '-'`（那只是把一种错字换成另一种），而是**把 verdict 到人话
 * 的映射收在一处**，新增 verdict 时只需要改这一个函数。
 *
 * @param {{verdict?: string, best?: number, identityRejected?: Array, pathRejected?: Array, rejected?: Array, attempted?: number, notFound?: number}} picked
 * @returns {string} 可直接拼进 reason 的一句（不带前导标点）。
 */
export function describeRejection(picked) {
  const best = Number.isFinite(picked?.best) ? String(picked.best) : null
  switch (picked?.verdict) {
    case 'no-match':
      return best
        ? `读到的正文都不够像（最高 ${best} < 门限 ${CONTENT_MATCH_MIN}）`
        : `读到的正文都不够像（< 门限 ${CONTENT_MATCH_MIN}）`
    case 'identity-mismatch': {
      // 两种拒绝原因分开说：上游写了 name:、或路径目录名对不上。
      const idr = Array.isArray(picked?.identityRejected) ? picked.identityRejected : []
      const pr = Array.isArray(picked?.pathRejected) ? picked.pathRejected : []
      const bits = []
      if (idr.length) {
        bits.push(`上游写的 \`name:\` 不是这个 skill（${idr.map((r) => `${r.repo} 写的是 ${r.upstreamName}`).join('；')}）`)
      }
      if (pr.length) {
        bits.push(`路径目录名也对不上（${pr.map((r) => `${r.repo} 的目录是 ${r.stem}`).join('；')}）`)
      }
      return bits.length
        ? `${bits.join('，')} —— 这些同名目录指的是**另一个** skill`
        : '身份对不上 —— 这些同名目录指的是**另一个** skill'
    }
    case 'unreachable':
      return `一个正文都没读到：${describeMisses(picked)}`
    case 'all-gone':
      return `${picked?.notFound}/${picked?.attempted} 个路径全是 404`
    case 'no-skill-md': {
      const rej = Array.isArray(picked?.rejected) ? picked.rejected.length : 0
      return `${rej} 个候选的路径都不是 SKILL.md（结构上就不是 skill，未下载比对）`
    }
    case 'too-short':
      return '本地正文过短，无法比对'
    default:
      // 未知 verdict：宁可说「不确定」也不漏 undefined。
      return '没有候选能确认是同一份'
  }
}

export async function pickByContent(candidates, localBody, opts = {}) {
  const local = normalizeSkillBody(localBody)
  // 本地正文太短就没有可比性（几个词的 stub 会和任何文档都「像」）。
  if (local.length < 80) return { verdict: 'too-short', evidence: [] }
  // `deadline` 是整行的预算（见 fetchCandidateBodyDetailed 头注释）。
  // 它在这一层的作用是**限制探测规模**：预算越少，能真正读完的候选越少，
  // 与其让前 8 个各吃一段超时再整行被丢弃，不如早停并把「没探到」如实说出来。
  const deadline = Number(opts.deadline) || 0

  // 探测多少个候选。GitHub 那两档候选本来就只有几条，3 足够；
  // skills.sh 一路一次能返回近百个仓库（`skill-creator` 实测 97 个
  // `owner/repo`），沿用 3 等于「随机挑两个就下结论」—— 实测就是这样
  // 让 97 个仓库里只有 2 个进了比对。调用方可以按候选规模上调。
  const limit = Number.isFinite(opts.maxFetch) && opts.maxFetch > 0 ? Math.floor(opts.maxFetch) : CONTENT_FETCH_MAX

  // **结构闸：先剔掉路径上不是 SKILL.md 的候选，再花预算下载。**
  //
  // 位置有意放在 `slice` **之前**：预算（`limit`）是「最多下几份正文」，
  // 让文档页占用名额会把真正的候选挤掉 —— 实测网页搜索一次给 8 个候选，
  // 其中夹杂 docs/ 页面时，探测预算就被这些注定不合格的候选吃掉。
  //
  // 被剔掉的单独记账（`rejected`），不并进 `notFound`：它们**取得到正文**，
  // 只是结构上不该参与比对。把两者混算会把「结构不对」说成「文件不存在」，
  // 又把「文件不存在」说成「网络不好」—— 同一个错误在前面已经犯过两次。
  const rejected = []
  const eligible = []
  for (const c of candidates) {
    if (pathLooksLikeSkillMd(c?.path)) eligible.push(c)
    else rejected.push({ repo: c?.repo ?? null, path: c?.path ?? null })
  }
  const probe = eligible.slice(0, limit)
  const scored = []
  const failed = []
  let notFound = 0
  for (const c of probe) {
    // 预算耗尽就停：剩下的候选归入「未读」，不算 404 也不算读过。
    if (deadline > 0 && Date.now() > deadline) { failed.push(c); continue }
    const got = await fetchCandidateBodyDetailed(c, { ...opts, deadline })
    if (!got.body) {
      // 404 = 这个仓库确实没有这个路径，属于**事实**，不进入「未读」；
      // 网络失败才是未知。两者混算会把「一半路径本来就不存在」说成「网络崩了」。
      // `deadline` 同理：那是「这次没轮上」，不是「读不到」。
      if (got.reason === 'not-found') notFound += 1
      else failed.push(c)
      continue
    }
    scored.push({ candidate: c, score: similarity(local, normalizeSkillBody(got.body)), bytes: got.body.length, upstreamName: upstreamSkillName(got.body) })
  }

  // 第二轮：只补第一轮取不到的那几个。
  //
  // 理由不是「重试总没错」，而是这条链路的失败形态很特别：raw.githubusercontent.com
  // 的连接被按**时间窗口**掐（同一时刻连打 20 次也能 20/20，换个时刻连打 12 次
  // 全 ECONNRESET）。fetchCandidateBody 内部已有 3 轮 600ms 退避，能救回大多数；
  // 但一轮探测里总有最后几个卡在窗口内。隔一会儿整体补一遍，实测能把
  // 「97 个候选只读到 2 个」抬到「探测 8 个读到 6-8 个」。
  //
  // 这一轮不改变判据：补到的候选与第一轮同分同权参与排序，
  // 只是让「读不到」接近真实的「读不到」，而不是「这会儿读不到」。
  if (failed.length) {
    await new Promise((r) => setTimeout(r, 900))
    for (const c of failed) {
      if (deadline > 0 && Date.now() > deadline) break
      const got = await fetchCandidateBodyDetailed(c, { ...opts, deadline })
      if (!got.body) {
        if (got.reason === 'not-found') notFound += 1
        continue
      }
      scored.push({ candidate: c, score: similarity(local, normalizeSkillBody(got.body)), bytes: got.body.length, upstreamName: upstreamSkillName(got.body) })
    }
  }
  // `unreachable` 只统计**网络失败**（未知）；`notFound` 单独交出去当事实。
  const unreachable = probe.length - scored.length - notFound

  // **一个候选都没取到**和**取到了但都不像**必须分开报：前者是网络/404
  // 造成的不确定（unknown），后者是拿到了证据仍然否定（no-match）。
  // 合成一个 null 曾让 `apk-redteam-pipeline` 在真上游 21340B 存在的情况下
  // 报出「内容都不够像」—— 事实是两次 fetch 都被本机重置了，一个字都没读到。
  if (scored.length === 0) {
    // **全部 404 是事实，不是不确定。** 这条分支原来一律报 unreachable，于是
    // 2026-12-12 真机上 4 个猜测路径全 404 也被写成「没读到」，并且直接把
    // unknown 返回给用户 —— 第 3 档 GitHub code search 根本不会跑，而它
    // 「按 filename:SKILL.md 精确命中」才是唯一能给出真实路径的那一档。
    // 猜测路径本来就该大量 404，不能让它把整条链路掐断。
    // 结构闸把候选全剔光，与「一个都没读到」是两件事：这里一个网络请求都没发。
    // 不单独报的话，用户会看到「网络取不到」而真相是「搜到的全是文档页」。
    if (probe.length === 0 && rejected.length > 0) {
      return { verdict: 'no-skill-md', rejected, unreachable: 0, notFound: 0, attempted: 0, evidence: [] }
    }
    if (probe.length > 0 && notFound === probe.length) {
      return { verdict: 'all-gone', rejected, unreachable: 0, notFound, attempted: probe.length, evidence: [] }
    }
    return { verdict: 'unreachable', rejected, unreachable, notFound, attempted: probe.length, evidence: [] }
  }

  // 排序键：分数降序 → 路径段数升序（`skills/x/SKILL.md` 优于
  // `plugins/y/skills/x/SKILL.md`，前者是正本布局）→ repo 字典序（兜底，
  // 让同分结果可复现）。三个键都是确定性的，不依赖 Map 插入顺序。
  const depth = (x) => String(x.path || '').split('/').filter(Boolean).length

  // ── 身份闸：两边都写了 `name:` 且不同 → 直接剔掉，不参与排序 ──────────
  //
  // 2026-12-15 实测定下的判据：本机 206 条已定源 skill 里 174 条 name 一致、
  // 0 条不一致，所以这不是「已经发生的事故」，而是**余量只有 0.002 的风险**：
  // `offensive-windows-mitigations` 在 6 个 `*/Claude-Red` 里最高分 0.548，
  // 离 `CONTENT_MATCH_MIN = 0.55` 只差 0.002 —— 上游任何一次小改动就会把它
  // 钉到某个别人的镜像仓里，而面板上会表现为「有上游」并允许点更新（把别人的
  // 正文写进本地这份 skill）。
  //
  // **只在两边都有 name 时才判**：`Dark-Night0/Claude-Red` 下 26 份 SKILL.md
  // 本体没有 frontmatter，但它们是正确来源；要求「必须有 name」会把它们全误杀。
  const localName = String(opts.localName ?? '').trim() || null
  const identityRejected = []
  // 可接受的身份集合：调用方显式给的 `opts.localName`（通常是目录名）
  // **加上**本地 SKILL.md 自己写的 `name:`。两者常常只差一个词
  // （目录叫 `implicit-cad`、frontmatter 写 `implicits`），取并集才不会
  // 把自己的两份写法之一误判成「身份不对」。
  //
  // 只叠一个名字而不是要求两者相等：目录名与 frontmatter 名不一致本身
  // 就是本库的真实形态（实测 265 条里有多例），那件事由别的检查负责，
  // 不该让这个闸顺带把合法行剔掉。
  const acceptNames = new Set()
  if (localName) acceptNames.add(localName)
  const localFmName = upstreamSkillName(localBody)
  if (localFmName) acceptNames.add(localFmName)
  if (acceptNames.size > 0) {
    const kept = []
    for (const s of scored) {
      const up = s.upstreamName
      if (up !== null && !acceptNames.has(up)) {
        identityRejected.push({ repo: s.candidate.repo, path: s.candidate.path, upstreamName: up })
        continue
      }
      kept.push(s)
    }
    scored.length = 0
    scored.push(...kept)
  }

  // ── 路径名闸：候选目录名与本地 skill 名毫无共同词 → 这是**另一个** skill ──
  //
  // 2026-12-16 实测的缺陷：`pickByContent` 读 `opts.localName`，但全仓没有
  // 任何调用点传入它（已在本次修复里补上）。而**即使传了** localName，上面那道
  // 身份闸也只在「上游 frontmatter 写了 `name:`」时生效（`if (up !== null)`）——
  // 上游没写 `name:` 的候选依然只看相似度，于是 2026-12-16 全量缓存里 5 条
  // 零共同词的误配全部通过了。路径名是**总存在**的信息，不依赖上游写不写元数据。
  //
  // 标定见 `pathNameAgrees()` 的文档注释：272 条有共同词的全是真命中，5 条零
  // 共同词的全是误配 —— 这是一个只有假阳性、没有假阴性的判据。
  //
  // 仍叠一道 score 上限 `PATH_NAME_TRUST_SCORE`：给「改名重发」留余地。
  // 两条都要满足才否决（`!agrees && score < 上限`），任何一条不成立就放过。
  const pathNameMax = Number(opts.pathNameTrustScore ?? PATH_NAME_TRUST_SCORE)
  const pathRejected = []
  const round = (n) => Math.round(n * 1000) / 1000
  if (acceptNames.size > 0) {
    const keptByPath = []
    for (const s of scored) {
      const stem = skillPathStem(s.candidate?.path)
      // 路径只有一段（裸 `SKILL.md`）时没有目录名可判：**不能否决**。
      if (stem === null) { keptByPath.push(s); continue }
      if (pathNameAgrees(stem, acceptNames)) { keptByPath.push(s); continue }
      // 目录名对不上，但正文几乎逐字相同 → 可能是改名重发的同一份，放过。
      if (s.score >= pathNameMax) { keptByPath.push(s); continue }
      pathRejected.push({ repo: s.candidate.repo, path: s.candidate.path, stem, score: round(s.score) })
    }
    scored.length = 0
    scored.push(...keptByPath)
  }

  scored.sort((a, b) => {
    if (Math.abs(b.score - a.score) > CONTENT_TIE_EPSILON) return b.score - a.score
    const d = depth(a.candidate) - depth(b.candidate)
    if (d !== 0) return d
    return String(a.candidate.repo).localeCompare(String(b.candidate.repo))
  })

  const best = scored[0]
  const evidence = scored.map((s) => ({
    repo: s.candidate.repo, path: s.candidate.path, score: round(s.score), bytes: s.bytes,
  }))

  // 两道闸把候选剔光了：这是**有证据的否定**，不是「没读到」。
  // 必须与 `unreachable`（网络问题，未知）分开 —— 否则下游会一直重试一件
  // 已经被名字或路径名否定了的事。
  if (scored.length === 0 && (identityRejected.length > 0 || pathRejected.length > 0)) {
    return {
      verdict: 'identity-mismatch',
      rejected,
      identityRejected,
      pathRejected,
      localName,
      unreachable,
      notFound,
      attempted: probe.length,
      evidence: [],
    }
  }

  if (best.score < CONTENT_MATCH_MIN) {
    return { verdict: 'no-match', rejected, identityRejected, pathRejected, unreachable, notFound, attempted: probe.length, best: round(best.score), evidence }
  }

  // 有多少个候选与第一名同分 —— 只是**记录**，不影响是否命中。
  const tied = scored.filter((s) => Math.abs(best.score - s.score) <= CONTENT_TIE_EPSILON).length

  return {
    verdict: 'picked',
    rejected,
    pathRejected,
    repo: best.candidate.repo,
    path: best.candidate.path,
    url: best.candidate.url,
    score: round(best.score),
    tied,
    unreachable,
    notFound,
    attempted: probe.length,
    evidence,
  }
}

/**
 * 给一个 skill 判定来源。
 *
 * @param {object} entry - `{ name, dir, metaFile, source, slug, namespace, md }`。
 * @param {object} opts - `{ token, fetchImpl }`。
 * @returns {Promise<object>} `{ verdict, reason, repo, path, url, candidates, weak }`。
 */
export async function resolveSkillSource(entry, opts = {}) {
  // 同一个 opts 对象会被整轮审计复用（一路传下来）。第 0.5 档失败时把缓存判定
  // 记在 opts 上，若不在这里清掉，上一条 skill 的市场判定会漏给下一条 ——
  // 那正是「一条来源污染 285 条」的形态。
  delete opts._marketVerdict
  delete opts._skillsShNote
  delete opts._webNote
  delete opts._workbuddyNote
  delete opts._collectionNote
  // 每条 skill 的**身份名**（目录名）。
  //
  // 不能写进 `opts`：那个对象被整轮审计复用，写进去上一条 skill 的名字会
  // 漏给下一条 —— 正是本文件里已经记录过的「一条来源污染 285 条」的形态。
  // 改为每次调用浅拷贝一份带上。
  //
  // 传它的用途见 `pickByContent` 里的身份闸与路径名闸：**不传则两道闸都退化
  // 成「只看相似度」**，2026-12-16 标定出的 5 条零共同词误配就是这么进来的
  // （`jeb-headless-mcp-boot` → `minecraft-jev` 等）。
  const localSkillName = String(opts.localName ?? entry?.name ?? '').trim() || null
  const withName = (o = {}) => ({ ...o, localName: localSkillName })
  // 第 0 档：**市场来源**（本机实测 2026-12-11，20 个 skill 全在这一档）。
  //
  // `_skillhub_meta.json` 写的是 `"source": "skillhub"` —— 一个**字符串**，
  // 不是对象。第 1 档的 `typeof source === 'object'` 因此把它整体跳过，
  // 于是 20 个明明来自市场的 skill 被当成「没有 sidecar」，一路走到 GitHub
  // 反查（`aihot` 就这样被判成 ambiguous，两个候选都比它的真实来源更不像）。
  // 判定成本最低、证据最硬的恰恰是这一档：sidecar 在场 + source 是已知市场名。
  const rawSource = entry?.meta?.source ?? entry?.source
  if (typeof rawSource === 'string' && rawSource.trim()) {
    const registry = rawSource.trim().toLowerCase()
    const slug = typeof entry?.meta?.slug === 'string' && entry.meta.slug
      ? entry.meta.slug
      : (typeof entry?.slug === 'string' && entry.slug ? entry.slug : entry?.name ?? null)
    // 只有已知市场才给可点开的 URL；未知 registry 名照样报市场来源，但不编 URL。
    const known = {
      skillhub: (s) => (s ? `https://skillhub.cn/skills/${encodeURIComponent(s)}` : 'https://skillhub.cn'),
      clawhub: (s) => (s ? `https://clawhub.com/skills/${encodeURIComponent(s)}` : 'https://clawhub.com'),
    }
    const toUrl = known[registry]
    return {
      verdict: 'market',
      reason: `sidecar 记录了市场来源（registry=${registry}${slug ? `，slug=${slug}` : ''}，本地版本 ${entry?.meta?.version ?? '未记录'}）`,
      repo: null, path: null,
      url: toUrl ? toUrl(slug) : null,
      registry,
      slug,
      localVersion: entry?.meta?.version ?? null,
      candidates: [], weak: false,
    }
  }

  // 第 0.5 档：**workbuddy 市场缓存的绝对 filePath**。
  //
  // 为什么要这一档：本机 265 条 local-only skill 里只有 13 条 sidecar 带 version，
  // 215 条连 version 都没有 —— 它们的来源唯一线索就在 `~/.workbuddy/.skill-list-cache.json`
  // 里，而那里每条都带 `filePath` 绝对路径。目录对得上就是硬证据，不需要猜。
  // 这一档排在 sidecar 之后：sidecar 是 skill 自带的、更本地；缓存是外部记录，
  // 可能过期（savedAt / version 字段都在，过期与否交给调用方判断）。
  {
    const cachePaths = Array.isArray(opts.marketCachePaths) ? opts.marketCachePaths : []
    if (cachePaths.length && entry?.dir) {
      const existsFn = opts.exists || existsSync
      const readFn = opts.readText || ((q) => readFileSync(q, 'utf8'))
      const realFn = opts.realpath || ((q) => realpathSync(q))
      const mkt = readWorkbuddyMarket(cachePaths, existsFn, readFn, entry.dir, realFn)
      // **缓存里目录命中 ≠ 市场来源。** 实测（2026-12-12）184 条被判成
      // `market` 的记录里，只有 2 条真的有 `marketplaceSource`；剩下 182 条
      // 缓存写的是 `source: "userSettings"` —— 那是用户在 WorkBuddy 设置里
      // 自己添加的目录，WorkBuddy 只是把它一起列进了缓存。把它们说成
      // 「市场里登记过」等于告诉用户「这可能是别人发布的、有新版可装」，
      // 而真相是用户自己写的、根本没有上游 —— 判据污染。
      //
      // 判据取缓存自己的 `source` 字段（299/299 条都有，不是推断）：
      //   · `builtin`   → WorkBuddy 内置，随宿主版本走，不是市场条目；
      //   · `userSettings` → 用户设置里加的目录；
      //   · `connector` / `plugin` → 由插件贡献；
      //   · 只有 `marketplaceSource` 非空才是真正的市场安装。
      // 非市场条目一律**跳过这一档继续往下找**（skills.sh / 网页搜索仍可能
      // 找到它们真正的上游仓库，那才是用户要的答案）。
      const isRealMarketEntry = Boolean(mkt.hit && mkt.hit.marketplaceSource)
      if (mkt.hit && !isRealMarketEntry) {
        // 记下「缓存里见过这条，但不是市场来的」，供最终失败时交代清楚：
        // 用户需要知道「WorkBuddy 见过它」，否则会以为工具压根没看缓存。
        opts._workbuddyNote = `WorkBuddy 缓存里有这个目录（登记名 ${mkt.hit.name || '?'}`
          + `${mkt.hit.source ? `，来源类别 ${mkt.hit.source}` : ''}`
          + `${mkt.hit.source === 'userSettings' ? ' —— 用户在设置里自己添加的，不是市场安装' : ''}）`
      }
      if (isRealMarketEntry) {
        const h = mkt.hit
        // 能不能拼出商品页：**只认已知市场**。
        // `marketplaceSource` 现在已必然是市场名（上面 isRealMarketEntry 保证），
        // 但「是市场」不等于「知道它的商品页 URL 长什么样」——本机实测
        // `marketplaceSource: "marketplace"`（美团那条）就没有对应 URL 模板，
        // 硬拼会造出一个 404 链接。
        //
        // `linkable` 必须与 `url` 同源：它唯一的含义是「这个 entry 有可点开的
        // 商品页」。早先写成 `Boolean(h.slug && h.marketplaceSource)`，于是
        // 美团那条报 `linkable: true` 而 `url: null` —— 面板会渲染成一个点了
        // 没反应的按钮。判据要跟着事实走，不能跟着「字段有没有」走。
        const url = h.slug && h.marketplaceSource === 'skillhub'
          ? `https://skillhub.cn/skills/${encodeURIComponent(h.slug)}`
          : (h.slug && h.marketplaceSource === 'clawhub'
            ? `https://clawhub.com/skills/${encodeURIComponent(h.slug)}`
            : null)
        const canLink = Boolean(url)
        const marketVerdict = {
          verdict: 'market',
          // 版本与是否手改都要报出来：两者都决定「更新会不会覆盖用户改动」。
          reason: `workbuddy 市场缓存记录了这个目录（登记名 ${h.name || '?'}`
            + `${h.slug ? `，slug=${h.slug}` : ''}${h.version ? `，版本 ${h.version}` : ''}`
            + `${h.marketplaceSource ? `，市场 ${h.marketplaceSource}` : '，**未记录来源市场**'}`
            + `${h.isMarketContentEdited ? '，**内容已被本地修改**' : ''}）`
            + (canLink ? '' : '；知道它来自哪个市场，但没有该市场的商品页 URL 模板，'
              + '拼不出可点开的链接（版本号仍在，仍能判要不要更新）'),
          repo: null, path: null,
          url,
          registry: h.marketplaceSource || null,
          slug: h.slug || null,
          localVersion: h.version || null,
          editedLocally: h.isMarketContentEdited === true,
          linkable: canLink,
          evidence: 'workbuddy-market',
          candidates: [], weak: false,
        }
        // 缓存只记了目录、没记来源市场的（实测 299 条里 279 条），不能就这样停下：
        // 「登记过」不等于「查到来源」。227 条其实能经 skills.sh 找到上游仓库，
        // 所以记下来继续往下找，全部档位都失败时再退回这条。
        if (canLink) return marketVerdict
        opts._marketVerdict = marketVerdict
      }
    }
  }

  // 第 1 档：sidecar 说了算。
  // `meta` 是 `readSkillSidecars` 合并后的对象；兼容直接传 `source` 的旧形状。
  const source = rawSource
  if (source && typeof source === 'object') {
    const type = String(source.type ?? '').toLowerCase()
    if (type === 'local') {
      return {
        verdict: 'local',
        reason: `sidecar 标注为本机自有（installedVia=${entry?.meta?.installedVia ?? source.installedVia ?? '未知'}，路径 ${source.path || '未记录'}）`,
        repo: null, path: null, url: null, candidates: [], weak: false,
      }
    }
    const repo = typeof source.repo === 'string' && source.repo ? source.repo
      : (typeof source.repository === 'string' && source.repository ? source.repository : null)
    if (repo) {
      return {
        verdict: 'found',
        reason: `sidecar 记录了上游仓库（type=${type || '未知'}${source.branch ? `，branch=${source.branch}` : ''}）`,
        repo, path: typeof source.path === 'string' ? source.path : null,
        url: `https://github.com/${repo}`, candidates: [], weak: false,
      }
    }
  }

  // 第 2 档：SKILL.md 的 frontmatter 自己写了 repository。
  //
  // **这一档必须先把 path 定下来，定不下来才继续往下找。**
  //
  // 2026-12-14 真机：`earthtojake/text-to-cad` 这一个仓库里有 8 个 skill
  // （cad / fea / pcb / render / print3d / implicits / engineering-drawing /
  // robot-simulation），每个的 frontmatter 都写 `metadata.repository:
  // earthtojake/text-to-cad`，正文**逐字节等于**上游（实测 sim=1.000、
  // identical=true）。但这里原来直接 `return { repo: fromFront, path: null }`
  // 就结束了 —— path 为 null，下游没有正文可比，只能退到时间判据；而本地
  // SKILL.md 的 mtime 是**刚安装的时刻**（2026-12-14 15:20），远新于上游
  // author date（2026-12-12），于是 7 条被判成 `local-only` + 「本地改过，
  // 上游没有对应更新」。用户看到的是「新装的 skill 发现不了」。
  //
  // 为什么不能把 `path: null` 直接交给下游：下游要 path 才能取正文，而没有
  // 正文就只能靠 mtime —— 这条路径是**结构上恒假**的，不是偶发。
  //
  // 为什么用「常规路径 + 正文验证」而不是只信路径：同一个仓库里 skill 名与
  // 目录名不一定一致（`implicits` 与 `implicit-cad` 是两个不同 skill，只差
  // 一个字母），猜错会指向另一份 skill 的正文。所以每个候选路径都要真的
  // 取回来比一遍，score >= CONTENT_MATCH_MIN 才算数。
  const fromFront = repoFromFrontmatter(entry?.md)
  if (fromFront) {
    const base = { verdict: 'found', repo: fromFront, candidates: [], weak: false }
    // 候选路径按「最可能」排序；全部取不到或都不像时**不返回**，落到下面档位。
    const tryPaths = skillPathsFor(entry?.name)
    if (tryPaths.length) {
      const picked = await pickByContent(
        tryPaths.map((p) => ({ repo: fromFront, path: p, url: `https://github.com/${fromFront}/blob/HEAD/${p}` })),
        entry?.md,
        { ...opts, localName: localSkillName, maxFetch: Math.min(tryPaths.length, 4) },
      )
      if (picked.verdict === 'picked') {
        return {
          ...base,
          reason: `SKILL.md 的 frontmatter 里写了仓库地址，且该仓库内 ${picked.path} 的正文与本地一致（相似度 ${picked.score}）`,
          path: picked.path,
          url: picked.url,
          similarity: picked.score,
          score: picked.score,
          evidence: picked.evidence || [],
        }
      }
      // 记下「frontmatter 给了仓库，但仓库里没找到对得上的正文」，
      // 供最终失败时交代清楚 —— 否则用户只会看到「来源没找到」。
      opts._frontmatterNote = `frontmatter 指向 ${fromFront}，但该仓库的 ${tryPaths.length} 个常规路径`
        + `（${tryPaths.join(' / ')}）都没取到与本地一致的正文`
        + (picked.verdict === 'unreachable' ? '（网络没读到，不能断言不存在）' : '')
    }
    // 连常规路径都试不出来（entry.md 太短等）：仍报 found+repo，但**明说缺 path**，
    // 并用 `pathMissing` 让下游按「不能比正文」处理而不是当成确认过的来源。
    return {
      ...base,
      reason: 'SKILL.md 的 frontmatter 里写了仓库地址，但没能定位到该仓库内的文件路径'
        + '（无法逐份比对正文，因此不能断言本地版本与上游的关系）',
      path: null, url: `https://github.com/${fromFront}`,
      pathMissing: true,
    }
  }

  // 第 2.5 档：**skills.sh 社区检索**（不限流、不要 key）。
  //
  // 为什么排在 GitHub code search **之前**：code search 认证后每分钟只有 10 次
  // （实测 remaining=0），265 条 local-only 跑一轮必然撞墙，撞墙之后只能报
  // 「没查成」——那对用户毫无用处。skills.sh 的 `/api/search` 直接返回
  // `source: "owner/repo"`，正是缺的那个坐标，而且实测不限流。
  //
  // 但**命中名字不等于同一个 skill**：`q` 是 algolia 模糊检索，
  // `baseline-audit` 只返回过名字相近的另一份。所以这一档只当「候选仓库生成器」，
  // 一律交给 `pickByContent` 做正文比对，score >= CONTENT_MATCH_MIN 才算 found。
  // 它一个候选都没产出时（`verdict: 'none'`）不改变后续档位的行为。
  // 第 2.2 档：**集合仓库**（一棵 tree 换一整个仓库的 skill 清单）。
  //
  // 为什么排在 skills.sh **之前**：暖机之后它是**纯内存查表**（零请求），
  // 而 skills.sh 每次都要打一次网络；且它给的路径是「目录名精确等于 skill 名」
  // 的查表结果，比 algolia 的模糊名字命中更硬。暖机的 15 个请求在整轮审计里
  // 只付一次（见 `lib/collection-repos.js` 头注释的「每轮只暖一次」）。
  //
  // 为什么不能直接 return found：目录叫 `implicits` 的可能真是另一个 skill
  // （`implicit-cad` 与它只差一个字母），所以候选仍要过 `pickByContent` 比正文。
  //
  // `opts.collectionRepos === false` 是关掉这一档的唯一开关，给「本机网络完全
  // 不通、连 15 个树的超时都不想付」的场景用。
  if (opts.collectionRepos !== false) {
    try {
      const mod = await import('./collection-repos.js')
      const table = await mod.findInCollectionRepos({
        names: [entry?.name],
        token: opts.token || null,
        fetchImpl: opts.fetchImpl,
        offline: opts.offline === true,
        // 行截止时刻一路传下去：暖机是**整轮只付一次**的 34 秒成本，
        // 但不能让它越过单行预算。超了就停手，剩下的仓记成「没查成」。
        deadline: Number(opts.deadline) || 0,
      })
      const hits = table.get(String(entry?.name || '').toLowerCase()) || []
      // 没查成的仓库必须说清楚：那是「没查成」，不是「这个仓库没有」。
      const notChecked = Array.isArray(table.failed) ? table.failed.length : 0
      if (hits.length) {
        const reposInHits = [...new Set(hits.map((h) => h.repo))]
        const picked = await pickByContent(hits, entry?.md, {
          ...opts,
          localName: localSkillName,
          maxFetch: Math.min(hits.length, 4),
        })
        if (picked.verdict === 'picked') {
          return {
            verdict: 'found',
            reason: `集合仓库查表命中 ${hits.length} 处（${reposInHits.join(' / ')}），`
              + `其中 ${picked.path} 的正文与本地最像（相似度 ${picked.score}`
              + `${picked.unreachable ? `；另有 ${picked.unreachable}/${picked.attempted} 个候选取不到内容` : ''}）`,
            repo: picked.repo,
            path: picked.path,
            url: picked.url,
            registry: 'collection-repo',
            similarity: picked.score,
            score: picked.score,
            candidates: hits,
            evidence: picked.evidence || [],
            weak: false,
          }
        }
        // 与其余档位同一条纪律：拿到证据后的否定 / 没读到 / 结构不对，
        // 三种说法不合并。这里一律只**记**不返回 —— 后面还有 skills.sh 与
        // 网页搜索，它们可能给出更硬的证据。
        // verdict → 人话的映射收在 `describeRejection()`：这里原来是一条四层
        // 三元链，`identity-mismatch` 与 `no-skill-md` 两个分支各自拼得不一致，
        // 2026-12-16 就是这样漏出 `最高 undefined` 的。
        opts._collectionNote = `${hits.length} 处同名目录（${reposInHits.join(' / ')}），但${describeRejection(picked)}`
      } else {
        opts._collectionNote = `${mod.COLLECTION_REPOS.length} 个集合仓库里没有同名目录`
          + (notChecked ? `（其中 ${notChecked} 个没查成，不能算「没有」）` : '')
      }
    } catch (error) {
      opts._collectionNote = `集合仓库一路出错：${String(error?.message ?? error)}`
    }
  }

  if (opts.skillsSh !== false) {
    // 动态 import：skills-sh.js 静态依赖本模块的 pickByContent / CONTENT_MATCH_MIN，
    // 写成静态导入就是一个 ESM 环。运行时解析没有这个问题，也顺带保证这一路
    // 加载失败时不会拖垮整个来源判定。
    try {
      const mod = await import('./skills-sh.js')
      const hit = await mod.resolveFromSkillsSh({ name: entry?.name, md: entry?.md }, withName(opts))
      if (hit && hit.verdict === 'found') {
        return {
          verdict: 'found',
          reason: hit.reason,
          repo: hit.repo,
          path: hit.path,
          url: hit.url,
          registry: 'skills.sh',
          similarity: typeof hit.score === 'number' ? hit.score : null,
          score: hit.score,
          ranking: hit.ranking || [],
          unread: hit.unread || 0,
          candidates: hit.candidates || [],
          evidence: hit.evidence || [],
          weak: false,
        }
      }
      // 没命中时把这一路的说法记下来，供第 3 档仍然失败时一同交代。
      // 只记不返回：code search 仍可能给出更硬的证据（路径直接带 skill 名）。
      if (hit && hit.reason) opts._skillsShNote = hit.reason
    } catch (error) {
      opts._skillsShNote = `skills.sh 一路出错：${String(error?.message ?? error)}`
    }
  }

  // 第 2.7 档：**网页搜索**。用户原话（2026-12-11）：找不到 skill 来源就用浏览器搜。
  //
  // 为什么必须有这一档：28 条卡在 `unknown` 的共同点是 skills.sh 没收录（它以
  // skillhub 为主）、GitHub code search 又按分钟限流（认证后也常 remaining=0）——
  // 「查不到」就这样被写成了「没有上游」。普通网页搜索是唯一没有这个限流的通道。
  //
  // 为什么排在这里：skills.sh 返回 `owner/repo` 坐标，是结构化数据；网页搜索要从
  // URL 里抠仓库，可靠度低一级 → 排它之后。code search 那 10 次/分钟的预算要留给
  // 真正能命中的情况，而网页搜索不占那个预算 → 排它之前。
  //
  // 这一档同样**只产出候选**，不直接给 verdict —— 名字命中不等于同一个 skill，
  // 一律交给 pickByContent 逐份下载正文比对。
  //
  // 注入契约：`opts.webSearchFn` 是 `(query, { maxResults, signal }) => Promise<{ sources }>`，
  // 与 `lib/web-source.js` 的 `searchSkillOnWeb` 对得上（两边必须是同一个形状）。
  if (opts.webSearch !== false && typeof opts.webSearchFn === 'function') {
    try {
      const mod = await import('./web-source.js')
      const web = await mod.searchSkillOnWeb({ name: entry?.name }, {
        webSearch: opts.webSearchFn,
        maxResults: opts.webSearchMaxResults,
      })
      if (web.candidates.length) {
        const picked = await pickByContent(web.candidates, entry?.md, {
          ...opts,
          localName: localSkillName,
          maxFetch: opts.maxFetch || 8,
        })
        if (picked.verdict === 'picked') {
          return {
            verdict: 'found',
            reason: `${web.reason}；按内容相似度取最像的（${picked.score}${picked.tied > 1 ? `，其中 ${picked.tied} 个候选同分（镜像）` : ''}${picked.unreachable ? `；另有 ${picked.unreachable}/${picked.attempted} 个候选取不到内容` : ''}）`,
            repo: picked.repo,
            path: picked.path,
            url: picked.url,
            registry: 'web-search',
            similarity: picked.score,
            score: picked.score,
            candidates: web.candidates,
            evidence: picked.evidence || [],
            weak: false,
          }
        }
        // 三分支分开报，与 skills.sh 那档同一条纪律：绝不把「没读到」写成「不像」。
        if (picked.verdict === 'unreachable') {
          return {
            verdict: 'unknown',
            reason: `${web.reason}，但一个候选正文都没读到：${describeMisses(picked)}—— 没读到，不能断言像不像`,
            repo: null,
            path: null,
            url: null,
            candidates: web.candidates,
            evidence: [],
            weak: false,
          }
        }
        if (picked.verdict === 'too-short') {
          return {
            verdict: 'unknown',
            reason: `${web.reason}，但本地 SKILL.md 过短（< 80 字）无法做内容比对`,
            repo: null,
            path: null,
            url: null,
            candidates: web.candidates,
            evidence: [],
            weak: false,
          }
        }
        // all-gone：猜测路径**全部 404**。这是**事实**，不是「没读到」。原来这种情形
        // 落进 unreachable 分支直接返回 unknown，第 3 档从未被执行 —— 而第 3 档
        // （GitHub code search 按 filename 精确命中）才是唯一能给真实路径的那一档。
        // 全部否定型 verdict 走同一个映射（见 `describeRejection`）。
        // 注释保留原意：结构闸全剔 = 搜到的全是文档页/索引页；all-gone = 路径本来
        // 就不存在；no-match = 读到了但不够像（拿到证据后的否定），仍交下去看
        // 第 3 档能不能给出更硬的证据。
        opts._webNote = `${web.reason}，但${describeRejection(picked)}`
      } else {
        opts._webNote = web.reason
      }
    } catch (error) {
      opts._webNote = `网页搜索一路出错：${String(error?.message ?? error)}`
    }
  }

  // 第 3 档：GitHub code search。
  const codeSearchOff = opts.githubCodeSearch === false
  const { candidates, error } = codeSearchOff
    ? { candidates: [], error: null }
    : await searchGithubForSkill(entry?.name, opts)
  if (candidates.length === 1) {
    const only = candidates[0]
    // **唯一命中也要验正文**：code search 只保证「这个路径出现在索引里」，
    // 不保证现在还能取到内容。实测 `architecture-analysis` 唯一命中
    // `majiayu000/claude-skill-registry:skills/architecture-analysis/SKILL.md`，
    // 而该 raw 路径实测 **404** —— 那是注册表索引里的一条死链，不是上游。
    // 不验就把它钉成来源，等于把「索引说存在」当成「内容存在」。
    const body = await fetchCandidateBody(only, opts)
    if (body === null) {
      return {
        verdict: 'unknown',
        reason: `GitHub 代码搜索唯一命中 ${only.repo}:${only.path}，但该路径取不到内容 —— 索引说有，实际没有，不能钉`,
        repo: null, path: null, url: null, candidates, weak: false,
      }
    }
    return {
      verdict: 'found',
      reason: 'GitHub 代码搜索按 `filename:SKILL.md` 唯一命中，且正文可取',
      repo: only.repo, path: only.path, url: only.url, candidates, weak: false,
    }
  }
  if (candidates.length > 1) {
    // 多个候选时**先按名字打分**再报 ambiguous：真正有意义的命中，路径里
    // 一定带着这个 skill 的名字（`skills/<name>/SKILL.md`）。不带的那几条
    // 是别的 skill 正文提及了同一个词，属于噪声。
    // 实测：`skill-creator` 搜出 5 个，`binary-analysis` 搜出 2 个 —— 若直接
    // 报 ambiguous，面板上就永远没有结论，等于没搜。
    const exact = candidates.filter((c) => {
      const p = String(c.path || '')
      return p.includes(`/${entry.name}/`) || p.endsWith(`/${entry.name}`) || p.includes(`${entry.name}/SKILL.md`)
    })
    if (exact.length === 1) {
      const only = exact[0]
      // 同样要验正文：`exact` 只是「路径里有这个名字」，不是「这个文件可读」。
      const body = await fetchCandidateBody(only, opts)
      if (body === null) {
        return {
          verdict: 'unknown',
          reason: `GitHub 代码搜索命中 ${candidates.length} 个同名 SKILL.md，路径含 skill 名的只有这一个，但它取不到内容（404 或网络失败）`,
          repo: null, path: null, url: null, candidates, weak: false,
        }
      }
      return {
        verdict: 'found',
        reason: `GitHub 代码搜索命中 ${candidates.length} 个同名 SKILL.md，其中路径含 skill 名的只有这一个，且正文可取`,
        repo: only.repo, path: only.path, url: only.url, candidates, weak: false,
      }
    }
    if (exact.length > 1) {
      // 多个都「路径含名字」时，选**最像正本**的那一条：路径段越少越好，
      // 且优先 `skills/<name>/SKILL.md` 这种标准布局。
      // 实测背景：`apk-redteam-pipeline` 在 `sickn33/agentic-awesome-skills`
      // 里有三条命中（`skills/...`、`plugins/agentic-awesome-skills/skills/...`、
      // `plugins/agentic-awesome-skills-claude/skills/...`）—— 同一个仓库的
      // 多份镜像，不是三个不同来源。
      const byRepo = new Map()
      for (const c of exact) {
        const prev = byRepo.get(c.repo)
        if (!prev) { byRepo.set(c.repo, c); continue }
        const depth = (x) => String(x.path || '').split('/').length
        if (depth(c) < depth(prev)) byRepo.set(c.repo, c)
      }
      const repos = [...byRepo.values()]
      if (repos.length === 1) {
        const only = repos[0]
        return {
          verdict: 'found',
          reason: `GitHub 上 ${exact.length} 条命中全在同一个仓库，取路径最浅的那条`,
          repo: only.repo, path: only.path, url: only.url, candidates: repos, weak: false,
        }
      }
      // 第 3.5 档：多个仓库都「路径含名字」时，用**内容相似度**定来源。
      // 光看路径永远分不出「真上游」与「注册表索引桩」（实测 21340B vs 640B）。
      const picked = await pickByContent(repos, entry?.md, withName(opts))
      if (picked.verdict === 'picked') {
        return {
          verdict: 'found',
          reason: `GitHub 上有 ${repos.length} 个仓库都含该名字的 SKILL.md；按内容相似度取最像的（${picked.score}${picked.tied > 1 ? `，其中 ${picked.tied} 个候选同分（镜像）` : ''}${picked.unreachable ? `；另有 ${picked.unreachable}/${picked.attempted} 个候选取不到内容` : ''}）`,
          repo: picked.repo, path: picked.path, url: picked.url,
          // 这一档的选取依据就是正文相似度，必须把它交出去：面板要据此判断
          // 「这是同一份技能的更新」还是「同名的另一个技能」。
          similarity: picked.score,
          candidates: repos, evidence: picked.evidence, weak: false,
        }
      }
      // 三分支分开报，绝不把「没读到」写成「不像」。
      if (picked.verdict === 'unreachable') {
        return {
          verdict: 'unknown',
          reason: `GitHub 上有 ${repos.length} 个仓库都含该名字的 SKILL.md，但一个正文都没读到：${describeMisses(picked)}—— 没读到，不能断言像不像`,
          repo: null, path: null, url: null, candidates: repos,
          evidence: [], weak: false,
        }
      }
      if (picked.verdict === 'too-short') {
        return {
          verdict: 'unknown',
          reason: `本地 SKILL.md 过短（< 80 字），无法做内容比对，而路径又分不出 ${repos.length} 个候选`,
          repo: null, path: null, url: null, candidates: repos,
          evidence: [], weak: false,
        }
      }
      return {
        verdict: 'ambiguous',
        reason: `GitHub 上有 ${repos.length} 个不同仓库都含该名字的 SKILL.md，${describeRejection(picked)}`,
        repo: null, path: null, url: null, candidates: repos,
        evidence: picked.evidence, weak: false,
      }
    }
    // 路径都不含 skill 名：`weak:true` 标出「可能只是正文提到」。这种情况
    // 也走一次内容比对 —— 若其中一份真与本地高度相似，那它就不是噪声。
    const picked = await pickByContent(candidates, entry?.md, withName(opts))
    if (picked.verdict === 'picked') {
      return {
        verdict: 'found',
        reason: `GitHub 上 ${candidates.length} 个同名 SKILL.md 路径都不含 skill 名，但内容与本地最像（${picked.score}）`,
        repo: picked.repo, path: picked.path, url: picked.url,
        similarity: picked.score,
        candidates, evidence: picked.evidence, weak: false,
      }
    }
    if (picked.verdict === 'unreachable' || picked.verdict === 'too-short') {
      return {
        verdict: 'unknown',
        reason: picked.verdict === 'unreachable'
          ? `GitHub 上找到 ${candidates.length} 个同名 SKILL.md，路径都不含 skill 名，内容也全部取不到（${picked.unreachable}/${picked.attempted} 失败）—— 没读到，不能断言`
          : `GitHub 上找到 ${candidates.length} 个同名 SKILL.md，路径都不含 skill 名，且本地正文过短无法比对`,
        repo: null, path: null, url: null, candidates, evidence: [], weak: true,
      }
    }
    return {
      verdict: 'ambiguous',
      reason: `GitHub 上找到 ${candidates.length} 个同名 SKILL.md，路径都不含 skill 名，${describeRejection(picked)} —— 可能只是别人正文提到了这个词`,
      repo: null, path: null, url: null, candidates,
      evidence: picked.evidence, weak: true,
    }
  }

  // 市场缓存只记了目录、没记来源市场：上游反查失败后，这条仍是硬证据
  // （该目录确实登记在 workbuddy 市场里，且缓存带着登记版本），比「多半是本地
  // 自写」更接近事实。
  //
  // **必须排在 `if (error)` 之前**。这两者不是同一层信息：市场缓存是**本地已存在
  // 的事实**（目录、名字、版本都读到了），而 `error` 只说明「GitHub 那条路没走通」。
  // 排序反了就会出现 2026-12-11 门禁抓到的那种情况：一次 GitHub 401 把「登记在
  // 市场里、版本 2.0.0」降级成 `unknown`，reason 还写成「GitHub 返回 HTTP 401」
  // —— 用一个**没查成**，盖掉了另一个**已经查到**。
  if (opts._marketVerdict) return opts._marketVerdict

  // WorkBuddy 缓存里见过这个目录、但它不是市场安装（`source: "userSettings"`
  // 或 `builtin`）。这条必须出现在最终的失败原因里：否则用户看到「多半是本地
  // 自写」会以为工具压根没看缓存，而事实是看过了、并且知道它在缓存里。
  // 集合仓库那一路的旁证也放在这里：它与 workbuddy 缓存、网页搜索同一条纪律 ——
  // 只解释「为什么没定源」，不改变 verdict。挂在 `wbNote` 上是改动面最小的做法：
  // 下面三条 reason 模板里 `wbNote` 是唯一的公共挂点，不必逐个改模板。
  const wbNote = [
    opts._workbuddyNote ? `；${opts._workbuddyNote}` : '',
    opts._collectionNote ? `；集合仓库那一路：${opts._collectionNote}` : '',
  ].join('')

  // **查询失败必须先返回**：`error` 非空表示 code search 根本没跑成（限流 403、
  // 网络断）。此时任何「没搜到」的说法都是假的否定 —— 代码搜索每分钟只有
  // 10 次（认证后实测 `code_search.remaining=0`），245 个 skill 一轮必然撞墙。
  // 之前这条会被第 4 档吞掉，输出成「没有 sidecar、GitHub 也没搜到；正文引用了
  // N 个仓库」，把「没查成」写成「查了没有」——判据污染的典型案例。
  if (error) {
    return {
      verdict: 'unknown',
      reason: `没有 sidecar，且 GitHub 查询失败：${error}（没查成，不是没查到）${wbNote}${opts._webNote ? `；网页搜索那一路：${opts._webNote}` : ''}`,
      repo: null, path: null, url: null, candidates: [], weak: false,
    }
  }

  // 第 4 档：正文里引用的仓库。**弱证据**，只作为候选，不自动钉。
  const refs = reposReferencedIn(entry?.md)
  if (refs.length) {
    return {
      verdict: 'unknown',
      reason: `没有 sidecar、GitHub 上也没有同名的 SKILL.md；正文引用了 ${refs.length} 个仓库（可能是它用的工具，不一定是它自己的来源）${wbNote}${opts._webNote ? `；网页搜索那一路：${opts._webNote}` : ''}`,
      repo: null, path: null, url: null,
      candidates: refs.map((r) => ({ repo: r, path: null, url: `https://github.com/${r}` })),
      weak: true,
    }
  }

  return {
    verdict: 'unknown',
    reason: `没有 sidecar，GitHub 上也没有同名的 SKILL.md${wbNote}${opts._webNote ? `；网页搜索那一路：${opts._webNote}` : ''} —— 多半是本地自写的`,
    repo: null, path: null, url: null, candidates: [], weak: false,
  }
}
