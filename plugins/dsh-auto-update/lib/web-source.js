/**
 * 用「浏览器搜索」给一个本地 skill 找上游 —— 用户原话（2026-12-11）：
 * 「找不到 skill 来源就用浏览器搜，或者读取 workbuddy 里面的 skill 市场看看」。
 *
 * workbuddy 市场那一半在 `skill-source.js` 的第 0.5 档（`readWorkbuddyMarket`），
 * 这里补上「浏览器搜」这一半。
 *
 * ## 它只做**候选生成器**，不下结论
 *
 * 搜索引擎对 `audit-loop`、`bug-bounty` 这类通用词的相关性极差：返回的十条里
 * 常有一半是讲同一个概念的博客、目录站、镜像仓库。所以这一档**不**把「搜到了
 * 同名文件」当证据 —— 它只把命中里能解析出的 GitHub 仓库交出去，由
 * `pickByContent()` 逐份下载正文、与本地比对，`score >= CONTENT_MATCH_MIN`
 * 才算 `found`。这与 skills.sh 那一档是同一条纪律（见 `skill-source.js` 第 2.5 档）。
 *
 * ## 为什么必须有这一档
 *
 * 实测 28 条 skill 卡在 `unknown`，note 全是「相似度 0.55–0.98，分不清是上游更新
 * 还是本地手改」。它们的共同点是：skills.sh 收录不到（社区索引以 skillhub 为主），
 * GitHub code search 又按分钟限流（认证后 `remaining=0`），于是「查不到」被写成了
 * 「没有上游」。而**普通网页搜索没有这个限流**，是最后一条还能走的通道。
 *
 * ## 依赖方向
 *
 * 本模块**不** import `skill-source.js`（那是它的调用方，反过来就是 ESM 环），
 * 也**不** import `skills-sh.js`（后者已经 import `skill-source.js`）。候选路径
 * 表在下面自己写一份 —— 与 `skills-sh.js` 的 `candidatePaths()` 逐字相同，
 * 改一处必须改两处，所以两边都留了指向对方的注释。
 */

/** 一次网页搜索最多看几条来源。多则无益：候选仓库要先下载正文才能判，成本按条数涨。 */
const WEB_SOURCES_MAX = 8

/** 搜索超时。面板是交互式的，宁可报超时也不要让人干等。 */
const WEB_TIMEOUT_MS = 12_000

/**
 * skill 在仓库里的常见路径（**必须与 `lib/skills-sh.js` 的 `candidatePaths()`
 * 保持一致**；两份表不同步会让「skills.sh 能查到的仓库，网页搜索查不到」这种
 * 假阴性凭空出现）。
 *
 * @param {string} name
 * @returns {string[]}
 */
export function candidatePaths(name) {
  const n = String(name || '').trim()
  if (!n) return []
  return [
    `skills/${n}/SKILL.md`,
    `${n}/SKILL.md`,
    `.claude/skills/${n}/SKILL.md`,
    `plugins/${n}/skills/${n}/SKILL.md`,
  ]
}

/**
 * 从一个 URL 里解析出 `owner/repo`（外加它在仓库内的路径，如果有）。
 *
 * 支持三种形态，都是真实搜索结果里出现过的：
 *   - `https://github.com/owner/repo`                    → repo，无 path
 *   - `https://github.com/owner/repo/blob/main/a/b.md`    → repo + `a/b.md`
 *   - `https://raw.githubusercontent.com/owner/repo/main/a/b.md` → repo + `a/b.md`
 *
 * **不认识的形态一律返回 null，不猜。** 把 `github.com/sponsors/xxx`、
 * `github.com/topics/ai` 解析成仓库会把噪声当证据。
 *
 * @param {string} url
 * @returns {{repo: string, path: string|null}|null}
 */
export function repoFromUrl(url) {
  const raw = String(url || '').trim()
  if (!raw) return null

  // raw.githubusercontent.com/<owner>/<repo>/<ref>/<rest...>
  const rawMatch = /^https?:\/\/raw\.githubusercontent\.com\/([^/]+)\/([^/]+)\/([^/]+)\/(.+)$/i.exec(raw)
  if (rawMatch) {
    const [, owner, repo, , rest] = rawMatch
    const clean = rest.split(/[?#]/)[0]
    return { repo: `${owner}/${repo}`, path: clean || null }
  }

  // github.com/<owner>/<repo>[/blob|tree|raw/<ref>/<rest...>]
  const pageMatch = /^https?:\/\/(?:www\.)?github\.com\/([^/]+)\/([^/]+)(?:\/([^/]+)(?:\/([^/]+)\/(.+))?)?/i.exec(raw)
  if (!pageMatch) return null
  const [, owner, repo, section, , rest] = pageMatch
  // 这些是 GitHub 自己的非仓库路径前缀，解析成仓库会把目录页当上游。
  if (!owner || !repo) return null
  if (/^(topics|sponsors|orgs|collections|trending|features|marketplace|settings|search|explore|about)$/i.test(owner)) return null
  // `.git` 尾巴去掉：搜索结果常带 clone URL。
  const cleanRepo = repo.replace(/\.git$/i, '')
  if (!cleanRepo || cleanRepo === '.git') return null

  // **只有 `/blob/` `/raw/` `/resolve/` 后面才是文件路径。** `/tree/<ref>/<dir>`
  // 指的是目录，把它当文件路径会去下载一个必然 404 的 URL，并把
  // 「404 = 这个路径不存在」这条事实污染成「这个仓库不是上游」。
  const fileSections = new Set(['blob', 'raw', 'resolve'])
  if (!section || !fileSections.has(String(section).toLowerCase())) {
    return { repo: `${owner}/${cleanRepo}`, path: null }
  }
  const filePath = rest ? String(rest).split(/[?#]/)[0] : null
  return { repo: `${owner}/${cleanRepo}`, path: filePath || null }
}

export function repoCoordInTitle(title) {
  const t = String(title || '')
  if (!t) return ''
  // 只接受两种形态：整条标题就是 `owner/repo`，或标题里有一个被分隔符包住的
  // `owner/repo`（如 `audit-loop (wolverin0/claude-skills): SKILL.md skill`）。
  // owner/repo 两段的字符集按 GitHub 的规则限死，避免把 `a b/c d` 这类散文当坐标。
  const bare = /^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/.exec(t.trim())
  if (bare) return `${bare[1]}/${bare[2]}`
  const embedded = /(?:^|[\s(\[<\u3001\uff0c,;])([A-Za-z0-9][A-Za-z0-9_.-]{0,38})\/([A-Za-z0-9][A-Za-z0-9_.-]{0,99})(?=$|[\s)\]>\u3001\uff0c,;:])/.exec(t)
  if (!embedded) return ''
  return `${embedded[1]}/${embedded[2]}`
}

/**
 * 把一组网页来源归一成候选列表（`{repo, path, url}`），按 repo 去重。
 *
 * 一条来源能给出仓库、却给不出仓库内路径时，**按 skill 的四个常见路径各排一条**，
 * 而不是只试第一个 —— 只试第一个会让 `skills/<name>/SKILL.md` 之外的布局全部漏掉
 * （实测 `audit-loop` 在 `navidghoreyshi/.skills` 里是 `skills/audit-loop/SKILL.md`，
 * 而 `cad` 在 `earthtojake/text-to-cad` 里也是这一种；但 `jd-mcp-duo` 这类
 * 单 skill 仓库用的是 `<name>/SKILL.md`）。
 *
 * @param {Array<{url?: string, title?: string, snippet?: string}>} sources
 * @param {string} name - 本地 skill 名，用于补全缺失的路径
 * @returns {Array<{repo: string, path: string, url: string}>}
 */
export function candidatesFromSources(sources, name) {
  const out = []
  const seen = new Set()
  const paths = candidatePaths(name)
  // 先收「来源自己给了确切文件路径」的候选：它们成本最低、命中率最高。
  const withoutPath = []
  for (const s of Array.isArray(sources) ? sources : []) {
    const parsed = repoFromUrl(s?.url)
    // 标题里有时直接写着 `owner/repo`（搜索结果常见），正文 URL 却是仓库首页。
    // **只在标题里真有裸坐标时才用它**：实测 `markdownregistry.com` 一条标题
    // 是 `audit-loop (wolverin0/claude-skills): SKILL.md skill`，把整串当 repo 会
    // 拼出 `github.com/audit-loop (wolverin0/claude-skills): SKILL.md skill/...`
    // 这种必然 404 的 URL —— 既浪费三次请求，又把「拼错了」记成「这仓库没这个文件」。
    const fromTitle = !parsed ? repoFromUrl(`https://github.com/${repoCoordInTitle(s?.title)}`) : null
    const hit = parsed || (fromTitle && fromTitle.repo ? fromTitle : null)
    if (!hit) continue
    if (hit.path) {
      const key = `${hit.repo}#${hit.path}`
      if (seen.has(key)) continue
      seen.add(key)
      out.push({ repo: hit.repo, path: hit.path, url: `https://github.com/${hit.repo}/blob/HEAD/${hit.path}` })
    } else if (!withoutPath.includes(hit.repo)) {
      withoutPath.push(hit.repo)
    }
  }
  // 再给「只知道仓库」的那些补路径。顺序按 paths 的优先级：先铺满每个仓库的
  // 首选路径，再铺备选 —— 与 `skills-sh.js` 的 `candidateList()` 同一条理由
  // （交错排会让探测上限只覆盖到一两个仓库）。
  //
  // **已经给出确切文件路径的仓库不再展开**：同一个仓库里再猜三条路径只会多下
  // 三次必然 404 的请求（同仓库内容相同，确切路径本身就是最强的证据）。
  const exactRepos = new Set(out.map((c) => c.repo))
  const expand = withoutPath.filter((r) => !exactRepos.has(r))
  for (const path of paths) {
    for (const repo of expand) {
      const key = `${repo}#${path}`
      if (seen.has(key)) continue
      seen.add(key)
      out.push({ repo, path, url: `https://github.com/${repo}/blob/HEAD/${path}` })
    }
  }
  return out
}

/**
 * 用网页搜索给一个 skill 找候选仓库。
 *
 * **不判 verdict**：返回值里没有 `found` / `unknown`，只有候选与「为什么是这个候选集」。
 * 判定归调用方（`resolveSkillSource` 会把它交给 `pickByContent`）。
 *
 * @param {{name: string}} entry
 * @param {{webSearch?: Function, maxResults?: number}} [opts]
 * @returns {Promise<{candidates: Array<{repo:string,path:string,url:string}>, reason: string, unreachable: boolean}>}
 */
export async function searchSkillOnWeb(entry, opts = {}) {
  const name = String(entry?.name || '').trim()
  const none = (reason, unreachable = false) => ({ candidates: [], reason, unreachable })
  if (!name) return none('没有名字，无法搜索')
  const webSearch = opts.webSearch
  // **没有注入就是「这条路没接上」，不是「搜了没有」。** 两者在最终 note 里必须
  // 能区分，否则用户会以为「连浏览器都搜不到」，而实际上这个 DSH 根本没配搜索服务。
  if (typeof webSearch !== 'function') return none('这台机器没有可用的网页搜索服务（ctx.web 未注册搜索 provider）', true)

  // 查询阶梯：名字加引号强制精确匹配 —— 实测不加引号时 `cad` 这类短词会被
  // 拆成普通单词，返回全是 CAD 软件官网，一个仓库都没有。
  //
  // **`site:github.com` 已弃用（2026-12-12 实测）**：本机路由到的 ddg provider
  // 不识别 `site:` 操作符，`"audit-loop" SKILL.md site:github.com` 返回的全是
  // 词典与百科页（cambridge / iciba / 百度百科 / 知乎），一个仓库都没有；
  // 同样的词去掉 `site:` 换成 `github` 就能返回真实仓库，甚至精确到
  // `github.com/mattpocock/skills/blob/main/skills/productivity/wait-what/SKILL.md`。
  // 所以一律用「无操作符的措辞」，命中不够再降一级。
  const queries = [`"${name}" SKILL.md github`, `"${name}" SKILL.md`]
  const maxResults = Math.max(1, Math.min(20, Number(opts.maxResults) || WEB_SOURCES_MAX))

  const allSources = []
  const failures = []
  let candidates = []
  for (const query of queries) {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), WEB_TIMEOUT_MS)
    let res = null
    try {
      res = await webSearch(query, { maxResults, signal: controller.signal })
    } catch (error) {
      const msg = String(error?.name === 'AbortError' ? 'timeout' : (error?.message ?? error))
      failures.push(`${query} → ${msg}`)
      continue
    } finally {
      clearTimeout(timer)
    }
    const sources = Array.isArray(res?.sources) ? res.sources : []
    allSources.push(...sources)
    candidates = candidatesFromSources(allSources, name)
    // 已经有可下手的候选就不再消耗下一次搜索 —— 每多查一次都是一个真实请求。
    if (candidates.length) break
  }

  if (!allSources.length && failures.length) {
    return none(`网页搜索失败：${failures.join('；')}（没查成，不是没查到）`, true)
  }

  if (!candidates.length) {
    // 搜到了结果、但一条都解析不出 GitHub 仓库 —— 这是**查过后**的否定，
    // 可以说「网页搜索没有指向任何 GitHub 仓库」。
    if (!allSources.length) return none('网页搜索没有返回任何来源')
    const tail = failures.length ? `（另有一次搜索失败：${failures.join('；')}）` : ''
    return none(`网页搜索返回 ${allSources.length} 条来源，但都指不到 GitHub 仓库（没找到同名 SKILL.md）${tail}`)
  }
  return {
    candidates,
    reason: `网页搜索返回 ${allSources.length} 条来源，从中解析出 ${candidates.length} 个候选文件（跨 `
      + `${new Set(candidates.map((c) => c.repo)).size} 个仓库）`,
    unreachable: false,
  }
}
