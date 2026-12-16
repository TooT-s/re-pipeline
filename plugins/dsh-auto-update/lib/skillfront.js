/**
 * SKILL.md 的 frontmatter 读写 —— 「关闭 / 启用一个 skill」的唯一原语。
 *
 * ## 为什么不是「改目录名」也不是「删文件」
 *
 * 读 `@deepseek-ai/dsh-skill-filesystem` 的 `discoverRoot` / `isPotentialSkillPath`
 * 可以确定三件事（2026-12-12 从 app.asar 里的 TypeScript 源确认）：
 *
 *   1. 根目录只做**一层** `readdir`；目录条目的 locator 写死成
 *      `join(entry.path, 'SKILL.md')`，文件条目才认 `.md`。
 *   2. skill 的**名字取自 frontmatter 的 `name:`**，不是目录名。
 *   3. 因此「把目录改名成 `<dir>.removed-<时间戳>`」**完全无效** ——
 *      目录还是目录，`<新名>/SKILL.md` 依然存在，依然被扫到、依然按
 *      frontmatter 里的名字注册。原 `remove` 的实现正是这样，它报 ok:true
 *      却什么都没改变（这是本文件存在的原因）。
 *
 * ## 官方开关：`disable-model-invocation`
 *
 * `parseInvocationPolicy()`（同包）只认两个键：
 *
 *   - `disable-model-invocation: true` → `modelInvocable: false`
 *   - `user-invocable: false`          → `userInvocable: false`
 *
 * 而 `@deepseek-ai/dsh-tool-skill` 生成模型可见目录时是
 * `snapshot.skills.filter(isModelInvocable)` —— 所以置上第一个键，
 * skill 就从**模型的技能目录**里消失，而用户仍可用 `skill` 工具显式加载它。
 * 这就是「关闭」的准确语义，且完全可逆。
 *
 * ⚠ 三个**旧键**会被宿主的 `rejectLegacyInvocationKey()` 直接抛错，
 * 一旦写进去整条 skill 会被判 `invalid invocation frontmatter` 而**静默消失**
 * （不是关闭，是损坏）。它们是：`modelInvocable`、`disableModelInvocation`、
 * `userInvocable`。所以下面的写入器**只会**写 `disable-model-invocation`。
 *
 * ## 为什么不引 YAML 库
 *
 * 只做「键在不在、值是真是假、加一行、删一行」，用不上解析器；
 * 而 frontmatter 里的多行折叠/锚点在 SKILL.md 中极罕见，引入依赖的代价
 * 远大于收益。遇到**没有 frontmatter** 的文件，本模块一律拒绝改（返回
 * `{ ok:false }`），因为往里插一个 frontmatter 会改变文件的解析结果。
 */

/** 打开「不参与模型目录」的键。DSH 只认这一个拼写。 */
export const DISABLE_MODEL_KEY = 'disable-model-invocation'

/** 让 skill 连用户也不能显式加载的键（本插件目前不写它，仅用于判读现状）。 */
export const USER_INVOCABLE_KEY = 'user-invocable'

/**
 * 被 `rejectLegacyInvocationKey()` 拒绝的旧键。
 *
 * 出现它们意味着**这条 skill 已经被宿主判为无效**，不是「关掉了」。
 * 审计要能把它报出来，否则面板会显示「已关闭」而真相是「已损坏」。
 */
export const LEGACY_KEYS = ['modelInvocable', 'disableModelInvocation', 'userInvocable']

/**
 * 切出 frontmatter 与正文。
 *
 * 与 `dsh-skill-filesystem` 的 `parseFrontmatter` 保持同样的边界：
 * 文件必须以 `---` 起头，并有一个独占一行的 `---` 收尾。
 *
 * @param {string} text - SKILL.md 全文。
 * @returns {{ ok: boolean, head?: string, body?: string }}
 *   `head` 是 `---` 之间的内容（不含两个分隔行），`body` 是收尾 `---` 之后的全部文本。
 */
export function splitFrontmatter(text) {
  const src = String(text ?? '')
  // 允许 BOM：Windows 上手工编辑过的文件常见。
  const s = src.charCodeAt(0) === 0xfeff ? src.slice(1) : src
  const m = /^---[ \t]*\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)/.exec(s)
  if (!m) return { ok: false }
  return {
    ok: true,
    head: m[1],
    body: s.slice(m[0].length),
  }
}

/** 把 frontmatter 拆成行，保留行序（写入时按行替换，diff 最小）。 */
const headLines = (head) => String(head ?? '').split(/\r?\n/)

const escapeRe = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

/**
 * 读一个标量键的原始值（**不**解释布尔语义，`'true'` 与 `true` 都原样返回）。
 *
 * 只认顶层键：缩进行属于嵌套结构（如 `metadata:` 下面的 `repository:`），
 * 那里的 `disable-model-invocation` 不算数 —— 宿主解析的是顶层。
 *
 * @param {string} head - frontmatter 内容（不含分隔行）。
 * @param {string} key - 键名。
 * @returns {string | null} 去掉引号的值；键不存在返回 null。
 */
export function readScalar(head, key) {
  const re = new RegExp('^' + escapeRe(key) + ':[ \\t]*(.*)$')
  for (const line of headLines(head)) {
    const m = re.exec(line)
    if (!m) continue
    return String(m[1] ?? '')
      .trim()
      .replace(/[,]\s*$/, '')
      .replace(/^['"]|['"]$/g, '')
      .trim()
  }
  return null
}

/**
 * 读一个可能跨行的文本键（`description` 就是这种）。
 *
 * ## 为什么需要它
 *
 * `readScalar()` 只认 `key: value` 一行。但 SKILL.md 的 `description` 有三种写法，
 * 单行解析器只对第一种正确。2026-12-14 实测 560 个 skill：552 个有 description，
 * 其中 **12 个用块标量**（`>` / `>-`）、**12 个用缩进续行**，这 24 个里有 7 个
 * （14 处重复扫描）被单行解析器读成字面量 `">"` 或只读了第一行 ——
 * `binary-analysis` 得到 `">"`，`reverse-engineering-fusion` 只得到
 * `"逆向工程融合技能 -"`。分类器与面板都靠这段文本，读错就等于没有描述。
 *
 * ## 支持的形态
 *
 *   - `key: 纯文本`                   单行，直接返回
 *   - `key: '...'` / `key: "..."`      引号（可跨行），去引号并还原常见转义
 *   - `key: >` / `>-` / `>+`          折叠块：换行变空格，空行变一个换行
 *   - `key: |` / `|-` / `|+`          字面块：换行原样保留
 *   - `key: 文本` + 缩进续行           纯标量多行：按 YAML 规则折叠成一行
 *
 * 只读顶层键：缩进行属于嵌套结构（`metadata:` 下的内容），不算本键的续行 ——
 * 但如果它是**我们这一行之后**的缩进行，YAML 语义上确实是本键的续行，
 * 所以这里只在遇到「顶格的新键」或「顶格的非空行」时结束。
 *
 * @param {string} head - frontmatter 内容（不含分隔行）。
 * @param {string} key - 键名。
 * @returns {string | null} 键不存在返回 null；存在但为空返回 `''`。
 */
export function readText(head, key) {
  const lines = headLines(head)
  const re = new RegExp('^' + escapeRe(key) + ':[ \\t]*(.*)$')
  let start = -1
  let inline = ''
  for (let i = 0; i < lines.length; i++) {
    const m = re.exec(lines[i])
    if (m) { start = i; inline = String(m[1] ?? ''); break }
  }
  if (start < 0) return null

  const inlineTrim = inline.trim()
  const marker = /^([|>])([+-]?)([0-9]*)$/.exec(inlineTrim)

  // 引号形态（可跨行）。描述里出现 `:` 时必须用引号，所以这条不罕见。
  if (!marker && /^["']/.test(inlineTrim)) {
    const q = inlineTrim[0]
    let body = inlineTrim.slice(1)
    let i = start
    while (!body.endsWith(q)) {
      i += 1
      if (i >= lines.length) break
      body += '\n' + lines[i]
    }
    if (body.endsWith(q)) body = body.slice(0, -1)
    // 只还原最常用的三个转义：做全量就是自己发明一个 YAML 实现。
    body = q === '"'
      ? body.replace(/\\n/g, '\n').replace(/\\"/g, '"').replace(/\\\\/g, '\\')
      : body.replace(/''/g, "'")
    return body
  }

  // 收集续行：空行保留（块标量里空行有意义），遇到顶格行结束。
  const cont = []
  for (let i = start + 1; i < lines.length; i++) {
    const line = lines[i]
    if (line.trim() === '') { cont.push(''); continue }
    if (!/^[ \t]/.test(line)) break
    cont.push(line)
  }
  while (cont.length && cont[cont.length - 1] === '') cont.pop()

  if (marker) {
    const style = marker[1]
    const chomp = marker[2]
    const indentOf = (l) => /^[ \t]*/.exec(l)[0].length
    const firstNonEmpty = cont.find((l) => l !== '')
    const indent = firstNonEmpty ? indentOf(firstNonEmpty) : 0
    const body = cont.map((l) => (l === '' ? '' : l.slice(Math.min(indent, indentOf(l)))))
    let text
    if (style === '|') {
      text = body.join('\n')
    } else {
      // 折叠：相邻非空行用一个空格连接；空行产生硬换行。
      let acc = ''
      for (const l of body) {
        if (l === '') { acc += '\n'; continue }
        acc = acc === '' || acc.endsWith('\n') ? acc + l : acc + ' ' + l
      }
      text = acc
    }
    if (chomp === '+') return text
    return text.replace(/\n+$/, '').trim()
  }

  // 纯标量：单行或缩进续行，按 YAML 折叠成一行。
  const parts = [inlineTrim, ...cont.map((l) => l.trim())].filter((s) => s !== '')
  // 这里**不**套 `scalar()`：它会砍掉行尾逗号，而描述以逗号结尾是正常文本。
  return parts.join(' ').trim()
}

/**
 * 把宿主 `frontmatterBoolean()` 的语义复刻成纯函数。
 *
 * 宿主接受 `true/false/1/0/yes/no/on/off`（字符串不分大小写），
 * 其它值**直接抛错**并把整条 skill 判无效。本函数返回三态：
 * `true` / `false` / `undefined`（键不存在）；无法识别的值返回 `'invalid'`。
 *
 * @param {string} head - frontmatter 内容。
 * @param {string} key - 键名。
 * @returns {boolean | 'invalid' | undefined}
 */
export function readBoolean(head, key) {
  const raw = readScalar(head, key)
  if (raw === null) return undefined
  if (raw === '1') return true
  if (raw === '0') return false
  switch (raw.toLowerCase()) {
    case 'true': case 'yes': case 'on': return true
    case 'false': case 'no': case 'off': return false
    default: return 'invalid'
  }
}

/**
 * 判断一条 skill 当前对**模型**是否可见。
 *
 * 与 `dsh-tool-skill` 的 `filter(isModelInvocable)` 对齐：
 * 唯一的下线条件是 `disable-model-invocation` 明确为真。
 *
 * @param {string} text - SKILL.md 全文。
 * @returns {{ state: 'enabled'|'disabled'|'invalid'|'no-frontmatter', reason: string|null, legacy: string[] }}
 */
export function skillInvocationState(text) {
  const fm = splitFrontmatter(text)
  if (!fm.ok) {
    return { state: 'no-frontmatter', reason: 'SKILL.md 没有 frontmatter，宿主会整条忽略它', legacy: [] }
  }
  const legacy = LEGACY_KEYS.filter((k) => readScalar(fm.head, k) !== null)
  if (legacy.length) {
    return {
      state: 'invalid',
      reason: `frontmatter 里有被宿主拒绝的旧键 ${legacy.join(', ')}；宿主会把整条 skill 判为 invalid invocation frontmatter 并**静默丢弃**`,
      legacy,
    }
  }
  const flag = readBoolean(fm.head, DISABLE_MODEL_KEY)
  if (flag === 'invalid') {
    return { state: 'invalid', reason: `${DISABLE_MODEL_KEY} 的值不是布尔，宿主会丢弃整条 skill`, legacy: [] }
  }
  if (flag === true) return { state: 'disabled', reason: null, legacy: [] }
  return { state: 'enabled', reason: null, legacy: [] }
}

/**
 * 生成写入后的 SKILL.md 全文（**纯函数**，便于门禁做表驱动测试）。
 *
 * 行为：
 *   - `disable === true`  → 置 `disable-model-invocation: true`（已有则就地替换）；
 *   - `disable === false` → **删掉**这一行（而不是写 false）。理由：写 `false`
 *     会永久留下一行版本控制 diff，而宿主对「缺失」与「false」的处理完全等价；
 *     删除让「启用」真正回到原状。
 *   - 没有 frontmatter → 拒绝（`ok:false`），不擅自插入。
 *
 * @param {string} text - 原始全文。
 * @param {boolean} disable - 是否关闭。
 * @returns {{ ok: boolean, text?: string, changed?: boolean, error?: string, note?: string }}
 */
export function setSkillDisabled(text, disable) {
  const src = String(text ?? '')
  const fm = splitFrontmatter(src)
  if (!fm.ok) {
    return { ok: false, error: 'SKILL.md 没有 frontmatter，拒绝改写（插入 frontmatter 会改变解析结果）' }
  }
  const head = fm.head
  const lines = headLines(head)
  const re = new RegExp('^' + escapeRe(DISABLE_MODEL_KEY) + ':[ \\t]*(.*)$')
  let hit = -1
  for (let i = 0; i < lines.length; i++) {
    // 只动顶层键：缩进行属于嵌套结构，宿主不把它当 invocation 开关。
    if (re.test(lines[i])) { hit = i; break }
  }

  if (disable === true) {
    if (hit >= 0 && readBoolean(head, DISABLE_MODEL_KEY) === true) {
      return { ok: true, text: src, changed: false, note: '已经是关闭状态' }
    }
    if (hit >= 0) lines[hit] = `${DISABLE_MODEL_KEY}: true`
    else lines.push(`${DISABLE_MODEL_KEY}: true`)
  } else {
    if (hit < 0) return { ok: true, text: src, changed: false, note: '本来就是启用状态（没有该键）' }
    lines.splice(hit, 1)
  }

  const nextHead = lines.join('\n')
  // 用同样的分隔风格重建：原文件是 CRLF 就还它 CRLF。
  const crlf = /\r\n/.test(src)
  const sep = crlf ? '\r\n' : '\n'
  const headText = crlf ? nextHead.split('\n').join('\r\n') : nextHead
  const rebuilt = `---${sep}${headText}${sep}---${sep}${fm.body}`
  return { ok: true, text: rebuilt, changed: true }
}

/**
 * 从 frontmatter 取 `name`（宿主用它的值注册，与目录名无关）。
 * @param {string} text - SKILL.md 全文。
 * @returns {string | null}
 */
export function frontmatterName(text) {
  const fm = splitFrontmatter(text)
  if (!fm.ok) return null
  return readScalar(fm.head, 'name')
}
