/**
 * 分类器：给 skill / MCP / 插件行一个**稳定的、可解释的**分类。
 *
 * ## 为什么不靠 AI 或向量
 *
 * 分类要能被用户反驳。用户看到 `hunt-sqli` 落在「Web 漏洞」里，必须能顺着
 * 规则读回去说「不，这条是数据库的」—— 规则表可以改，埋在一个 384 维向量
 * 里的判断不行。而且这里是纯本地、离线、零依赖的插件，没有模型可用。
 *
 * ## 判据顺序（先硬后软，命中即停）
 *
 * 1. **显式前缀规则** —— `offensive-` / `hunt-` / `syslab-` 这类命名前缀是
 *    作者自己给的分类意图，比任何推断都硬。实测本机 291 个 skill 里
 *    `offensive-` 56 个、`hunt-` 49 个、`syslab-` 11 个，覆盖 40%。
 * 2. **关键字规则** —— 名字或描述里出现某个词的**词边界**匹配。用词边界而不是
 *    `includes`：`report-writing` 不该因为含 `port` 命中网络类，
 *    `implicits` 也不该因为含 `implicit` 命中别的类。
 * 3. **兜底 `other`** —— 明确承认分不出来。空白分类比错分类好：
 *    用户看到一堆「其他」会去加规则，看到错分类只会不再信任分类。
 *
 * ## 为什么规则表是数据而不是 if/else
 *
 * 门禁要能断言「加一条规则只影响该影响的条目」。写成数据才能逐条测，
 * 也才能让界面上「这个分类是怎么来的」显示成一句话而不是黑盒。
 *
 * @module categorize
 */

/**
 * 一条分类规则的形态。
 * @typedef {object} Rule
 * @property {string} id - 分类 id（面板用作 key，不要改；改了就丢用户的选择）。
 * @property {string} label - 中文显示名。
 * @property {'skill'|'mcp'|'__any__'} appliesTo - 只对哪一类生效；`__any__` 是两类都管。
 * @property {string} [prefix] - 名字前缀（硬判据）。
 * @property {RegExp} [re] - 名字或描述里的词边界匹配（软判据）。
 * @property {string} why - 一句话说明「凭什么归到这类」，直接显示在 UI 上。
 */

/**
 * skill 的分类规则，**顺序即优先级**。
 *
 * 顺序有实测依据，不是随手排的：`offensive-` 与 `hunt-` 都在名字最前面，
 * 必须先判 —— 否则 `hunt-llm-ai` 会先被「AI」关键字抓走，
 * 而它其实是「AI 系统的攻击面」。
 * @type {Rule[]}
 */
export const SKILL_RULES = [
  {
    id: 'offensive', label: '红队 / 攻击', appliesTo: 'skill', prefix: 'offensive-',
    why: '名字以 offensive- 开头（作者自己标注的攻击性技能包）',
  },
  {
    id: 'hunt', label: '漏洞狩猎', appliesTo: 'skill', prefix: 'hunt-',
    why: '名字以 hunt- 开头（按漏洞类别拆分的狩猎手册）',
  },
  {
    id: 'bounty', label: '赏金 / 报告', appliesTo: 'skill',
    re: /\b(bug[\s-]?bounty|bugcrowd|hackerone|report[\s-]?writing|triage|redteam|red[\s-]?team|evidence[\s-]?hygiene)\b/i,
    why: '名字或描述里是赏金流程 / 报告 / 分诊相关术语',
  },
  {
    id: 'recon', label: '侦察 / OSINT', appliesTo: 'skill',
    re: /\b(osint|recon|attack[\s-]?surface|subdomain|exposure[\s-]?monitoring|identity[\s-]?provider)\b/i,
    why: '名字或描述里是侦察 / 资产测绘相关术语',
  },
  {
    id: 'audit', label: '代码审计 / 重构', appliesTo: 'skill',
    re: /\b(audit|refactor|architecture[\s-]?analysis|change[\s-]?verification|baseline[\s-]?audit|technical[\s-]?debt|code[\s-]?review)\b/i,
    why: '名字或描述里是审计 / 重构 / 评审相关术语',
  },
  {
    id: 'reverse', label: '逆向 / 二进制', appliesTo: 'skill',
    re: /\b(reverse|reversing|decompil|disassembl|binary|frida|ghidra|jadx|jeb|ida|radare|binary[\s-]?ninja|smali|dex|apk|elf|pe[\s-]?file|unpack|anti[\s-]?debug|debugger|unwind|minidump)\b/i,
    why: '名字或描述里是逆向 / 二进制分析相关术语',
  },
  {
    id: 'cad', label: 'CAD / 制造', appliesTo: 'skill',
    re: /\b(cad|pcb|kicad|fea|finite[\s-]?element|3d[\s-]?print|print3d|slice|g[\s-]?code|cnc|dxf|step|stl|3mf|engineering[\s-]?drawing|tolerance|robot[\s-]?simulation|urdf|mujoco|implicit|sdf|build123d|blender|render)\b/i,
    why: '名字或描述里是 CAD / 制造 / 3D 相关术语',
  },
  {
    id: 'security', label: '安全其他', appliesTo: 'skill',
    re: /\b(security|vulnerab|exploit|pentest|penetration|malware|ransomware|crypto[\s-]?attack|waf|xss|ssrf|sqli|rce|csrf|idor|xxe|jwt|oauth|saml|ssti|ldap|nosqli|lfi|smuggl|cors|clickjack|deserializ|mitigation|shellcode|fuzz|privilege[\s-]?escalation|privesc|persistence|lateral[\s-]?movement|exfiltrat|anti[\s-]?forensic|edr|keylogger|rootkit|honeypot)\b/i,
    why: '名字或描述里是安全 / 漏洞 / 攻防相关术语',
  },
  {
    id: 'platform-cn', label: 'Syslab / 国产平台', appliesTo: 'skill', prefix: 'syslab-',
    why: '名字以 syslab- 开头（同元 Syslab 平台技能）',
  },
  {
    id: 'skill-mgmt', label: 'Skill 自我管理', appliesTo: 'skill',
    re: /\b(skill[\s-]?(creator|check|grep|improver|installer|linter|evaluator|assistant|auto[\s-]?evolver|philosophy|market)|skillevaluator|plugin[\s-]?creator|auto[\s-]?updater?)\b/i,
    why: '名字或描述里是 skill / 插件自身的创建与管理工具',
  },
  {
    id: 'dsh', label: 'DSH 自身', appliesTo: 'skill', prefix: 'dsh-',
    why: '名字以 dsh- 开头（DeepSeek Harness 自身的维护技能）',
  },
  {
    id: 'workflow', label: '开发流程 / 方法论', appliesTo: 'skill',
    re: /\b(brainstorm|writing[\s-]?plans?|executing[\s-]?plans?|planning|wayfinder|interview[\s-]?me|systematic[\s-]?debugging|test[\s-]?driven|debugging|verification|verification[\s-]?before|handoff|subagent[\s-]?driven|git[\s-]?worktrees|finishing|idea[\s-]?refine|context[\s-]?engineering|writing[\s-]?skills|writing[\s-]?for[\s-]?agents|goal|loop[\s-]?me|teach)\b/i,
    why: '名字或描述里是开发流程 / 方法论相关术语',
  },
  {
    id: 'writing', label: '写作', appliesTo: 'skill',
    re: /\b(writing[\s-]?(beats|fragments|shape)|humaniz|thesis|distill|prose|essay)\b/i,
    why: '名字或描述里是写作 / 编辑相关术语',
  },
  {
    id: 'browser', label: '浏览器 / 自动化', appliesTo: 'skill',
    re: /\b(browser|playwright|selenium|puppeteer|click|scrape|scraping|novnc|chromium|cdp|devtools|web[\s-]?automation)\b/i,
    why: '名字或描述里是浏览器 / 网页自动化相关术语',
  },
  {
    id: 'media', label: '图像 / 文档处理', appliesTo: 'skill',
    re: /\b(image|imagegen|ocr|pdf|docx|xlsx|pptx|office|ppt|presentation|nano[\s-]?banana|pdf[\s-]?image|text[\s-]?extractor|vision|image[\s-]?vision)\b/i,
    why: '名字或描述里是图像 / 文档处理相关术语',
  },
  {
    id: 'search', label: '检索 / 抓取', appliesTo: 'skill',
    re: /\b(search|crawl|crawler|grep|retrieval|index(ing)?|knowledge[\s-]?base|github[\s-]?batch|cli[\s-]?hub)\b/i,
    why: '名字或描述里是检索 / 抓取相关术语',
  },
  {
    id: 'data', label: '数据 / 平台集成', appliesTo: 'skill',
    re: /\b(wps|knowledgebase|meituan|coupon|tencent|okta|m365|entra|azure|aws|gcp|cloud|saas|kubernetes|k8s|vmware|vcenter|sharepoint|jira|notion|feishu)\b/i,
    why: '名字或描述里是具体平台 / 云 / 数据集成相关术语',
  },
  {
    id: 'misc', label: '工具 / 杂项', appliesTo: 'skill',
    re: /\b(file[\s-]?organizer|organizer|rust[\s-]?anything|cli[\s-]?anything|meme[\s-]?coin|web3|solidity|aihot|openai|docs?|research)\b/i,
    why: '名字或描述里是工具 / 其他实用功能相关术语',
  },
]

/**
 * MCP 的分类规则。
 *
 * MCP 没有像 skill 那样的命名前缀，所以判据主要落在**描述**与
 * **命令形态**上（`pyghidra` / `jadx` 这类名字里的工具名也算）。
 * 顺序同样是优先级：先判「这是哪个逆向后端」，再判周边能力。
 * @type {Rule[]}
 */
export const MCP_RULES = [
  {
    id: 're-backend', label: '逆向后端', appliesTo: 'mcp',
    re: /\b(ida|ghidra|jadx|jeb|binary[\s-]?ninja|binja|radare2|r2|rizin|ilspy|decompil|disassembl|unicorn|angr|emulat|kuna|jd[\s-]?mcp)/i,
    why: '名字或描述里是反汇编 / 反编译 / 模拟执行后端',
  },
  {
    id: 're-tooling', label: '逆向工具链', appliesTo: 'mcp',
    re: /\b(binaryninja|bnbridge|retools|reaudit|restack|triage|capa|floss|yara|frida|antidebug|apk|dex|smali|patch)/i,
    why: '名字或描述里是逆向辅助工具链（分诊 / 补丁 / 桥接 / 调度）',
  },
  {
    id: 'network', label: '网络 / 抓包', appliesTo: 'mcp',
    re: /\b(wireshark|pcap|burp|proxy|network|packet|grpc|websocket|dns)/i,
    why: '名字或描述里是网络协议 / 抓包 / 代理相关',
  },
  {
    id: 'search', label: '检索 / 索引', appliesTo: 'mcp',
    re: /\b(xerj|semble|search|index|retriev|elastic|code[\s-]?search|memory)/i,
    why: '名字或描述里是检索 / 索引 / 记忆相关',
  },
  {
    id: 'context', label: '上下文 / 会话', appliesTo: 'mcp',
    re: /\b(context|compact|session|compress)/i,
    why: '名字或描述里是上下文 / 会话管理相关',
  },
  {
    id: 'browser', label: '浏览器 / 自动化', appliesTo: 'mcp',
    re: /\b(browser|chrome|chromium|playwright|cdp|devtools|puppeteer|selenium|automation)/i,
    why: '名字或描述里是浏览器自动化相关',
  },
  {
    id: 'media-office', label: '图像 / 办公', appliesTo: 'mcp',
    re: /\b(image|vision|ocr|pdf|office|docx|xlsx|pptx|ppt|drawio|cyberchef|convert|encode|crypto)/i,
    why: '名字或描述里是图像 / 文档 / 编解码相关',
  },
  {
    id: 'platform', label: '外部平台', appliesTo: 'mcp',
    re: /\b(reqable|algorithm[\s-]?aide|wps|feishu|notion|jira|slack|cloud|aws|azure|k8s)/i,
    why: '名字或描述里是具体外部平台 / 服务的接入',
  },
  {
    id: 'misc', label: '工具 / 杂项', appliesTo: 'mcp',
    re: /\b(gh|git|git|shell|bash|pwsh|file|time|util|helper)/i,
    why: '名字或描述里是通用工具类能力',
  },
]

/**
 * 插件分类：插件没有描述字段，只能按包名判。
 * @type {Rule[]}
 */
export const PLUGIN_RULES = [
  {
    id: 'dsh-official', label: 'DSH 官方', appliesTo: 'plugin',
    re: /^@deepseek-ai\/dsh-/i,
    why: '包名以 @deepseek-ai/dsh- 开头（随宿主发布的官方插件）',
  },
  {
    id: 'third-party', label: '第三方插件', appliesTo: 'plugin',
    re: /./,
    why: '不是 DSH 官方包名的插件',
  },
]

/** 兜底分类 id：明确表示「规则没覆盖」，不是错误。 */
export const FALLBACK_ID = 'other'

/** 兜底分类的显示名。 */
export const FALLBACK_LABEL = '其他'

/**
 * 所有分类的显示名（面板用作图例、门禁用作断言）。
 * @returns {Record<string,string>} id → 中文名。
 */
export function categoryLabels() {
  const out = {}
  for (const r of [...SKILL_RULES, ...MCP_RULES, ...PLUGIN_RULES]) out[r.id] = r.label
  out[FALLBACK_ID] = FALLBACK_LABEL
  return out
}

/**
 * 为什么归类到这条规则 —— 供 UI 的 title 显示（用户必须能反驳分类）。
 * @param {string} kind - skill | mcp | plugin。
 * @param {string} category - 分类 id。
 * @returns {string} 一句话说明。
 */
export function categoryWhy(kind, category) {
  const rules = rulesFor(kind)
  const hit = rules.find((r) => r.id === category)
  return hit ? hit.why : '没有规则覆盖这个名字与描述'
}

/** 取某一类适用的规则表。 */
function rulesFor(kind) {
  if (kind === 'mcp') return MCP_RULES
  if (kind === 'plugin') return PLUGIN_RULES
  return SKILL_RULES
}

/**
 * 给一条记录分类。
 *
 * @param {{kind?:string, name?:string, description?:string, command?:string, args?:string[]}} row
 *   一行记录的可见信息。`description` 可以缺（插件没有描述），
 *   缺了只影响软判据的命中率，不影响判定本身的合法性。
 * @returns {{id:string, label:string, why:string, by:'prefix'|'regex'|'fallback'}}
 *   `by` 让用户看得出「这条是靠前缀判的还是靠词猜的」——猜出来的就该被怀疑。
 */
export function categorize(row) {
  const kind = String(row?.kind || 'skill')
  const name = String(row?.name || '')
  // 描述可能很长（实测中位数 423 字、最长 2778 字）。整段做正则匹配在中规模
  // 清单上是可接受的（291 条 × 十几条正则），但 `hunt-` 这类前缀必须先判，
  // 否则描述里的「AI」会把 hunt-llm-ai 抢走 —— 顺序即优先级。
  const desc = String(row?.description || '')

  // **绝不把 command/args 的路径拼进匹配文本。**
  //
  // 2026-12-14 实测踩到的坑：`antidebug-breaker` 的 args 是
  // `C:/Users/.../AntiDebug_Breaker/mcp/src/index.js`，其中 `index.js`
  // 让「检索 / 索引」规则命中，于是这个逆向 skill 被分进「检索」。
  // 同类的还有 `emulation-mcp`（`server.py`）、`restack`（`stack_mcp.py`）。
  // 路径里出现某个词，只说明文件被放在了那儿，不说明这个服务是干什么的。
  // 所以匹配文本只取 **名字 + 描述**：它们是作者对「这是什么」的直接陈述。
  const hay = `${name} ${desc}`.trim()
  const hayLower = hay.toLowerCase()

  for (const rule of rulesFor(kind)) {
    if (rule.prefix && hayLower.startsWith(rule.prefix)) {
      return { id: rule.id, label: rule.label, why: rule.why, by: 'prefix' }
    }
    if (rule.re && rule.re.test(hay)) {
      return { id: rule.id, label: rule.label, why: rule.why, by: 'regex' }
    }
  }
  return { id: FALLBACK_ID, label: FALLBACK_LABEL, why: '没有规则覆盖这个名字与描述', by: 'fallback' }
}

/**
 * 把描述压成适合列表显示的短句。
 *
 * 为什么不能直接截断：SKILL.md 的 description 习惯写成
 * 「Use when the user needs to X. Triggers include A, B, C」——
 * 前 80 字往往只说到 X，而分类与搜索真正需要的是「A, B, C」也存在。
 * 这里只做**保首段**的压缩：取第一个句子，超长再截。
 *
 * @param {string} text - 原始描述。
 * @param {number} [max] - 最大字数，默认 90。
 * @returns {string} 压缩后的短句（可能为空）。
 */
export function shortDescription(text, max = 90) {
  const t = String(text || '').replace(/\s+/g, ' ').trim()
  if (!t) return ''
  // 中文没有空格分词，句号/问号/叹号就是句子边界；英文同理。
  // 两种句子边界要分开判，不能共用一个 `(?=\s|$)`：
  // 中文的「。」后面**从来不跟空格**，混在一个正则里时「第一句。第二句。」
  // 的第一个「。」因后接汉字而不算边界，整句一直吃到结尾才匹配成功 ——
  // 于是「取首句」对中文其实什么都没做（2026-12-14 门禁抓到的真缺陷）。
  // 英文侧仍要求后接空白或结尾，否则 `1.5`、`v1.2.3`、`e.g.` 会被劈开。
  const cjkStop = /^[\s\S]*?[。！？]/.exec(t)
  const asciiStop = /^[\s\S]*?[.!?](?=\s|$)/.exec(t)
  let base = t
  if (cjkStop && asciiStop) {
    base = (cjkStop[0].length <= asciiStop[0].length ? cjkStop[0] : asciiStop[0]).trim()
  } else if (cjkStop) {
    base = cjkStop[0].trim()
  } else if (asciiStop) {
    base = asciiStop[0].trim()
  }
  // 长度按**字符**算，不按码元：`base.length` 对 emoji 是 2，对 CJK 是 1，
  // 两个都叫「45 个字符」的描述会差出一倍长度。
  const chars = Array.from(base)
  if (chars.length <= max) return base
  // **先 Array.from 再 slice**（2026-12-14 探针抓到的真缺陷）。
  // 反过来的写法 `Array.from(base.slice(0, max))` 看上去也对，但 slice 作用在
  // 码元上：`'emoji😀'.slice(0, 6)` 正好把 😀 的高位到一半切下来，Array.from
  // 拿到的已经是孤儿代理项，join 回去就是一个 U+FFFD 级的断字。实测
  // `emoji😀😀😀…` 重复 30 遍、max=90 时，旧写法输出里出现孤立代理项。
  return chars.slice(0, max).join('').trimEnd() + '…'
}
