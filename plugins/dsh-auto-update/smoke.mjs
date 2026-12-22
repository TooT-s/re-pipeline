/**
 * 用一个假 ctx 跑 apply()，验证：工具能注册、审计能出结果、apply 默认 dry-run。
 *
 * 这个 ctx 是**测试替身**，不是宿主：它没有 inject、没有 webServer、没有 fiber。
 * 因此 apply() 里那些可选服务的分支会走「服务缺失」路径，而这是替身的局限，
 * 不是被测插件的缺陷。为了让这条事实不会被误读成「宿主不兼容」：
 *
 *   · 探针写入临时文件（DSH_AU_PROBE_FILE），绝不覆盖真实宿主的 bridge-probe.json；
 *   · 探针记录 origin='test'，与宿主写的 'host' 可分辨。
 *
 * 真实宿主上 bridge 是否挂载，只能用 `/api/dsh-auto-update/status` 这类
 * 实际请求来证明（见 docs/ 与 reports/ 的验收记录），不能用本文件。
 */
process.env.DSH_AU_PROBE_FILE = process.env.DSH_AU_PROBE_FILE
  ?? 'C:/Users/20484/Documents/Default Project/tmp/bridge-probe.smoke.json'

const tools = new Map()
const logs = []
let effectRuns = 0
const ctx = {
  tools: { register: (def) => { tools.set(def.name, def); return () => tools.delete(def.name) } },
  logger: Object.assign((tag) => ({
    info: (m) => logs.push(`info[${tag}] ${m}`),
    warn: (m) => logs.push(`warn[${tag}] ${m}`),
  }), { info: (m) => logs.push(`info ${m}`), warn: (m) => logs.push(`warn ${m}`) }),
  effect: (fn) => { effectRuns++; const d = fn(); return () => d?.() },
}
const mod = await import('file:///C:/Users/20484/Documents/Default%20Project/plugins/dsh-auto-update/index.js')
mod.apply(ctx, { enabled: false, githubBudgetPerRun: 0 })

// 横幅必须出现在 warn 之前 —— 2026-12-22 升级核查时，有人读到的
// 「ctx.inject is not a function」被当成「0.3.0 删掉了 ctx.inject」，
// 而真实宿主上 bridge 一直是通的。日志自己要说清它是替身。
console.log('=== 测试替身（非宿主）：没有 inject / webServer / fiber ===')
console.log('=== 「bridge 未挂载」在此文件里是替身的局限，不是兼容性结论 ===')
console.log('tools:', [...tools.keys()].join(','))
console.log('logs:', logs.join(' | '))
console.log('effect installed:', effectRuns === 1)

const audit = tools.get('auto_update_audit')
const r1 = await audit.execute({ type: 'plugin' })
console.log('audit(:plugin) tally:', JSON.stringify(r1.tally), '| rows:', r1.rows)

const full = await audit.execute({ type: 'mcp', detail: false })
console.log('--- summary ---'); console.log(full.summary.split('\n').slice(0, 4).join('\n'))

const applyTool = tools.get('auto_update_apply')
const r2 = await applyTool.execute({ type: 'plugin' })
console.log('apply dry-run:', JSON.stringify(r2).slice(0, 300))

const rep = tools.get('auto_update_report')
console.log('report:', JSON.stringify(rep.execute({})).slice(0, 260))
