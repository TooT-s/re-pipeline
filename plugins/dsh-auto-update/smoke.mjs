/** 用一个假 ctx 跑 apply()，验证：工具能注册、审计能出结果、apply 默认 dry-run。 */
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
