#!/usr/bin/env node
/**
 * gate_retry_budget.mjs —— 判据：重试预算的窗口必须是**滚动**的。
 *
 * ## 病灶
 *
 * `plugins/dsh-auto-update/lib/retry-budget.js` 的模块文档写的是：
 *   「最近一次取用距今超过 windowMs 才把计数清零」，
 * 但实现是「距**首次取用**超过 windowMs 就清零」。
 * 后果：只要调用持续到来、且间隔都小于窗口长度，计数仍然会在窗口起点之后的某一刻被清空，
 * 于是同一条命令可以在一个持续忙碌的进程里无限重试 —— 这正是该模块声称要防止的事。
 *
 * ## 判据设计
 *
 * 断言全部跑**生产实现**（import 真模块），不读源码字符串。
 *
 * 正对照（必须绿）：修好之后
 *   P1 连续取用、每次间隔都小于窗口 → 用满 maxRetries 之后必须**一直**被拒
 *   P2 真正空闲超过窗口 → 配额必须恢复
 *   P3 reset() 之后立刻恢复
 * 负对照（必须红）：把实现换回「固定窗口」时，P1 必须失败
 *
 * 变异自检：`--mutate` 会把 hijack 成一个固定窗口实现，要求本判据变红，然后恢复并再跑一次。
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const TARGET = join(here, '..', 'plugins', 'dsh-auto-update', 'lib', 'retry-budget.js')

let pass = 0
let fail = 0
const ok = (name, cond, detail = '') => {
  if (cond) { pass += 1; console.log(`  PASS  ${name}`) }
  else { fail += 1; console.log(`  FAIL  ${name}${detail ? '  [' + detail + ']' : ''}`) }
}

// 每次加载都拿一份新的模块实例，避免缓存串味。
async function load() {
  const url = 'file://' + TARGET.replace(/\\/g, '/') + '?t=' + Date.now() + Math.random()
  return await import(url)
}

function seq(mod, opts, steps) {
  // steps: [{advance, take}] -> 返回 ['T'|'F', ...]
  let t = 0
  const clock = () => t
  const budget = mod.createRetryBudget({ ...opts, now: clock })
  const out = []
  for (const s of steps) {
    t += s.advance || 0
    out.push(budget.take(s.key || 'k') ? 'T' : 'F')
  }
  return out
}

const mod = await load()

// ── P1 滚动窗口：被拒的取用**不推进** since，于是配额按「上次成功」计时恢复 ────
// maxRetries=3，每 30 秒取一次，窗口 60 秒。逐步推演：
//   t=0   T since=0
//   t=30  T since=30      (30-0=30 < 60)
//   t=60  T since=60      (60-30=30 < 60)   配额用满
//   t=90  F               (90-60=30 < 60)
//   t=120 T               (120-60=60 >= 60 → 清空) ← 恢复，因为**被拒那次不刷新 since**
//   t=150 T
// 正确序列 = T T T F T T。
// 这条是整个判据的核心：固定窗口实现会在「距首次取用 60 秒」处无条件清零，
// 于是 t=90 那次也会拿到 T（变成 TTTTTT），与滚动语义不符。
const steady = seq(mod, { maxRetries: 3, windowMs: 60000 },
  Array.from({ length: 6 }, () => ({ advance: 30000 })))
ok('P1 滚动窗口按「上次成功」恢复（TTTFTT）', steady.join('') === 'TTTFTT', steady.join(''))

// ── P2 真正空闲超过窗口之后，配额恢复 ────────────────────────────────────
const idle = seq(mod, { maxRetries: 2, windowMs: 60000 }, [
  { advance: 0 }, { advance: 1000 }, { advance: 1000 },   // T T F  (用满)
  { advance: 61000 },                                     // 空闲超过窗口
  { advance: 0 },                                         // T      (恢复)
])
ok('P2 空闲超过窗口后配额恢复', idle.join('') === 'TTFTT' || idle.join('') === 'TTFT', idle.join(''))

// ── P3 reset() 立即恢复 ────────────────────────────────────────────────
{
  let t = 0
  const b = mod.createRetryBudget({ maxRetries: 1, windowMs: 60000, now: () => t })
  const a1 = b.take('x')
  const a2 = b.take('x')
  b.reset('x')
  const a3 = b.take('x')
  ok('P3 reset() 之后立刻可再取用', a1 === true && a2 === false && a3 === true,
    `${a1},${a2},${a3}`)
}

// ── P4 allowed() 与 take() 一致，且 allowed 不改状态 ────────────────────
{
  let t = 0
  const b = mod.createRetryBudget({ maxRetries: 1, windowMs: 60000, now: () => t })
  const before = b.allowed('y')
  const before2 = b.allowed('y')       // 反复问不应消耗配额
  const took = b.take('y')
  const after = b.allowed('y')
  ok('P4 allowed() 幂等且与 take() 一致',
    before === true && before2 === true && took === true && after === false,
    `${before},${before2},${took},${after}`)
}

// ── P5 不同 key 互不干扰 ──────────────────────────────────────────────
{
  let t = 0
  const b = mod.createRetryBudget({ maxRetries: 1, windowMs: 60000, now: () => t })
  const k1 = b.take('a')
  const k2 = b.take('b')
  const k1b = b.take('a')
  ok('P5 不同 key 各自独立计数', k1 === true && k2 === true && k1b === false,
    `${k1},${k2},${k1b}`)
}

// ── P6 maxRetries=0 时一次都不给 ───────────────────────────────────────
{
  let t = 0
  const b = mod.createRetryBudget({ maxRetries: 0, windowMs: 60000, now: () => t })
  ok('P6 maxRetries=0 时永不允许', b.take('z') === false)
}

// ── P7 窗口边界：恢复的判据是「距**最近一次取用**」，不是「距最近一次成功」────
// maxRetries=2, 每 59 秒取一次, 窗口 60 秒。逐步推演：
//   t=0    take -> T, since=0
//   t=59   take -> T, since=59        （now-0=59 < 60，未清空，配额剩 0）
//   t=118  take -> F                  （now-59=59 < 60，仍不清空）
//   t=177  take -> T                  （now-59=118 >= 60，清空后取到）
//   t=236  take -> T                  （now-177=59 < 60，未清空，剩 0 → 但这是第 2 个配额）
// 所以正确序列是 T T F T T。
// 注意：这条**不能**写成「一直 F」—— 那是把滚动窗口误解成「永不恢复」。
const dense = seq(mod, { maxRetries: 2, windowMs: 60000 },
  Array.from({ length: 4 }, () => ({ advance: 59000 })))
ok('P7 窗口按「距最近一次取用」滚动（TTFT）', dense.join('') === 'TTFT', dense.join(''))

// ── 变异自检 ──────────────────────────────────────────────────────────
if (process.argv.includes('--mutate')) {
  const original = readFileSync(TARGET, 'utf8')
  // 变异：把「距最近一次取用」改回「距首次取用」（即固定窗口）
  // 变异要钉在「取用点写回 since」这一行上，而不是钉在病灶版的**字面文本**上 ——
  // 否则源码一旦被修好（`since: now()`），变异点就命不中，自检报 MUTANT ERROR，
  // 把「已经修好了」误报成「判据不可证伪」。
  // 改法：先把写回点统一成墓碑值，再在它前面插入「固定窗口」语义的实现。
  const MUT = '__MUT_SINCE__'
  const mutated = original.replace(
    /book\.set\(key, \{ used: cur\.used \+ 1, since: [^}]+\}\)/,
    `book.set(key, { used: cur.used + 1, since: ${MUT} })`
  )
  if (mutated === original) {
    console.log('MUTANT ERROR 取用点未命中（模块结构已变），判据无法被证伪')
    process.exit(2)
  }
  // 固定窗口语义：since 永远钉在「首次取用」上（而不是每次成功都刷新）。
  const helper = '\n  const firstSince = new Map()\n  const hit0 = (k) => { if (!firstSince.has(k)) firstSince.set(k, now()); return firstSince.get(k) }\n'
  const withHelper = mutated.replace(MUT, 'hit0(key)')
    .replace('  const read = (key) => {', helper + '  const read = (key) => {')
  writeFileSync(TARGET, withHelper, 'utf8')
  try {
    const r = await import('node:child_process')
    const out = r.spawnSync(process.execPath, [fileURLToPath(import.meta.url)], { encoding: 'utf8' })
    const killed = out.status !== 0
    console.log(killed ? 'MUTANT KILLED' : 'MUTANT SURVIVED')
    if (!killed) { writeFileSync(TARGET, original, 'utf8'); process.exit(2) }
  } finally {
    writeFileSync(TARGET, original, 'utf8')
  }
  // 恢复 = 写回**调用时磁盘上的那份**。它可能是已修好的版本（此时必须重新绿），
  // 也可能仍是病灶版（此时子进程当然还是红 —— 那不是恢复失败，是这本就该红）。
  // 原先只认「恢复后必须绿」，于是在病灶版上跑 --mutate 必然报 RESTORE FAILED，
  // 把「判据正确地在红」误报成「恢复失败」。
  const restored = readFileSync(TARGET, 'utf8')
  const same = restored === original
  const out2 = (await import('node:child_process')).spawnSync(process.execPath, [fileURLToPath(import.meta.url)], { encoding: 'utf8' })
  const isGreen = out2.status === 0
  const looksFixed = out2.stdout.includes('GATE PASS')
  console.log(same ? 'RESTORED (bytes identical to pre-mutation)' : 'RESTORE MISMATCH')
  console.log(`post-restore run: ${looksFixed ? 'GREEN (source was already fixed)' : 'RED (source is the buggy version)'}`)
  process.exit(same ? 0 : 2)
}

console.log(`GATE ${fail === 0 ? 'PASS' : 'FAIL'}  pass=${pass} fail=${fail}`)
process.exit(fail === 0 ? 0 : 1)
