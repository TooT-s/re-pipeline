/**
 * `tmp/gate_client_runtime.mjs` —— 浏览器半区的**运行时**判据（不是读文本比对）。
 *
 * ## 为什么需要它
 *
 * `tmp/gate_auto_update_ui.mjs` 通篇是读 `client.js` 的源码做静态断言。静态断言
 * 抓不到「`apply` 一执行就抛」这类问题 —— 而宿主对抛错的槽位只留一片空白，
 * 用户看到的是「插件没装上」。真机已经因此踩过两次：`inject` 少声明服务、
 * Bridge 路径少前导斜杠（后者注册不抛错却永不命中）。
 *
 * 这里用假的 `window.__ModuleLoader__` 把 client.js 真正执行一遍，检查：
 *   1. `load()` 的 `id` 等于包名（宿主按这个 id 匹配图上的一行）；
 *   2. `factory(require)` 只用 `react`，不 require 任何 `@deepseek-ai/*`；
 *   3. 返回形状是 `{ inject, apply }`；
 *   4. `apply(ctx)` 不抛，且注册了 1 个 tab + 3 个 slot；
 *   5. 面板组件拿到空 props 也能渲染（`{ok:false}` 首屏）而不抛。
 *
 * React 用最小桩：只实现 client.js 真正用到的 API（createElement/Component/
 * Fragment/useState/useEffect/useMemo/useCallback/useRef）。桩不模拟调度，
 * `useEffect` 同步执行一次，够验证「首屏不抛」。
 *
 * 退出码: 0 全 PASS；1 有 FAIL。
 */

import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const CLIENT = join(HERE, '..', 'plugins', 'dsh-auto-update', 'client.js')
const PKG = JSON.parse(readFileSync(join(HERE, '..', 'plugins', 'dsh-auto-update', 'package.json'), 'utf8'))

const PASS = []
const FAIL = []
const VERBOSE = process.argv.includes('-v')

function check(name, cond, detail = '') {
  if (cond) {
    PASS.push(name)
    if (VERBOSE) console.log('PASS  ' + name)
  } else {
    FAIL.push([name, detail])
    console.log('FAIL  ' + name + '  ' + detail)
  }
}

// ── 最小 React 桩 ─────────────────────────────────────────────────────────
const rendered = []
const React = {
  createElement(type, props, ...children) {
    return { $$el: true, type, props: { ...(props || {}), children: children.length ? children : props?.children } }
  },
  Fragment: Symbol('Fragment'),
  Component: class Component {
    constructor(props) { this.props = props; this.state = {} }
    setState(next) { Object.assign(this.state, typeof next === 'function' ? next(this.state) : next) }
    render() { return null }
  },
  useState(initial) {
    let value = typeof initial === 'function' ? initial() : initial
    return [value, (next) => { value = typeof next === 'function' ? next(value) : next }]
  },
  useEffect(fn) { try { const d = fn(); if (typeof d === 'function') d() } catch (e) { throw e } },
  useMemo(fn) { return fn() },
  useCallback(fn) { return fn },
  useRef(initial) { return { current: initial } },
  useLayoutEffect(fn) { fn() },
}

// ── 假 ModuleLoader ──────────────────────────────────────────────────────
let loadedId = null
let mod = null
const requireCalls = []
const REQUIRED = []

globalThis.window = globalThis.window || {}
globalThis.document = { baseURI: 'http://127.0.0.1:9775/' }
globalThis.fetch = async () => ({
  ok: true, status: 200,
  json: async () => ({ ok: true, audited: false, total: 0, tally: {}, rows: [] }),
})
globalThis.window.__ModuleLoader__ = {
  load(def) {
    loadedId = def?.id
    const require = (name) => {
      requireCalls.push(name)
      if (name === 'react') return React
      throw new Error(`unexpected require: ${name}`)
    }
    mod = def.factory(require)
    void rendered
  },
}

// ── 执行 client.js ───────────────────────────────────────────────────────
const src = readFileSync(CLIENT, 'utf8')
let threw = null
try {
  // 当作脚本文本执行：这正是宿主加载它的方式。
  new Function(src)()
} catch (error) {
  threw = error
}

check('client: 脚本能执行完（宿主是按脚本文本取的）', threw === null, String(threw && threw.stack))
check('client: 调用了 __ModuleLoader__.load', loadedId !== null)
check('client: load 的 id 等于包名', loadedId === PKG.name, `got=${loadedId} want=${PKG.name}`)
check('client: factory 返回对象', mod !== null && typeof mod === 'object')
check('client: 返回形状是 { inject, apply }',
  Array.isArray(mod?.inject) && typeof mod?.apply === 'function')
check('client: 只 require 了 react',
  requireCalls.length > 0 && requireCalls.every((n) => n === 'react'),
  'required=' + JSON.stringify(requireCalls))
check('client: 没有 require 任何 @deepseek-ai/* 包',
  !requireCalls.some((n) => String(n).startsWith('@deepseek-ai/')),
  'required=' + JSON.stringify(requireCalls))
void REQUIRED

// ── 跑 apply ─────────────────────────────────────────────────────────────
const tabRegs = []
const slotRegs = []
const effects = []
const panelRenderers = []
const logged = []

const ctx = {
  effect(fn, label) { effects.push(label); const d = fn(); return d },
  slots: {
    inject(name, fn) { fn(); return () => {} },
    // 真实签名是 `register(config, renderer)`，不是 `(name, renderer)`。
    // 旧桩按后者取值，于是 `slotRegs[].name` 全是那个配置对象 —— 而下面曾有
    // 一条 `String(...).length >= 0` 的断言，对任何输入都成立（含空串），
    // 于是「5 个槽都注册上了」这件事从来没被真正验证过。
    register(config, renderer) {
      const cfg = config && typeof config === 'object' ? config : { name: config }
      slotRegs.push({ name: cfg.name, key: cfg.key ?? null, id: cfg.id ?? null })
      panelRenderers.push({ cfg, renderer })
      return () => {}
    },
  },
  sidebarRightTabs: { register(def) { tabRegs.push(def); return () => {} } },
  sidebarRight: { openTab(kind) { logged.push(['openTab', kind]) } },
  locale: { t: (k) => k },
}

/**
 * 宿主按 `inject` 决定注入哪些服务：没声明的服务在 ctx 上**根本不存在**，
 * 访问它等于 `undefined.<x>` → TypeError → 整块面板空白。
 *
 * 这里用 Proxy 精确模拟这一点。否则假 ctx 会把所有服务都递过去，
 * 「inject 少声明一个」这种真机上致命的错误在门禁里完全看不出来
 * （实测过：把 sidebarRight 从 inject 删掉，无条件 ctx 让门禁照样 PASS 15/0）。
 */
const declaredServices = new Set(Array.isArray(mod?.inject) ? mod.inject : [])
const guardedCtx = new Proxy(ctx, {
  get(target, prop) {
    if (typeof prop === 'symbol') return target[prop]
    // effect / on 这类 base-context 成员不属于 inject 管辖的服务。
    if (prop === 'effect' || prop === 'on' || prop === 'get' || prop === 'set') return target[prop]
    if (!declaredServices.has(prop)) {
      throw new TypeError(`cannot read service "${String(prop)}": it is not declared in inject [${[...declaredServices].join(', ')}]`)
    }
    return target[prop]
  },
})

let applyErr = null
try { mod.apply(guardedCtx) } catch (error) { applyErr = error }
check('client: apply 不抛', applyErr === null, String(applyErr && applyErr.stack))
check('client: 注册了恰好 1 个右侧栏 tab 类型', tabRegs.length === 1, 'n=' + tabRegs.length)
check('client: tab 有 id/kind/title', !!(tabRegs[0]?.id && tabRegs[0]?.kind && tabRegs[0]?.title),
  JSON.stringify(tabRegs.map((t) => ({ id: t.id, kind: t.kind }))))

// ── 槽位清单：逐个名字断言，不用计数代替 ─────────────────────────────
// 计数断言（`n === 5`）能过而某一条名字打错 —— 而宿主对不存在的槽名是
// **静默忽略**（不抛错、不渲染），于是「少了一个入口」在计数上看不出来。
const WANT_SLOTS = [
  'sidebar.right.pane.tab',        // 右侧栏面板主体
  'sidebar.panellist',             // 左栏图标行入口
  'sidebar.session.action',        // 工作区上方的 HOC 入口
  'main',                          // 中栏宽页
  'conversation.session.header.utilities', // 会话头部快捷入口
]
const gotSlots = slotRegs.map((s) => s.name)
check('client: 注册了恰好 5 个 slot', slotRegs.length === WANT_SLOTS.length,
  `n=${slotRegs.length} got=${JSON.stringify(gotSlots)}`)
for (const want of WANT_SLOTS) {
  check(`client: 注册了槽 ${want}`, gotSlots.includes(want), `got=${JSON.stringify(gotSlots)}`)
}
check('client: main 槽的 key 与 panellist 的 id 一致（不一致时点图标没反应且不报错）',
  (() => {
    const main = slotRegs.find((s) => s.name === 'main')
    const list = slotRegs.find((s) => s.name === 'sidebar.panellist')
    return Boolean(main && list && main.key && main.key === list.id)
  })(),
  JSON.stringify(slotRegs))
check('client: 右侧栏槽的 key 与 tab 的 id 一致',
  (() => {
    const pane = slotRegs.find((s) => s.name === 'sidebar.right.pane.tab')
    return Boolean(pane && pane.key && pane.key === tabRegs[0]?.id)
  })(),
  JSON.stringify({ pane: slotRegs.find((s) => s.name === 'sidebar.right.pane.tab'), tab: tabRegs[0]?.id }))
check('client: 有 effect 被注册（可清理）', effects.length >= 1, 'n=' + effects.length)

// ── HOC 槽必须把宿主 children 交回去 ──────────────────────────────────
// `sidebar.session.action` 是 hoc 类型：占位者拿到宿主的 `children`
// （「新建会话」按钮本体），必须原样返回，否则那个按钮会整块消失。
// 这条是 2026-12-11 真机踩过的坑（当时直接返回数组，按钮被挤成半行）。
{
  const hoc = panelRenderers.find((p) => p.cfg.name === 'sidebar.session.action')
  let out = null
  let err = null
  try {
    out = hoc ? hoc.renderer({ wide: true, children: { marker: 'HOST-CHILDREN' } }) : null
  } catch (error) { err = error }
  check('client: HOC 槽渲染不抛', err === null, String(err && err.stack))
  const flat = JSON.stringify(out ?? null)
  check('client: HOC 槽把宿主 children 交回去了（否则「新建会话」按钮消失）',
    flat.includes('HOST-CHILDREN'), flat.slice(0, 300))
  check('client: HOC 槽外层是纵向容器（直接返回数组会让文字被挤断）',
    out && out.props && out.props.style
      && String(out.props.style.display) === 'flex'
      && String(out.props.style.flexDirection) === 'column',
    JSON.stringify(out?.props?.style ?? null))
}

// ── 渲染首屏（空 props，模拟「还没拉过 status」）─────────────────────────
// 只渲染**非 HOC** 的槽：HOC 槽要宿主 children，拿空 props 渲染不是它的用法
// （上面已单独用 `children` 探针验证过）。这里逐个渲染，任何一块抛错都会让
// 宿主把那一片留成空白 —— 用户看到的就是「插件没装上」。
let renderedCount = 0
for (const p of panelRenderers) {
  if (p.cfg.name === 'sidebar.session.action') continue // HOC 槽，已单独验证
  let err = null
  let tree = null
  try {
    tree = p.renderer({})
  } catch (error) { err = error }
  check(`client: 槽 ${p.cfg.name} 首屏渲染不抛（空 props）`, err === null, String(err && err.stack))
  check(`client: 槽 ${p.cfg.name} 首屏产出了元素`, tree !== null && tree !== undefined)
  renderedCount += 1
}
check('client: 至少渲染了一块非 HOC 槽', renderedCount > 0, 'n=' + renderedCount)

// ── 深渲染：真正执行组件函数体（2026-12-15 补）──────────────────────────
//
// ## 为什么这条必须存在
//
// 上面的「首屏渲染不抛」是**空测**：`createElement` 只造一个
// `{$$el:true, type, props}` 对象就返回，渲染器 `(props) => h(PanelBoundary, ...)`
// 也只是在建树 —— **组件函数体一次都没跑过**。而 TDZ
// （`Cannot access 'shown' before initialization`）恰恰发生在函数体里：
// `useCallback(..., [shown])` 的依赖数组是**每次调用组件时立即求值**的实参。
//
// 证据：2026-12-15 把 `selectShown` 的依赖数组改成引用更晚声明的 `grouped`，
// 复现的就是线上那次整块白屏的形态；本文件当时仍报 PASS 31 / FAIL 0 ——
// 判据对被测缺陷**零检出**。所以补这一层：递归求值元素树，函数组件直接调用，
// 类组件实例化后跑 `render()`。
//
// 边界：不是 React 实现，不模拟调度/差分/context。只要函数体能被求值一次，
// TDZ、未定义变量、首屏读取 `undefined.xxx` 这些**同步**错误就能被抓到。
{
  const MAX_DEPTH = 40
  const seen = new Set()

  /** 递归求值一棵元素树；任何组件抛错都往外抛。 */
  const deepRender = (node, depth = 0) => {
    if (depth > MAX_DEPTH) return 0
    if (node === null || node === undefined || typeof node === 'boolean') return 0
    if (typeof node === 'string' || typeof node === 'number') return 0
    if (Array.isArray(node)) {
      let n = 0
      for (const c of node) n += deepRender(c, depth + 1)
      return n
    }
    if (!node || node.$$el !== true) return 0

    const { type, props } = node
    let n = 0
    // Fragment / 原生标签：只往下走
    if (typeof type === 'string' || type === React.Fragment) {
      return deepRender(props?.children, depth + 1)
    }
    // 函数组件：直接调用 —— 这一步才是真正的「渲染」
    if (typeof type === 'function') {
      // 类组件有 prototype.render；函数组件没有
      const isClass = type.prototype && typeof type.prototype.render === 'function'
      if (isClass) {
        const inst = new type(props || {})
        // 给类组件补上 React.Component 的 setState 语义已在桩里
        const out = inst.render()
        n += 1
        // 错误边界会把 children 原样返回；正常组件返回自己的树
        return n + deepRender(out, depth + 1)
      }
      const out = type(props || {})
      n += 1
      return n + deepRender(out, depth + 1)
    }
    return 0
  }

  // 逐个非 HOC 槽做深渲染。HOC 槽（sidebar.session.action）拿到的是宿主
  // children，空 props 渲染不是它的用法，已由上面单独验证。
  let deepCount = 0
  for (const p of panelRenderers) {
    if (p.cfg.name === 'sidebar.session.action') continue
    const key = p.cfg.name + '/' + (p.cfg.id || p.cfg.key || '')
    if (seen.has(key)) continue
    seen.add(key)
    let err = null
    let n = 0
    try {
      const tree = p.renderer({})
      n = deepRender(tree)
    } catch (error) { err = error }
    // 只对**真正含组件**的槽断言：纯静态槽（只返回 h('div',...)）深渲染 0 个组件
    // 也算正常，但只要有组件就必须不抛。
    check(`client: 槽 ${p.cfg.name} 深渲染不抛（组件体真的被执行）`,
      err === null, String(err && err.stack))
    deepCount += n
  }
  // 这条是防空转闸：如果深渲染一个组件都没执行，上面那些「不抛」就没有意义，
  // 等于又退回到只造元素的空测。
  check('client: 深渲染真的执行了组件函数体', deepCount > 0, 'components=' + deepCount)
}

// ── 汇总 ─────────────────────────────────────────────────────────────────
console.log('\n' + '='.repeat(62))
console.log(`PASS ${PASS.length}   FAIL ${FAIL.length}`)
if (FAIL.length) {
  console.log('\n失败项:')
  for (const [n, d] of FAIL) console.log('  - ' + n + '  ' + d)
}
console.log('='.repeat(62))
// 用 exitCode 而不是 process.exit()：本文件里有未释放的句柄（renderers 里的
// 对象、`new Function` 产生的上下文），Windows 上 process.exit() 会在句柄
// 回收中途掐断进程，libuv 报
//   Assertion failed: !(handle->flags & UV_HANDLE_CLOSING), src\win\async.c:94
// 于是判据全绿、退出码却是 1（gate_auto_update_ui.mjs 就踩过这个）。
process.exitCode = FAIL.length ? 1 : 0
