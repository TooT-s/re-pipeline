/**
 * 自动更新开关的读写面。
 *
 * ── 为什么是独立模块，而不是 apply() 里的闭包 ───────────────────────────
 *
 * 这两件事最初是 `index.js` 里 apply() 的局部函数。它们**读起来**没问题，但
 * 门禁没法验证：闭包不可从外部构造，`_internal` 也导不出去，于是所有判据都退化成
 * 「源码里有没有这句话」。2026-12-16 的变异自检证明了这种判据是假的 ——
 *
 *   把 `if (patch.autoApply === true && !(…))` 改成 `if (false)`，
 *   门禁依然 PASS 382 / FAIL 0 —— 因为那句错误文案还留在源码里。
 *
 * 按 AGENTS.md §0.4 第 1 条：**对照造不出来时，改代码让它可以被造出来。**
 * 所以把逻辑搬到这里，只依赖一个 ctx 形状的对象（`get` / `fiber`），
 * 门禁就能用一个假 ctx 驱动它 —— 包括「edit() 成功但 configuration() 仍返回旧值」
 * 这种真机上确实会发生的情形（home patch 覆盖、命令行 --config 覆盖）。
 *
 * 依赖面刻意收成 4 个字段，全部是只读或可注入的：
 *   · get(name)     → 拿宿主服务（只用 'configEditor'）
 *   · fiber.entry   → 定位本插件那一行
 *   · snapshot      → 没有 configEditor 时的退路（apply() 时刻的 cfg）
 *   · defaults      → 默认值兜底，只在「整行都没找到」时参与合并
 */

/**
 * 只暴露「要不要自动更新」这一个决策面的键。
 *
 * 其余键（sourceLookupBudgetPerRun / concurrency / cacheTtlMinutes）是性能调参，
 * 放进 UI 只会让人不知道该动哪个。这份白名单同时是 `/set-config` 的写入闸：
 * 不在表里的键一律拒绝，而不是静默丢弃 ——「你写的我没存」是最坏的一种成功。
 */
export const CONFIG_KEYS = [
  'enabled',
  'autoApply',
  'noteOnly',
  'intervalMinutes',
  'autoApplyMax',
  'autoApplyKinds',
  'allowSkillOverwrite',
]

/** 只回传 UI 需要的键，避免把整份 cfg 抖到网络与前端。 */
export const pickCfg = (o) => {
  const out = {}
  for (const k of CONFIG_KEYS) if (o && k in o) out[k] = o[k]
  return out
}

/**
 * 在 configuration() 的行表里定位本插件那一行。
 *
 * 先按 entry 身份匹配；匹配不到再按 `options.id` + `options.name` 匹配。
 * 后者不是锦上添花：写完配置后 HMR 会重建本插件的 fiber，`ctx.fiber.entry`
 * 立刻变成已释放的旧对象，而 configuration() 返回的是**新** loader 状态 ——
 * 只按身份匹配的话，读回会退化成「一行都没找到 → 全默认值」，于是面板在
 * 用户刚打开开关之后显示「关闭」。这正是要避免的那类假结论。
 */
export const findConfigRow = (rows, entry) => {
  if (!Array.isArray(rows) || !entry) return null
  const byIdentity = rows.find((r) => r.entry === entry)
  if (byIdentity) return byIdentity
  const id = entry.options?.id
  const name = entry.options?.name
  if (!id) return null
  return rows.find((r) => r.entry?.options?.id === id && (!name || r.entry?.options?.name === name)) ?? null
}

const editorOf = (c) => {
  try {
    return typeof c?.get === 'function' ? c.get('configEditor') : null
  } catch {
    // 服务没注册时 get() 可能抛（不是返回 undefined）。这里当成「没有」，
    // 由调用方决定是退回快照还是报错 —— 让一个探测性 get 把整个面板打崩没道理。
    return null
  }
}

/**
 * 读「此刻真正生效的」自动更新配置。
 *
 * 数据源是宿主 configEditor 的 configuration()：它把 profile 各层 patch（含
 * bundle 自带的 cordis.patch.yml 那层）与磁盘上的 profile 行合起来算，也就是
 * **宿主装配本插件时用的那个值**。不要读调用方传进来的 snapshot —— 那是
 * apply() 时刻的快照；用户按下开关后 HMR 会重建 fiber，快照里的值当场过期。
 *
 * 返回里的 `source` 是一等公民，不是调试字段：`'snapshot'` 表示「我只能告诉你
 * 启动时的值」，面板据此显示「只读」，而不是把过期值当现状展示。
 */
export const readAutoUpdateConfig = async (c) => {
  const editor = editorOf(c)
  const entry = c?.fiber?.entry ?? null
  const entryId = entry?.options?.id ?? null
  if (!editor || typeof editor.configuration !== 'function' || !entry) {
    // 没有 config-editor 的 profile（纯 CLI / 精简体）：退回快照值，并**说明
    // 来源**，免得面板把「只能看、改不了」显示成「可以改」。
    return {
      source: 'snapshot',
      entryId,
      config: pickCfg(c?.snapshot),
      reason: editor ? '定位不到本插件的 config entry' : 'configEditor 未挂载',
    }
  }
  try {
    const row = findConfigRow(editor.configuration(), entry)
    const inherited = row?.inherited ?? {}
    const override = row?.override ?? {}
    return {
      source: 'configEditor',
      entryId,
      // 顺序有意义：默认值兜底 → 各层继承 → 磁盘上的显式覆盖
      config: pickCfg({ ...(c?.defaults ?? {}), ...inherited, ...override }),
      override: pickCfg(override),
    }
  } catch (e) {
    return {
      source: 'snapshot',
      entryId,
      config: pickCfg(c?.snapshot),
      reason: `configuration() 失败：${e?.message ?? e}`,
    }
  }
}

/**
 * 写自动更新配置，返回**读回后**的值而不是「你让我写的值」。
 *
 * 两者是不同的东西：edit() 会校验整份候选、成功后走 HMR 重建 fiber，也可能
 * 因为 home patch / 命令行覆盖而**写完仍不生效**。后者不是异常，是正常返回 ——
 * 所以必须读回复验，并且**把「写了但没生效」报成 ok:false**。若只回 `{ok:true}`，
 * 用户会看到开关已开、行为不变，然后合理地认为整个功能是假的。
 */
export const writeAutoUpdateConfig = async (c, patch) => {
  const editor = editorOf(c)
  const entry = c?.fiber?.entry ?? null
  if (!editor || typeof editor.edit !== 'function') {
    return { ok: false, error: '这个 profile 没有挂载 config-editor，改不了配置（只能在 cordis.patch.yml 里手工改）' }
  }
  if (!entry) return { ok: false, error: '定位不到本插件的 config entry，改配置会写错行，已放弃' }

  // ── noteOnly 是遗留下来的第二个开关 ──────────────────────────────────
  //
  // 定时任务的闸是 `autoApply && !noteOnly`：两个都满足才会动手。
  // `DEFAULT_CONFIG` 里 `autoApply: false` / `noteOnly: true` —— 两个默认值都
  // 在关。本插件自带的 `cordis.patch.yml` 目前把 noteOnly 写成 false，所以
  // **实际生效的唯一闸就是 autoApply**；这一点要说清楚，别把两个原因记成一个。
  //
  // 但 bundle patch 不是永久事实：插件升级或用户改包都可能把它改回 true，那时
  // 单写 autoApply 就会出现「开关已开、一行不升」。所以当用户只要求开 autoApply
  // 时，**只在当前实际继承值真是 true 的情况下**才顺手把它解掉，并回报
  // `derived`，让面板能说「这是推导的，不是你设的」。
  //
  // 不能无条件写 noteOnly:false —— 那会把用户从未选择过的键钉死在 profile 里。
  // 判断必须放在 edit 回调内：那里的 `inherited` 才是编辑时刻的权威值。
  const derived = {}
  let wrote = null
  try {
    await editor.edit(entry, (current = {}, inherited = {}) => {
      const here = { ...current }
      if (patch.autoApply === true && !('noteOnly' in patch)) {
        const effectiveNoteOnly = 'noteOnly' in here ? here.noteOnly : inherited.noteOnly
        if (effectiveNoteOnly === true) {
          derived.noteOnly = false
          here.noteOnly = false
        }
      }
      const finalPatch = { ...patch, ...derived }
      const merged = { ...here, ...finalPatch }
      // 最小化落盘：只写「用户显式改了」或「已与继承值不同」的键。照抄整份
      // effective 会把所有默认值一起钉死在 profile 里 —— 以后插件升级改了默认值，
      // 用户机上不生效，而那不是用户做过的选择。
      const next = {}
      for (const [k, v] of Object.entries(merged)) {
        if (k in finalPatch) { next[k] = v; continue }
        if (!(k in inherited) || JSON.stringify(v) !== JSON.stringify(inherited[k])) next[k] = v
      }
      wrote = next
      return next
    })
    if (Object.keys(derived).length) {
      // 留痕：这是推导出来的动作，不是用户意志。
      c?.log?.info?.('auto-update: 开启自动升级时顺手关掉了 noteOnly（它当时是 true，会单独拦住自动升级）')
    }
  } catch (e) {
    // editor 自己负责事务与回滚（失败时它会把 patch 文件恢复原样并重新 reconcile
    // 上一批 patches）。这里再回滚一次只会制造第二个写入者。
    return { ok: false, error: String(e?.message ?? e), patch }
  }

  // 读回：source 若不是 configEditor，面板应显示「已写入，但读取源降级」，
  // 而不是把它当成写入失败。
  const after = await readAutoUpdateConfig(c)
  // `ok` 必须显式写成 true，**不能靠「没写 ok 就等于成功」**。
  // 调用方 `lib/bridge.js` 的 set-config 用的是白名单式判断：
  //   return r && r.ok === true ? { ok: true, ...r } : { ok: false, ...r }
  // 于是「成功但没写 ok」会被整条判成失败 —— 面板会把一次成功的开关动作
  // 显示成红字并立刻 refreshCfg() 回滚视觉状态。2026-12-16 的离线装配探针
  // （tmp/probe_apply_wiring.mjs）在这里抓到它：读回值明明 autoApply:true，ok 却是 false。
  const out = { ok: true, ...after, wrote, patch }
  if (Object.keys(derived).length) {
    out.derived = derived
    out.derivedReason = 'autoApply 的闸是 autoApply && !noteOnly，而 noteOnly 当时实际是 true；只写 autoApply 一行都不会升'
  }
  // 写了但没生效 —— 必须当场说出来，不能等用户下次来看「怎么没反应」。
  if (patch.autoApply === true && !(out.config?.autoApply && !out.config?.noteOnly)) {
    out.ok = false
    out.error = `配置已写入，但读回后自动升级仍是关的（autoApply=${out.config?.autoApply}, noteOnly=${out.config?.noteOnly}, source=${out.source}）`
  }
  return out
}

/**
 * 把 `/set-config` 的请求体校验成一份可落盘的 patch。
 *
 * 每条拒绝都必须带**键名或取值**：`{ok:false, error:'参数不合法'}` 会让面板只能
 * 显示一个红叉，用户不知道改哪个。返回 `{ok:true, patch}` 或 `{ok:false, error}`。
 */
export const validateConfigPatch = (body) => {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, error: '需要一个对象，例如 {"autoApply": true}' }
  }
  const keys = Object.keys(body)
  if (!keys.length) return { ok: false, error: '没有任何要改的键（空请求不当作成功）' }
  const unknown = keys.filter((k) => !CONFIG_KEYS.includes(k))
  if (unknown.length) {
    return { ok: false, error: `不认识的配置键：${unknown.join(', ')}（可用：${CONFIG_KEYS.join(', ')}）` }
  }

  const patch = {}
  for (const k of keys) {
    const v = body[k]
    if (k === 'enabled' || k === 'noteOnly' || k === 'allowSkillOverwrite') {
      // 严格 true：`autoApply: "false"` 这种字符串是真值陷阱，用户以为关了实际开着。
      patch[k] = v === true
      continue
    }
    if (k === 'autoApply') {
      patch[k] = v === true
      continue
    }
    if (k === 'intervalMinutes') {
      const n = Number(v)
      // `-1` 让 setTimeout 变成立即连发，`NaN` 塌成 0 —— 两者都会把 6 小时的
      // 审计变成忙循环，所以下限是 0（0 = 关闭定时检查），负数一律拒绝。
      if (!Number.isFinite(n) || n < 0) return { ok: false, error: `intervalMinutes 必须是 >= 0 的有限数字，收到 ${JSON.stringify(v)}` }
      patch[k] = n
      continue
    }
    if (k === 'autoApplyMax') {
      const n = Number(v)
      // 每轮自动升几条。0 会让「已启用」永远不升级 —— 那不是配置，是哑弹。
      if (!Number.isInteger(n) || n < 1) return { ok: false, error: `autoApplyMax 必须是 >= 1 的整数，收到 ${JSON.stringify(v)}` }
      patch[k] = n
      continue
    }
    if (k === 'autoApplyKinds') {
      if (!Array.isArray(v)) return { ok: false, error: `autoApplyKinds 必须是数组，收到 ${JSON.stringify(v)}` }
      const bad = v.filter((x) => !AUTO_APPLY_KINDS.includes(x))
      // 类别名打错会「开关开着但永不匹配」，面板上却显示已启用 —— 必须当场拒绝。
      if (bad.length) return { ok: false, error: `不认识的类别：${bad.join(', ')}（可用：${AUTO_APPLY_KINDS.join(', ')}）` }
      patch[k] = [...new Set(v)]
      continue
    }
  }
  return { ok: true, patch }
}

/** 可自动升级的类别闭集合。与 `remedy.auto` 的取值一一对应。 */
export const AUTO_APPLY_KINDS = ['skill', 'mcp', 'plugin']
