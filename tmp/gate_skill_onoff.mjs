/**
 * skill 的「关闭 / 启用 / 卸载」判据 —— 2026-12-12。
 *
 * 为什么单独成模块：`gate_auto_update.mjs` 已近 2000 行，用 PowerShell 往里插
 * 中文段落两次都失败（`String.Replace` 选中了 `Char` 重载，报
 * `MethodException: String must be exactly one character long`）。拆成模块后
 * 主文件只需一行 import，判据本身用 write 工具落盘，不经过 shell 转义。
 *
 * 判据的来源全部是**宿主源码**（`app.asar` 里的 TypeScript 源），不是猜测：
 *   · `@deepseek-ai/dsh-skill-filesystem` 的 `discoverRoot` 对目录条目把 locator
 *     写死成 `join(entry.path, 'SKILL.md')`；skill 的**名字取自 frontmatter**
 *     的 `name:`，与目录叫什么无关。
 *   · 同包的 `parseInvocationPolicy()` 只认 `disable-model-invocation` 与
 *     `user-invocable`，另外三个旧键（`modelInvocable` / `disableModelInvocation`
 *     / `userInvocable`）会被 `rejectLegacyInvocationKey()` 直接抛错，
 *     整条 skill 被静默丢弃。
 *   · `@deepseek-ai/dsh-tool-skill` 生成模型可见目录时跑
 *     `snapshot.skills.filter(isModelInvocable)`。
 *
 * 由此推出两个必须被证明的结论，其中②是原实现的核心 bug：
 *   ① 写 `disable-model-invocation: true` 后宿主解析结果变成 disabled；
 *   ② **把目录改名不会让 skill 消失**（旧 `remove` 的做法），
 *      而**把 SKILL.md 改名会**（新做法）—— 用真文件系统验证。
 *
 * @param {(name: string, cond: boolean, detail?: string) => void} ok
 *   主门禁的断言器：它自己累加 pass 并把失败推进 fails，本模块不重复计数。
 *   不接收 `_REPO`：主文件里那个常量是块作用域内的局部变量，从这里看不见，
 *   传进来会 `ReferenceError`（已实测）。仓库根由本模块按 `import.meta.url`
 *   自己算 —— 模块就在 `<repo>/tmp/` 下，两层 `dirname` 即根。
 */
export async function runSkillOnOffChecks(ok) {
  const {
    mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, existsSync, renameSync, rmSync,
  } = await import('node:fs')
  const { tmpdir } = await import('node:os')
  const { join, dirname } = await import('node:path')
  const { fileURLToPath } = await import('node:url')
  // 模块就在 `<repo>/tmp/` 下：两层 dirname 即仓库根。
  const REPO = dirname(dirname(fileURLToPath(import.meta.url)))
  const sf = await import('../plugins/dsh-auto-update/lib/skillfront.js')
  const { createActions } = await import('../plugins/dsh-auto-update/lib/actions.js')

  // index 4 是「可选的额外 frontmatter 行」；空串时整行消失，
  // 于是 MD() 是一份干净的、只有 name/description/version 的 SKILL.md。
  const MD = (extra = '') => [
    '---',
    'name: gate-skill-onoff',
    'description: 门禁用例',
    'version: 1.0.0',
    extra,
    '---',
    '',
    '# 正文',
    'keep me',
    '',
  ].filter((x, i) => i !== 4 || Boolean(extra)).join('\n')

  // ── ① 纯函数三态 ────────────────────────────────────────────────
  ok('skillonoff: 没有该键 = enabled', sf.skillInvocationState(MD()).state === 'enabled')
  const off = sf.setSkillDisabled(MD(), true)
  ok('skillonoff: 写入后 changed=true', off.ok === true && off.changed === true)
  ok('skillonoff: 写入后解析为 disabled', sf.skillInvocationState(off.text).state === 'disabled')
  ok('skillonoff: 写入只加一行 disable-model-invocation: true',
    off.text.includes('disable-model-invocation: true'))
  const back = sf.setSkillDisabled(off.text, false)
  ok('skillonoff: 启用是**删掉**键而不是写 false', !/disable-model-invocation/.test(back.text))
  ok('skillonoff: 停用→启用 往返回到原文（逐字）', back.text === MD(), JSON.stringify(back.text))
  ok('skillonoff: 启用时本来就没键 → changed=false（不写盘）',
    sf.setSkillDisabled(MD(), false).changed === false)
  ok('skillonoff: 停用两次 → 第二次 changed=false（幂等）',
    sf.setSkillDisabled(off.text, true).changed === false)
  ok('skillonoff: 正文原样保留', off.text.includes('# 正文') && off.text.includes('keep me'))
  // CRLF 必须保留：SKILL.md 在 Windows 上手工编辑过就是 CRLF，
  // 一律改写成 LF 会让每次开关都在 git 里显示「整个文件都改了」。
  const crlfSrc = MD().split('\n').join('\r\n')
  const crlfOff = sf.setSkillDisabled(crlfSrc, true)
  ok('skillonoff: CRLF 文件写出后仍是 CRLF',
    /\r\n/.test(crlfOff.text) && !/[^\r]\n/.test(crlfOff.text), JSON.stringify(crlfOff.text))

  // ── ② 拒绝路径：都得 ok:false 且原因可读（不是 [object Object]）──
  const noFm = sf.setSkillDisabled('# 没有 frontmatter', true)
  ok('skillonoff: 无 frontmatter → 拒绝改写',
    noFm.ok === false && /frontmatter/.test(String(noFm.error)), JSON.stringify(noFm))
  ok('skillonoff: 无 frontmatter 的 state 是 no-frontmatter',
    sf.skillInvocationState('# 没有 frontmatter').state === 'no-frontmatter')
  const legacy = ['---', 'name: x', 'description: y', 'modelInvocable: false', '---', 'b'].join('\n')
  const lg = sf.skillInvocationState(legacy)
  ok('skillonoff: 旧键 modelInvocable 判 invalid（宿主会整条丢弃）', lg.state === 'invalid')
  ok('skillonoff: invalid 把旧键名列出来',
    Array.isArray(lg.legacy) && lg.legacy.includes('modelInvocable'))
  const badBool = ['---', 'name: x', 'description: y', 'disable-model-invocation: maybe', '---', 'b'].join('\n')
  ok('skillonoff: 非布尔值判 invalid（宿主 frontmatterBoolean 会抛）',
    sf.skillInvocationState(badBool).state === 'invalid')
  const yesVal = ['---', 'name: x', 'description: y', 'disable-model-invocation: YES', '---', 'b'].join('\n')
  ok('skillonoff: 字符串 YES 按宿主规则算 true',
    sf.skillInvocationState(yesVal).state === 'disabled')
  const nested = ['---', 'name: x', 'description: y', 'metadata:', '  disable-model-invocation: true', '---', 'b'].join('\n')
  ok('skillonoff: 缩进的同名字段**不算**开关（宿主只看顶层）',
    sf.skillInvocationState(nested).state === 'enabled')

  // ── ③ 真文件系统：目录改名无效 / SKILL.md 改名有效 ───────────────
  const ROOT = mkdtempSync(join(tmpdir(), 'au-skillroot-'))
  const mk = (dirName, skillName) => {
    const d = join(ROOT, dirName)
    mkdirSync(d, { recursive: true })
    writeFileSync(
      join(d, 'SKILL.md'),
      ['---', `name: ${skillName}`, 'description: desc', '---', '# b'].join('\n'),
      'utf8',
    )
    return d
  }
  // skillRoots 是注入点：`findSkillDir()` 只查这一批根。判据因此跑在临时目录里，
  // 绝不碰用户真实的 ~/.dsh/skills。
  const actsFor = () => createActions({
    cfg: {},
    doAudit: async () => ({
      at: 'x', total: 0, tally: {}, rows: [], deferredByBudget: [],
      sourceLookupsThisRun: 0, sourceLookupBudget: 0,
    }),
    doApply: async () => ({ applied: [], manual: [], restartRequired: false }),
    summarise: (r) => ({ total: r.total }),
    loadLastAudit: () => null,
    pluginManagerOf: () => null,
    skillRoots: () => [ROOT],
    ctx: null,
  })

  const d1 = mk('skill-a', 'skill-a')
  const a1 = actsFor()

  // 原实现的 bug：改目录名之后 SKILL.md 仍在 `<新名>/SKILL.md`，
  // 宿主依然扫得到。所以「改名归档」根本不能让 skill 消失。
  const renamed = join(ROOT, 'skill-a.removed-X')
  renameSync(d1, renamed)
  ok('skillonoff: 【回归】把目录改名**不能**让 skill 消失（SKILL.md 仍在，宿主照扫）',
    existsSync(join(renamed, 'SKILL.md')))
  renameSync(renamed, d1)
  ok('skillonoff: 改名回滚后目录复原（证明上一条不是路径写错）',
    existsSync(join(d1, 'SKILL.md')))

  // 新实现：归档 SKILL.md 本身
  const r1 = await a1.remove({ name: 'skill-a', kind: 'skill' })
  ok('skillonoff: remove(skill) 后 ok=true', r1.ok === true, JSON.stringify(r1).slice(0, 300))
  ok('skillonoff: remove(skill) 改的是 SKILL.md，不是目录',
    r1.via === 'archive-skill-md' && existsSync(d1) && !existsSync(join(d1, 'SKILL.md')),
    JSON.stringify(r1).slice(0, 300))
  ok('skillonoff: remove(skill) 留下了可恢复的归档文件',
    readdirSync(d1).some((f) => /^SKILL\.md\.removed-/.test(f)),
    JSON.stringify(readdirSync(d1)))

  // ── ④ Host 侧 toggle 的 skill 分支：真写盘 + 回读验证 ────────────
  // 目录名必须等于 skill 名：`findSkillDir()` 先按 `join(root, name)` 命中，
  // 只有 `<name>__*` 形态才去读 sidecar。判据里不引入 sidecar，保持最小。
  const d2 = mk('skill-b', 'skill-b')
  const a2 = actsFor()
  const t1 = await a2.toggle({ name: 'skill-b', kind: 'skill', enabled: false })
  ok('skillonoff: toggle 关闭 skill → ok=true', t1.ok === true, JSON.stringify(t1).slice(0, 300))
  ok('skillonoff: toggle 关闭后文件里真的有那个键',
    readFileSync(join(d2, 'SKILL.md'), 'utf8').includes('disable-model-invocation: true'))
  ok('skillonoff: toggle 返回的 state 是 disabled', t1.state === 'disabled')
  ok('skillonoff: toggle 后 enabled=false（语义一致）', t1.enabled === false)
  const t2 = await a2.toggle({ name: 'skill-b', kind: 'skill', enabled: true })
  ok('skillonoff: toggle 启用 skill → ok=true', t2.ok === true, JSON.stringify(t2).slice(0, 300))
  ok('skillonoff: toggle 启用后键被删掉（回到原状）',
    !/disable-model-invocation/.test(readFileSync(join(d2, 'SKILL.md'), 'utf8')))
  ok('skillonoff: toggle 启用后 state 是 enabled', t2.state === 'enabled')

  // ── ⑤ 找不到 / 坏 frontmatter：必须 ok:false 且原因可读 ──────────
  const t3 = await a2.toggle({ name: 'no-such-skill-zzz', kind: 'skill', enabled: false })
  ok('skillonoff: 找不到 skill 目录 → ok:false 且说明是哪个名字',
    t3.ok === false && String(t3.error).includes('no-such-skill-zzz'), JSON.stringify(t3))
  const d3 = join(ROOT, 'skill-c')
  mkdirSync(d3, { recursive: true })
  writeFileSync(
    join(d3, 'SKILL.md'),
    ['---', 'name: skill-c', 'description: d', 'modelInvocable: true', '---', 'b'].join('\n'),
    'utf8',
  )
  const t4 = await a2.toggle({ name: 'skill-c', kind: 'skill', enabled: true })
  ok('skillonoff: invalid 行点「启用」→ ok:false 并指出去改文件（不假装成功）',
    t4.ok === false
      && /modelInvocable/.test(String(t4.error ?? ''))
      && /手/.test(String(t4.hint ?? '')),
    JSON.stringify(t4).slice(0, 300))

  // ── ⑤b 容器目录不是 skill（2026-12-12 真机发现的缺陷）──────────────
  //
  // `~/.claude/skills/` 下真实存在 `.system` / `custom` / `market` 这种
  // **把别的 skill 装在里面、自己却没有 SKILL.md** 的目录。宿主的
  // `discoverRoot` 对目录条目写死 `locator = join(dir,'SKILL.md')`，
  // 文件不存在就不注册；而 `collectSkills` 以前读不到 SKILL.md 就当空内容
  // 继续推一行，于是面板多出 3 条宿主根本不认的记录，对着它点「关闭/卸载」
  // 必然失败。判据要盯住：容器目录必须**不出现**在清单里。
  {
    const { collectSkills } = await import('../plugins/dsh-auto-update/lib/inventory.js')
    const CROOT = mkdtempSync(join(tmpdir(), 'au-container-'))
    // 容器：自己没有 SKILL.md，里面装两个真 skill
    const box = join(CROOT, '.system')
    mkdirSync(join(box, 'inner-a'), { recursive: true })
    mkdirSync(join(box, 'inner-b'), { recursive: true })
    writeFileSync(join(box, 'inner-a', 'SKILL.md'), '---\nname: inner-a\ndescription: d\n---\nb', 'utf8')
    writeFileSync(join(box, 'inner-b', 'SKILL.md'), '---\nname: inner-b\ndescription: d\n---\nb', 'utf8')
    // 空目录：连子目录都没有
    mkdirSync(join(CROOT, 'empty-dir'), { recursive: true })
    // 真 skill：与容器并列
    mkdirSync(join(CROOT, 'real-one'), { recursive: true })
    writeFileSync(join(CROOT, 'real-one', 'SKILL.md'), '---\nname: real-one\ndescription: d\n---\nb', 'utf8')

    const rows = collectSkills([CROOT])
    const names = rows.map((r) => r.name)
    ok('skillonoff: 容器目录（无 SKILL.md）不进清单',
      !names.includes('.system'), JSON.stringify(names))
    ok('skillonoff: 空目录不进清单', !names.includes('empty-dir'), JSON.stringify(names))
    ok('skillonoff: 真 skill 照常进清单', names.includes('real-one'), JSON.stringify(names))
    // 容器里的子 skill 也不该被当成顶层 skill（宿主只扫一层，保持一致）
    ok('skillonoff: 容器里的子 skill 不冒充顶层 skill（扫描层数与宿主一致）',
      !names.includes('inner-a') && !names.includes('inner-b'), JSON.stringify(names))
    ok('skillonoff: 清单里没有 no-frontmatter 行（有 SKILL.md 才收）',
      rows.every((r) => r.invocationState.state !== 'no-frontmatter'),
      JSON.stringify(rows.map((r) => [r.name, r.invocationState.state])))
    rmSync(CROOT, { recursive: true, force: true })
  }

  // ── ⑥ 面板与 Host 的契约：静态判据 ─────────────────────────────
  // client.js 在浏览器里跑（没有模块系统，不能 import 本仓库其它文件），
  // 面板侧的接线只能读源码比对；Host 侧行为已由 ③④⑤ 用真文件验证。
  const plugDir = join(REPO, 'plugins/dsh-auto-update')
  const cliSrc = readFileSync(join(plugDir, 'client.js'), 'utf8')
  const actSrc = readFileSync(join(plugDir, 'lib/actions.js'), 'utf8')
  const invSrc = readFileSync(join(plugDir, 'lib/inventory.js'), 'utf8')
  ok('skillonoff: 面板的 canToggle 认 skill',
    /row\.kind === 'skill'\s*\?\s*Boolean\(row\.dir\)/.test(cliSrc))
  ok('skillonoff: 面板读 invocationState 区分「关掉」与「坏掉」',
    /\.invocationState\?*\.state === 'invalid'/.test(cliSrc))
  ok('skillonoff: Host 的 toggle 有 skill 分支', /kind === 'skill'/.test(actSrc))
  ok('skillonoff: Host 写完回读验证（不是凭写成功就报 ok）',
    /wantState/.test(actSrc) && /回读/.test(actSrc))
  ok('skillonoff: 清单读取 skill 的开关状态', /skillInvocationState\(/.test(invSrc))
  ok('skillonoff: 清单把 state 投影到 enabled（按钮据此开关）',
    /enabled:\s*invocationState\.state !== 'disabled'/.test(invSrc))
  // 旧实现的写法必须彻底消失，否则「改名归档」这个错会回来。
  // 判据锚在 `.removed-` 与 `renameSync(dir` 的组合上：新实现 rename 的是
  // `SKILL.md` 文件，目标是 `join(dir, \`SKILL.md.removed-${stamp}\`)`。
  ok('skillonoff: 旧实现「rename 整个目录」已不存在',
    !/renameSync\(dir,\s*`\$\{dir\}\.removed-/.test(actSrc))

  rmSync(ROOT, { recursive: true, force: true })
}
