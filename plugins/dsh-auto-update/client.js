/**
 * 右侧栏「MCP 与 Skill 更新」面板 —— 浏览器半区。
 *
 * 这段代码不是被 import 的，而是被 DSH 的客户端模块加载器当成脚本文本取走、
 * 在页面里执行。约定：调 `window.__ModuleLoader__.load({ id, factory })`，
 * **id 必须等于包名**（`@local/dsh-auto-update`），factory(require) 用
 * `require('react')` 拿 React（宿主模块表提供，不要自己装）。
 *
 * ## 数据从哪来
 *
 * 全部走 HTTP bridge（`/api/dsh-auto-update/<action>`），不用 Typert Remote：
 * 本插件的操作（审计、按名字升级、识别 skill 来源）不属于任何宿主 Remote
 * 命名空间，自建 Remote 要手工施加内部装饰器标记，宿主一升级就废。
 * `dsh-free-search` 已证明 bridge 这条路对写操作是可行的。
 *
 * ## 为什么面板要「先给状态、再要明细」
 *
 * 本机 338 条审计结果，全量 JSON 约 400KB。面板一打开就拉全量会明显卡顿，
 * 所以先 `/status`（只读盘上快照，几乎零成本）显示「上次什么时候查的、
 * 有几条更新」，人点「立即检查」或展开时才 `/audit`。
 *
 * ## 样式约束（官方 practices.md）
 *
 * 只用宿主的 `--dsw-alias-*` / `--dsw-radius-*` token，不写死颜色，明暗主题
 * 自动跟随；不 require 任何 `@deepseek-ai/*` 客户端包（那会让组件在某些版本
 * 抛错并清空整个槽位）；不写槽位之外的 DOM。
 */

window.__ModuleLoader__.load({
  id: '@local/dsh-auto-update',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const { useState, useEffect, useRef, useCallback, useMemo } = React

    const TAB_KIND = 'autoUpdatePanel'
    const TAB_ID = 'dsh-auto-update/panel'
    /**
     * 左栏（`sidebar.panellist`）与中栏页面（`main`）共用的 id。
     *
     * 宿主用同一个字符串把两者绑在一起：`sidebar.panellist` 是 root 作用域的
     * LIST，每个 `id` 渲染成一个图标行；`main` 是 KEYED 槽，选中后按同一个 key
     * 渲染。两边不一致时点图标什么都不会发生（且不报错）—— 参考
     * dsh-overall-mcp/client/client.js 的同类注册。
     */
    const PANEL_ID = 'auto-update'

    /**
     * bridge 路径。必须与 lib/bridge.js 的 `BRIDGE_PATH` 逐字一致。
     * 这里重复一份常量是没办法的事：client.js 被当脚本文本执行，没有模块
     * 解析，拿不到 Host 侧的导出。改动时两处一起改。
     *
     * **必须带前导斜杠**：宿主把 `path` 与 `url.pathname`（恒以 `/` 开头）
     * 逐字比较，少了斜杠这条路由永远不会命中。
     */
    const BRIDGE_PATH = '/api/dsh-auto-update'

    /**
     * 「正文有没有变」的门限，必须与 lib/update.js 的 `CONTENT_SAME_MIN` 逐字一致。
     *
     * client.js 被当脚本文本执行（没有模块解析），拿不到 Host 侧导出，只能重复一份。
     *
     * **与 0.55 不是一回事**：`CONTENT_MATCH_MIN = 0.55`（lib/skill-source.js:73）
     * 判的是「这是不是同一个 skill」；本常量判「同一份 skill 的正文变了没有」。
     * 0.55~0.98 是真正的灰区：可能是上游更新，也可能是本地手改 ——
     * 还可能是**同名但完全不同的另一个技能**，所以钉上游之前必须问一句。
     */
    const CONTENT_SAME_MIN = 0.98

    /**
     * 每个 bridge 动作的客户端超时（毫秒）。
     *
     * 为什么**不能**用一个统一值：这几个端点的耗时相差两个数量级。
     * `find-source` 受服务端 `ROW_TIMEOUT_MS`（90s）约束；而 `audit` 是全量审计，
     * 服务端单例作业实测 **254 秒**（`lib/audit-job.js` 头注释的原话）。
     * 第一版我给所有动作套了同一个 120s，那会把本来正常的审计当场掐断 ——
     * 修一个超时，制造另一个超时，正是本节要避免的形态。
     *
     * 取值规则：**必须严格长于该动作在服务端的最坏耗时**，留出的余量是为了让
     * 服务端的错误（而不是浏览器的 abort）成为用户看到的那个原因。
     *
     * `find-source`：服务端 90s 预算 + 30s 余量 = 120s。
     *   事故（2026-12-16）：该按钮路径既没有服务端 deadline、也没有客户端超时，
     *   `POST /find-source {name:'baseline-audit'}` 实测 >240s 不返回，面板无限转圈。
     * `audit`：实测 254s，取 600s（约 2.4 倍）。作业单例还会让并发调用**加入**
     *   正在跑的那一次，等待时间可能长于单次时长，故余量给足。
     * 其余动作（status / toggle / remove / config / record-source）都是本地读写
     *   或单条安装，30s 足够；给宽也无害，但**窄了会误报**，所以同取 120s。
     */
    const BRIDGE_TIMEOUT_MS = {
      'find-source': 120000,
      audit: 600000,
      apply: 600000,
    }
    /** 未在表里列出的动作走这个默认值（本地读写，不会跑满）。 */
    const BRIDGE_TIMEOUT_DEFAULT_MS = 120000
    const bridgeTimeout = (action) => BRIDGE_TIMEOUT_MS[action] || BRIDGE_TIMEOUT_DEFAULT_MS

    /**
     * 构造 bridge URL。
     * @param {string} action - 端点名。
     * @returns {string} 绝对 URL。
     */
    const bridgeUrl = (action) => {
      try {
        return new URL(`${BRIDGE_PATH}/${action}`, document.baseURI).toString()
      } catch {
        return `${BRIDGE_PATH}/${action}`
      }
    }

    /**
     * POST 一个 bridge 端点。
     *
     * 统一在这里处理三种失败：网络层（fetch 抛）、HTTP 层（非 200）、
     * 业务层（`{ok:false,error}`）。三者对用户是同一件事——「这次没成」，
     * 但原因必须原样透出，否则用户只会看到按钮没反应。
     *
     * @param {string} action - 端点名。
     * @param {object} body - 请求体。
     * @returns {Promise<object>} 响应对象（失败时为 `{ok:false,error}`）。
     */
    async function callBridge(action, body = {}) {
      try {
        const res = await fetch(bridgeUrl(action), {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(bridgeTimeout(action)),
        })
        if (!res.ok) {
          return { ok: false, error: `bridge 返回 HTTP ${res.status}（${action}）` }
        }
        const data = await res.json()
        return data !== null && typeof data === 'object' ? data : { ok: false, error: 'bridge 返回了非对象' }
      } catch (error) {
        return { ok: false, error: `调不通 bridge（${action}）：${String(error?.message ?? error)}` }
      }
    }

    // ── 样式 ────────────────────────────────────────────────────────────
    // 全部用宿主 token；字号/间距抄宿主管理类页面的量级。
    const css = {
      root: { display: 'flex', flexDirection: 'column', height: '100%', minHeight: 0, background: 'var(--dsw-alias-bg-base, transparent)', color: 'var(--dsw-alias-label-primary, inherit)' },
      head: { padding: '10px 12px', borderBottom: '1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.35))', display: 'flex', flexDirection: 'column', gap: 6 },
      headRow: { display: 'flex', alignItems: 'center', gap: 8 },
      title: { fontSize: 13, fontWeight: 600, flex: 1, minWidth: 0 },
      sub: { fontSize: 11, color: 'var(--dsw-alias-label-tertiary, #8a8f98)', lineHeight: 1.5 },
      // 次级按钮：照宿主 `PluginManagerPage.module.css` 的管理页范式 —— 透明底 +
      // 一圈细边框。原实现给的是 `bg-layer-1` 实心底，在深色面板里读起来像一块
      // 贴上去的深色卡。
      // 通用按钮底座。**每一项都必须带兜底值**，原因见 btnPrimary 的注释：
      // 一个未定义的 CSS 变量会让整条声明失效，`background` 失效 → 浏览器套用
      // 原生按钮外观（浅灰/白底 + 3D 边框），这就是用户看到的「白色按钮」。
      // `appearance:'none'` 再断一次原生外观的后路。
      // 自动更新开关那一行：透明底 + 一行内联，避免在页头里占出第二块卡片。
      cfgBar: { display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', padding: '4px 0' },
      // 开关本体沿用 btn 的底座（含 appearance:none 与兜底 token），只换配色。
      // 不用原生 checkbox：宿主已把按钮底座调好，自绘方块要在深浅两主题各调一次。
      cfgSwitchOn: {
        appearance: 'none', font: 'inherit', fontSize: 12, lineHeight: '18px',
        padding: '4px 10px', borderRadius: 'var(--dsw-radius-sm, 6px)', cursor: 'pointer',
        border: '1px solid var(--dsw-alias-state-business-primary, #4176e6)',
        background: 'transparent',
        color: 'var(--dsw-alias-state-business-primary, #4176e6)',
        fontWeight: 600, whiteSpace: 'nowrap',
      },
      cfgSwitchOff: {
        appearance: 'none', font: 'inherit', fontSize: 12, lineHeight: '18px',
        padding: '4px 10px', borderRadius: 'var(--dsw-radius-sm, 6px)', cursor: 'pointer',
        border: '1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.35))',
        background: 'transparent',
        color: 'var(--dsw-alias-label-tertiary, #8a8f98)',
        whiteSpace: 'nowrap',
      },
      // 推导 / 只读 / 写入失败：都必须看得见，不能只留在返回体里。
      cfgWarn: { fontSize: 11, color: 'var(--dsw-alias-label-warning, #d68a00)', lineHeight: 1.5 },
      btn: {
        appearance: 'none', font: 'inherit', fontSize: 12, lineHeight: '18px',
        padding: '4px 10px', borderRadius: 'var(--dsw-radius-sm, 6px)', cursor: 'pointer',
        border: '1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.35))',
        background: 'transparent',
        color: 'var(--dsw-alias-label-primary, inherit)', whiteSpace: 'nowrap',
      },
      // 主按钮：**底色用业务蓝 `state-business-primary`，不要用 `label-primary` /
      // `brand-primary` / `button-primary-fill`。**
      //
      // 2026-12-11 用户报「里面有一些白色的按钮」，根因就是拿反色 token 当实心底：
      //   · `--dsw-alias-label-primary` 深色下 = neutral-bluish-50 = rgb(249,250,251)
      //   · `--dsw-alias-button-primary-fill` → `brand-primary`，深色下同样是近白
      // 于是整行文字旁边多出一块刺眼的白块；而这两个 token 在浅/深两主题下亮度差
      // 20 倍，无论怎么配文字色，总有一个主题是「大面积白块」。
      //
      // `state-business-primary` 是少数在两个主题下都保持"彩色"的 accent：
      // 浅色 = deepseek-500 rgb(65,118,230)，深色 = deepseek-400 rgb(122,170,255)。
      // 字色配 `label-primary-foreground`（浅色白字 / 深色近黑字），两边都可读。
      // 主按钮。**每个 var() 都带字面兜底**，这是 2026-12-11「白色按钮」的修复要点：
      //
      // 原先写的是 `background: var(--dsw-alias-state-business-primary, #4176e6)`，没有任何兜底。
      // 该 token 在 asar 里确实存在（113 处），但**是否存在不等于当前主题是否定义**：
      // 一旦当前配色表里没有它，浏览器判定整条 background 无效 → 回落到原生按钮
      // 外观（浅底白块），而 color 仍是 foreground token —— 浅底 + 浅字 = 一块白。
      // 加兜底色后最坏也只是「蓝色不跟随主题」，永远不会退化成白块。
      btnPrimary: {
        appearance: 'none', font: 'inherit', fontSize: 12, lineHeight: '18px',
        padding: '4px 11px', borderRadius: 'var(--dsw-radius-sm, 6px)', cursor: 'pointer',
        border: '1px solid var(--dsw-alias-state-business-primary, #4176e6)',
        background: 'var(--dsw-alias-state-business-primary, #4176e6)',
        color: 'var(--dsw-alias-label-primary-foreground, #ffffff)',
        whiteSpace: 'nowrap', fontWeight: 500,
      },
      /** 侧栏那一行用的强调按钮：比面板内的大一号，用户报「太小了，也不明显」。 */
      btnLarge: {
        appearance: 'none', font: 'inherit', fontSize: 13, lineHeight: '22px',
        padding: '6px 16px', borderRadius: 'var(--dsw-radius-sm, 6px)', cursor: 'pointer',
        border: '1px solid var(--dsw-alias-state-business-primary, #4176e6)',
        background: 'var(--dsw-alias-state-business-primary, #4176e6)',
        color: 'var(--dsw-alias-label-primary-foreground, #ffffff)',
        whiteSpace: 'nowrap', fontWeight: 600, width: '100%', textAlign: 'center',
      },
      // 灰区（匹配度 0.55~0.98）按钮：与普通按钮同尺寸，只换边框与字色。
      // 用黄色而非红色——红色是「卸载」这种不可逆动作的语义。
      btnWarn: {
        fontSize: 11, padding: '2px 8px', borderRadius: 6, cursor: 'pointer',
        border: '1px solid var(--dsw-alias-border-l2, #d9a441)',
        background: 'transparent',
        color: 'var(--dsw-alias-label-warning, #b8860b)',
        appearance: 'none', whiteSpace: 'nowrap',
      },
      btnDanger: {
        appearance: 'none', font: 'inherit', fontSize: 11, lineHeight: '16px',
        padding: '2px 8px', borderRadius: 'var(--dsw-radius-sm, 6px)', cursor: 'pointer',
        border: '1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.35))',
        background: 'transparent',
        color: 'var(--dsw-alias-state-warn-primary, #d97706)', whiteSpace: 'nowrap',
      },
      /** 一行的功能描述（SKILL.md frontmatter / MCP about / bundle locale）。两行封顶。 */
      desc: {
        fontSize: 11, color: 'var(--dsw-alias-label-secondary, inherit)', lineHeight: 1.5,
        whiteSpace: 'normal', overflow: 'hidden', display: '-webkit-box',
        WebkitLineClamp: 2, WebkitBoxOrient: 'vertical',
      },
      /** 分类筛选行，与状态筛选行分开一条，避免两排 chip 混成一片。 */
      catRow: { display: 'flex', gap: 4, padding: '0 12px 8px', flexWrap: 'wrap' },
      catLead: { fontSize: 10, color: 'var(--dsw-alias-label-tertiary, #8a8f98)', alignSelf: 'center', marginRight: 2 },
      /** 批量工具栏。选中为空时整条不渲染，所以边框是它的唯一视觉边界。 */
      batchBar: {
        display: 'flex', alignItems: 'center', gap: 6, padding: '6px 12px', flexWrap: 'wrap',
        borderTop: '1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.35))',
        borderBottom: '1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.35))',
        background: 'transparent',
      },
      batchCount: { fontSize: 11, fontWeight: 600, color: 'var(--dsw-alias-label-primary, inherit)' },
      /** 行首复选框：交给宿主主题，**不要** appearance:none（会连 focus 环一起丢掉）。 */
      check: { margin: '2px 0 0', cursor: 'pointer', flexShrink: 0, accentColor: 'var(--dsw-alias-state-business-primary, #4176e6)' },
      body: { flex: 1, minHeight: 0, overflowY: 'auto', padding: '8px 12px' },
      group: { marginBottom: 14 },
      groupHead: { display: 'flex', alignItems: 'center', gap: 6, marginBottom: 6, fontSize: 11, color: 'var(--dsw-alias-label-secondary, inherit)', textTransform: 'uppercase', letterSpacing: '0.04em' },
      row: { display: 'flex', alignItems: 'flex-start', gap: 8, padding: '7px 8px', borderRadius: 'var(--dsw-radius-sm, 6px)', border: '1px solid transparent' },
      rowMain: { flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column', gap: 2 },
      name: { fontSize: 12.5, fontWeight: 500, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
      meta: { fontSize: 11, color: 'var(--dsw-alias-label-tertiary, #8a8f98)', overflow: 'hidden', textOverflow: 'ellipsis' },
      pill: { fontSize: 10, padding: '1px 6px', borderRadius: 999, border: '1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.35))', color: 'var(--dsw-alias-label-secondary, inherit)', whiteSpace: 'nowrap' },
      actions: { display: 'flex', gap: 4, flexShrink: 0, alignItems: 'center' },
      empty: { padding: '28px 12px', textAlign: 'center', color: 'var(--dsw-alias-label-tertiary, #8a8f98)', fontSize: 12, lineHeight: 1.7 },
      err: { margin: '8px 0', padding: '6px 8px', borderRadius: 'var(--dsw-radius-sm, 6px)', border: '1px solid var(--dsw-alias-state-warn-primary, #d97706)', color: 'var(--dsw-alias-state-warn-primary, #d97706)', fontSize: 11, lineHeight: 1.5, whiteSpace: 'pre-wrap' },
      ok: { fontSize: 11, color: 'var(--dsw-alias-state-success-primary, #2ea043)', lineHeight: 1.5 },
      filterRow: { display: 'flex', gap: 4, padding: '0 12px 8px', flexWrap: 'wrap' },
      filterBtn: {
        appearance: 'none', font: 'inherit', fontSize: 11, lineHeight: '16px',
        padding: '2px 8px', borderRadius: 999, cursor: 'pointer',
        border: '1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.35))',
        background: 'transparent', color: 'var(--dsw-alias-label-secondary, inherit)',
      },
      // 选中态同上：业务蓝底 + foreground 字，理由见 btnPrimary 的注释。
      filterBtnOn: {
        appearance: 'none', font: 'inherit', fontSize: 11, lineHeight: '16px',
        padding: '2px 8px', borderRadius: 999, cursor: 'pointer',
        border: '1px solid var(--dsw-alias-state-business-primary, #4176e6)',
        background: 'var(--dsw-alias-state-business-primary, #4176e6)',
        color: 'var(--dsw-alias-label-primary-foreground, #ffffff)',
      },
      /** 左栏图标行：只画字形，颜色交给 currentColor（选中态由宿主给 active）。 */
      glyph: { display: 'block' },
      /** 独立页面（main 槽）的外壳：宽幅页面没有侧栏 chip，自己铺满。 */
      page: { display: 'flex', flexDirection: 'column', height: '100%', minHeight: 0 },
    }

    /** 状态 → 中文标签 + 颜色 token。面板上所有状态词都从这里取，避免各处不一致。 */
    const STATE_LABEL = {
      'outdated': '可更新',
      'current': '已最新',
      // 「装上了但用不了」—— 版本号可能已经是最新，所以绝不能并进 current。
      // 实测 rust-anything@5.3.1：包在、上游也是 5.3.1，但平台子包缺装，
      // 配置指向的 exe 从未生成，MCP 起不来。
      'broken': '装了但坏了',
      'local-only': '本地自有',
      // 与 local-only 的区别是**这条有上游坐标**（repo+path 都在），只是本地这份
      // 比上游新。把两者合成「本地自有」会让面板一行内自相矛盾，还会让用户
      // 点「标为自研」把「没有上游」这个假事实写进 sidecar。
      'diverged': '本地领先',
      'market': '市场来源',
      'delegated': '市场管更新',
      'blocked': '已封禁',
      'unknown': '无法判定',
    }
    const STATE_COLOR = {
      'outdated': 'var(--dsw-alias-button-info-fill, #4176e6)',
      'current': 'var(--dsw-alias-state-success-primary, #2ea043)',
      'broken': 'var(--dsw-alias-state-error-primary, #e5484d)',
      'local-only': 'var(--dsw-alias-label-tertiary, #8a8f98)',
      // 与 unknown/blocked 同为警示色系：它需要人看一眼 diff，但不至于拦着不让动。
      'diverged': 'var(--dsw-alias-state-warn-primary, #d97706)',
      'market': 'var(--dsw-alias-label-secondary, inherit)',
      'delegated': 'var(--dsw-alias-label-secondary, inherit)',
      'blocked': 'var(--dsw-alias-state-warn-primary, #d97706)',
      'unknown': 'var(--dsw-alias-state-warn-primary, #d97706)',
    }

    /** 类别 → 中文名。 */
    const KIND_LABEL = { mcp: 'MCP 服务', skill: 'Skill', plugin: '插件' }
    /**
     * 人工归类 -> 中文标签。
     *
     * 这三类和 `unknown` 必须分开显示：`unknown` 是「我查了但判不出来」，
     * 而下面这些是「本来就没有上游」—— 把两者混在一起，用户会一直以为
     * 自己有若干组件在等一个永远不会到来的更新。
     */
    const CLASS_LABEL = {
      'self-developed': '自研',
      'vendor-binary': '厂商自带',
      'vendor-remote': '厂商服务',
    }
    const CLASS_TITLE = {
      'self-developed': '本仓库自己的脚本，没有发布坐标；版本随工作区 git HEAD 走',
      'vendor-binary': '商业软件自带的 MCP，随主程序版本更新，无公开 release 可追',
      'vendor-remote': '远端 HTTP 服务，本机没有安装包，无法从本地判定版本',
    }

    // 这些 verdict 都表示「没有可追的上游」，可以让人工标成「自研」。
    // `market` 不在其中：它有商品页，标成自研会把已有的事实掩盖掉。
    //
    // **这是 lib/self-made.js 里 `SELF_MADE_VERDICTS` 的逐字副本。**
    // client.js 被当脚本文本执行，没有模块解析，`import` 不到那个文件；
    // 所以真正实现那边是权威，这里只是它的镜像。`tmp/gate_auto_update.mjs`
    // 有一条断言逐项比对两个数组，副本漂移会立刻变红。
    const SELF_MADE_VERDICT_LIST = ['local', 'no-match', 'unknown', 'ambiguous', 'unreachable', 'too-short']
    const SELF_MADE_VERDICTS = new Set(SELF_MADE_VERDICT_LIST)

    /**
     * 把一个上游坐标归一成 `owner/repo`；不合形状就返回 null。
     *
     * 原来它是组件里的局部闭包（`const bareRepo = (v) => ...`，渲染期每行都重建）。
     * 提到模块级是因为「有没有上游坐标」现在有**两个**判断点：行内的「标为自研」
     * 按钮，和批量工具栏的「标为自研 N」。两处判据不一致就会出现「单条点不了、
     * 批量却能标」的裂缝 —— 而有坐标的行一旦被写成 self-developed，
     * `applyOverride` 之后它再也不会去反查，等于用一个假结论换掉真事实。
     *
     * 归一化本身也是判据的一部分：`github:owner/repo`、`owner/repo.git`、`owner/repo/`
     * 都是同一个上游，只判字符串非空会把「形状不对的垃圾值」当成坐标。
     */
    const bareRepo = (v) => {
      const t = String(v || '').trim()
      if (!t) return null
      const m = /^(?:github:)?([\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/.exec(t)
      return m ? m[1].toLowerCase() : null
    }

    /**
     * 这一行能不能标成「自研/本机自有」。
     *
     * 判据是两条，缺一不可：
     *   ① verdict 属于 SELF_MADE_VERDICTS（`market` 不在其中 —— 它有商品页，
     *      标成自研会把已有的事实掩盖掉）；
     *   ② **没有**归一到形状的 repo，也**没有** path。
     *
     * 为什么②不能用 `state` 代替：`unknown` 里有相当一部分是
     * 「查了但没定下来（灰区）」，而不是「确认没有上游」。如果这一行已经带着
     * repo+path（`diverged` 与部分 `unknown` 都是这样），标下去就把一个待查
     * 状态换成一个假结论。坐标是硬的，state 还会加。
     *
     * 行内按钮与批量按钮**必须**调这同一个函数。判据写两遍必然漂移，
     * 而漂移的表现是「有些行只能一条一条点」，不是崩溃，很难注意到。
     *
     * **权威实现在 `lib/self-made.js`**（那边的同名导出，带可注入对照与单元判据）。
     * 这里是它的镜像：client.js 是脚本文本、拿不到模块解析。两边行为必须逐例一致，
     * 门禁会把同一张用例表分别喂给两份实现并比对结果 —— 不一致就是 FAIL。
     */
    const canMarkSelfMade = (src, row) => {
      if (!src || !SELF_MADE_VERDICTS.has(src.verdict)) return false
      const hasRepo = Boolean(bareRepo(src.repo) || bareRepo(src.upstream) || bareRepo(row && (row.repo || row.upstream)))
      const hasPath = Boolean(String((src && src.path) || (row && row.sourcePath) || '').trim())
      return !hasRepo && !hasPath
    }

    /**
     * 错误边界。组件抛错时宿主只留一片空白，用户会以为插件没装上。
     * 兜住异常并显示可读提示，同时把原始错误打到控制台。
     */
    class PanelBoundary extends React.Component {
      constructor(props) {
        super(props)
        this.state = { error: null }
      }

      static getDerivedStateFromError(error) {
        return { error }
      }

      componentDidCatch(error) {
        console.error('[auto-update] panel crashed:', error)
      }

      render() {
        if (this.state.error !== null) {
          return h('div', { style: css.root },
            h('div', { style: css.empty },
              h('div', null, '面板渲染出错'),
              h('div', { style: css.err }, String(this.state.error?.message ?? this.state.error)),
              h('div', null, '数据可能还在：可先用 auto_update_report 工具确认，或强刷一次页面。'),
            ),
          )
        }
        return this.props.children
      }
    }

    /**
     * 左栏图标。
     *
     * 宿主用小号（宽栏 16 / 收起 18）调用 `sidebar.panellist` 的每个条目，
     * 并额外传 `{ active }`；颜色靠 `currentColor` 继承，选中态由宿主负责，
     * 所以这里**不写** fill/stroke 颜色，否则选中时会看不出高亮。
     *
     * 图形：一个环形箭头（更新/刷新），与本插件名同义。
     */
    function PanelGlyph(props) {
      const size = typeof props?.size === 'number' ? props.size : 18
      return h('svg', {
        style: css.glyph, width: size, height: size, viewBox: '0 0 16 16',
        fill: 'none', stroke: 'currentColor', strokeWidth: 1.4,
        strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': 'true',
      },
        // 右上到右下的开口圆弧 + 箭头，形状在 16×16 里铺满不搭边。
        h('path', { key: 'arc', d: 'M13.2 8a5.2 5.2 0 1 1-1.9-4.02' }),
        h('path', { key: 'head', d: 'M13.4 2.4v3.2h-3.2' }),
      )
    }

    /** 列一个节标题 + 行列表，供中栏宽页使用。 */
    function GroupBlock({ kind, list, renderRow }) {
      return h('div', { style: css.group },
        h('div', { style: css.groupHead },
          h('span', null, KIND_LABEL[kind] || kind),
          h('span', { style: css.pill }, String(list.length)),
        ),
        list.map((row) => renderRow(row)),
      )
    }

    /**
     * 旧版 Host（无 canAuto 字段）的回退白名单。
     *
     * **必须与 lib/update.js 的 isAutoShaped 逐字一致。** 重复一份是代价，但
     * client.js 被当脚本文本执行、没有模块系统，无法 import 那个函数；而
     * 「刷新了页面、没重启 DSH」是真实会发生的状态，不能没有回退。
     * gate 会比对两边，任何一边加了形态而另一边没加都会红。
     *
     * 定义在**组件外**而不是组件内：它是一份常量，放进组件每渲染一次就新建一个
     * Set；更实际的理由是批量更新（`canApplySel` 的 memo、工具栏的按钮）与单行
     * 按钮必须共用同一条判据，而组件内的函数声明对 memo 的依赖列表不可见 ——
     * 一旦漏写依赖，批量更新会拿着上一轮的判据算总数。
     */
    const LEGACY_AUTO_SHAPED = new Set([
      'npm-global', 'npm-plugin', 'skillhub-zip', 'plugin-manager',
      'uv-tool', 'uv-git', 'venv-pip-git',
      // 2026-12-12：漏这份白名单的直接后果是「刷新页面但没重启 DSH」时
      // 25 条 skill 的更新按钮全部消失 —— 走 staleHost 回退分支就点不到。
      // 加 isAutoShaped 的形态时必须同步这里（gate 有一节比对两边）。
      'skill-raw',
    ])

    /**
     * 一行能否由本插件代跑升级。
     *
     * 单行按钮与批量更新**共用这一条判据** —— 两处各写一份，迟早出现
     * 「单条能升、批量升不了」这种只在一边修的偏差。判据本身仍在 Host 侧只算
     * 一次（update.js 的 isAutoShaped），这里只是把 staleHost 那条回退收进一处。
     */
    function canAutoOf(row) {
      return row.canAuto === undefined
        ? (row.state === 'outdated' && LEGACY_AUTO_SHAPED.has(row.autoKind))
        : row.canAuto === true
    }

    /**
     * 面板主体。
     * @param {object} props - 宿主注入的槽位 props。
     */
      /**
       * 自动更新开关的面板控件。
       *
       * ── 为什么这块必须存在 ────────────────────────────────────────────
       *
       * 在此之前，「自动检查并更新」在内核里是通的，但**没有任何入口能打开它**：
       * profile 里 `autoApply` 是 false，而 UI 只有「立即检查 / 全部升级」两个
       * 手动按钮。用户提的正是「能够自动检查并更新的功能，目前没有自动更新功能」
       * —— 缺的就是这块。
       *
       * 三条纪律（每一条都对应用户已经踩过的坑）：
       *   1. **显示的是读回值，不是刚点下去的值**。Host 的 writeConfig 会读回
       *      configuration()；若写完仍不生效（home patch / --config 覆盖），它会
       *      回 ok:false + 原因。这里必须原样显示那个原因，否则用户看到开关弹回
       *      去却不知道为什么。
       *   2. **`noteOnly` 的推导要说出来**。Host 在必要时会顺手把 noteOnly 解掉
       *      （它是第二个闸，默认 true 会单独拦住自动升级）。那是推导出来的动作，
       *      不是用户点的，所以用 derivedReason 显式说明，不静默改。
       *   3. **`source` 不是调试字段**。`'snapshot'` 表示「只能告诉你启动时的值」，
       *      此时开关必须显示为只读 —— 让用户去点一个不会生效的开关是最坏的一种
       *      交互。
       */
      function AutoUpdateSwitch(props) {
        const { cfg, cfgBusy, cfgError, onToggle } = props
        if (!cfg) {
          return h('div', { style: css.cfgBar },
            h('span', { style: css.sub }, cfgError ? `读不到自动更新配置：${cfgError}` : '读取自动更新配置…'))
        }
        const on = cfg.config?.autoApply === true && cfg.config?.noteOnly !== true
        const readOnly = cfg.source !== 'configEditor'
        const kinds = Array.isArray(cfg.config?.autoApplyKinds) ? cfg.config.autoApplyKinds : []
        const interval = Number(cfg.config?.intervalMinutes)
        const intervalText = Number.isFinite(interval) && interval > 0
          ? (interval >= 60 ? `${Math.round(interval / 60)} 小时` : `${interval} 分钟`)
          : '关闭'
        return h('div', { style: css.cfgBar },
          h('button', {
            key: 'toggle',
            // 用 `role=switch` + aria-checked 而不是 appearance:none 的 checkbox：
            // 宿主的按钮底座样式已经调过，自绘方块在深浅两主题下都要重试一遍。
            style: on ? css.cfgSwitchOn : css.cfgSwitchOff,
            disabled: cfgBusy || readOnly,
            title: readOnly
              ? `这个 profile 没有 config-editor，改不了（${cfg.reason || 'source=' + cfg.source}）`
              : (on
                ? `已开启：每 ${intervalText}检查一次，自动升级 ${kinds.join(' / ') || '（未选类别）'}`
                : '开启后按下面的间隔自动检查并升级'),
            onClick: () => void onToggle(!on),
          }, on ? '自动更新：开' : '自动更新：关'),
          h('span', { style: css.sub },
            on
              ? `每 ${intervalText}检查 · 自动升级 ${kinds.join(' / ') || '（未选类别）'}`
              : '只检查，不自动升级'),
          // 推导与降级都必须看得见，不能只在返回体里。
          cfg.derived
            ? h('span', { style: css.cfgWarn }, `同时关掉了 noteOnly：${cfg.derivedReason || ''}`)
            : null,
          readOnly
            ? h('span', { style: css.cfgWarn }, `只读（${cfg.reason || '配置源不可写'}）`)
            : null,
          cfgError ? h('span', { style: css.cfgWarn }, cfgError) : null,
        )
      }

    function AutoUpdatePanel(props) {
      // ── 状态 ──
      const [status, setStatus] = useState(null)
      const [report, setReport] = useState(null)
      const [busy, setBusy] = useState(null)
      // 「停止」按钮的本地态：点了之后到 job 真正停下之间为 true。
      // 它只影响按钮文案/禁用，**不是**判断「是否还在跑」的依据 ——
      // 那个只能用 Host 的 job.running。
      const [cancelling, setCancelling] = useState(false)
      const [error, setError] = useState(null)
      const [notice, setNotice] = useState(null)
      const [filter, setFilter] = useState('actionable')
      // 分类筛选（第二个维度，与上面的 state 筛选**正交**）：点一个分类只看该类。
      const [catFilter, setCatFilter] = useState(null)
      // 勾选集合：key 是 `kind:name`。**跨分类保留** —— 换分类看别的条目时
      // 已选的不该丢，否则「跨类批量关闭」这种真实需求就得来回勾三次。
      const [selected, setSelected] = useState(() => new Set())
      const [confirming, setConfirming] = useState(null)
      // 「记为上游」的二次确认。与 confirming 同样只允许一行处于确认态。
      // 为什么需要：相似度 0.55~0.98 的上游可能是同名的**另一个**技能。
      const [pinning, setPinning] = useState(null)
      const [sources, setSources] = useState({})
      // Host 侧审计作业的真实状态。**这是「检查中」的唯一真值来源**：
      // 本地 `busy` 只表示「这个组件发过请求」，重新挂载就没了；
      // 而 `job.running` 由执行者自己维护，关面板、切会话都不会丢。
      const [job, setJob] = useState(null)
      // 升级作业状态，同样来自 Host。理由与 job 一致：`busy === 'apply'` 是
      // 组件本地状态，重开面板 / 切会话就归零，按钮看起来空闲 —— 而升级可能
      // 还在跑。用户报的「点完更新再点立即检查，按钮又变回来」正是这个。
      const [upgrade, setUpgrade] = useState(null)
      // 自动更新开关的配置（Host 的 configuration() 读回值）。
      // 单独一份 state 而不是塞进 status：`status` 每 10s 轮询一次，而这个值
      // 只在用户点了开关或 HMR 改过之后才变 —— 混在一起会让开关每 10 秒重绘。
      const [cfgState, setCfgState] = useState(null)
      const [cfgBusy, setCfgBusy] = useState(false)
      const [cfgError, setCfgError] = useState(null)
      const mounted = useRef(true)

      useEffect(() => {
        mounted.current = true
        return () => { mounted.current = false }
      }, [])

      /** 首屏：只读盘上快照，不联网。 */
      const refreshStatus = useCallback(async () => {
        const r = await callBridge('status', {})
        if (!mounted.current) return
        if (r.ok) { setStatus(r); setJob(r.job ?? null); setUpgrade(r.upgrade ?? null); setError(null) } else setError(r.error)
      }, [])

      useEffect(() => { void refreshStatus() }, [refreshStatus])

      /** 读「此刻生效的」自动更新配置。与 status 分开调用。 */
      const refreshCfg = useCallback(async () => {
        const r = await callBridge('config', {})
        if (!mounted.current) return
        if (r && r.ok === false && r.error) { setCfgError(r.error); return }
        setCfgState(r)
        setCfgError(null)
      }, [])

      useEffect(() => { void refreshCfg() }, [refreshCfg])

      /**
       * 打开/关闭自动更新。
       *
       * 成功后**不本地翻转**，而是用返回体里的读回值——Host 会读回
       * configuration()，若写完仍不生效（home patch / --config 覆盖）它回
       * `ok:false` + 原因。本地翻转会让面板显示「已开启」而实际没生效，
       * 那正是这个功能最初「点了没反应」的形态。
       */
      const onToggleAutoUpdate = useCallback(async (next) => {
        setCfgBusy(true); setCfgError(null)
        const r = await callBridge('set-config', { autoApply: next === true })
        if (!mounted.current) return
        setCfgBusy(false)
        if (r && r.config) setCfgState(r)
        if (r && r.ok === false) {
          setCfgError(r.error || '配置写入后未生效')
          // 失败也要把读回值显示出来：用户需要看到「现在到底是不是开着的」。
          void refreshCfg()
          return
        }
        setCfgError(null)
        // 开启后把间隔也带出来（Host 默认 360 分钟），否则用户不知道多久检查一次。
        setNotice(next === true
          ? '自动更新已开启：后台会按间隔自动检查并升级可代跑的条目。手动「全部升级」仍然可用。'
          : '自动更新已关闭：只检查，不自动升级。')
      }, [refreshCfg])

      /**
       * 进度轮询。
       *
       * 分两档而不是固定间隔：一次审计 254 秒，空闲时每 1.5 秒打一次
       * `/status` 纯属浪费；但一旦 Host 说在跑，就必须足够密 —— 否则
       * 进度条看起来像冻住了，那和原来的「没反应」没有区别。
       *
       * 依赖里放 `job && job.running` 这个布尔值而不是整个 `job` 对象：
       * 后者每轮询一次都是新引用，会不停重建定时器。
       */
      const jobRunning = job?.running === true
      // 升级在跑时也要快轮询：否则「升级中…」会停住不动，用户会以为卡死。
      const upgrading = upgrade?.running === true
      const hot = jobRunning || upgrading
      useEffect(() => {
        const period = hot ? 1500 : 10000
        let stopped = false
        const tick = async () => {
          if (stopped) return
          await refreshStatus()
          if (!stopped) timer = setTimeout(tick, hot ? 1500 : 10000)
        }
        let timer = setTimeout(tick, period)
        return () => { stopped = true; clearTimeout(timer) }
      }, [hot, refreshStatus])

      /** 跑一次完整审计（会联网查上游，可能耗时）。 */
      const runAudit = useCallback(async (force) => {
        setBusy('audit'); setError(null); setNotice(null)
        const r = await callBridge('audit', { force: force === true })
        if (!mounted.current) return
        setBusy(null)
        if (!r.ok) { setError(r.error); return }
        setReport(r)
        setStatus({
          ok: true, audited: true, at: r.at, total: r.total, tally: r.tally,
          outdated: (r.rows || []).filter((x) => x.state === 'outdated').length,
        })
        const notes = []
        // 结论来自缓存时必须说。后台定时审计（默认 6h，首次 90s）会把结果写进
        // last-audit.json，用户随后点「立即检查」在 reuseResultMinutes（默认 10）
        // 窗口内是不联网的 —— 不说的话，「已是最新」会被读成「刚刚查过」。
        // 2026-12-17 修的两个缺陷之一：doAudit 早就在返回这三个键，但 actions.js
        // 的白名单没透传，于是客户侧根本读不到（cachedResult 在 client.js 里出现 0 次）。
        if (r.cachedResult === true) {
          const ageMin = typeof r.cacheAgeSeconds === 'number'
            ? Math.max(0, Math.round(r.cacheAgeSeconds / 60)) : null
          notes.push('本次**没有联网**：用的是上一次审计的结果'
            + (ageMin !== null ? `（${ageMin} 分钟前` : '（')
            + (typeof r.reuseWindowMinutes === 'number' ? `，复用窗口 ${r.reuseWindowMinutes} 分钟）` : '）')
            + '。要真的重查请点「强制」。')
        }
        // 「强制」被合并掉时必须说 —— 否则用户拿着缓存结论以为是刚查的。
        // 这是本次真机实测踩到的：force=true 却 joined 到定时任务那次 force=false。
        if (r.forceUnmet === true) {
          notes.push('本次是**合并**结果：另一个检查正在跑，且它没有忽略缓存，'
            + '所以这条结论可能来自缓存。等它结束后再点「强制」才是真的重查。')
        }
        if (r.deferredByBudget > 0) {
          notes.push(`还有 ${r.deferredByBudget} 条因为 GitHub 调用预算没用完，下次再查。`)
        }
        // 新装的东西第一次被探到上游坐标时，这里会报出来 —— 这是「以后每新装一个
        // MCP 和 skill 都记录来源」在界面上唯一可见的证据。没有新条目就不写，
        // 否则每次检查都弹一句「新记录了 0 条」。
        const rec = r.upstreamsRecorded
        if (rec && Array.isArray(rec.written) && rec.written.length > 0) {
          notes.push(`新记录 ${rec.written.length} 条上游来源：${rec.written.slice(0, 5).join('、')}`
            + (rec.written.length > 5 ? ' 等' : '') + '。下次检查就能比对它们的更新了。')
        }
        if (rec && rec.error) notes.push(`上游坐标落盘失败：${rec.error}`)
        if (notes.length) setNotice(notes.join(' '))
      }, [])

      /** 执行升级。names 为 null 时升级全部可更新项。dryRun 时只算不动。 */
      const runApply = useCallback(async (names, dryRun = false) => {
        setBusy(dryRun ? 'dryrun' : 'apply'); setError(null); setNotice(null)
        const body = names === null ? {} : { names }
        if (dryRun) body.dryRun = true
        const r = await callBridge('apply', body)
        if (!mounted.current) return
        setBusy(null)
        if (!r.ok) { setError(r.error); return }
        if (dryRun) {
          // 试运行只报「会动哪些」，绝不能落盘，也不该改 status。
          const would = r.wouldRun || []
          const lines = would.map((w) => `${w.name} ${w.from || '?'} → ${w.to || '?'}`)
          const manual = (r.manual || []).length
          setNotice(
            (lines.length ? `试运行：会升级 ${lines.length} 条 —— ${lines.join('；')}` : '试运行：没有会执行的自动升级')
            + (manual ? `；另有 ${manual} 条只能手动` : '')
            + ((r.needsManualStep || []).length ? `；${r.needsManualStep.length} 条只能人工升级` : '')
            // 每轮有条数上限（Host 的 autoApplyMax，默认 3）。不报 overflow 的话，
            // 「会升级 3 条」看起来就是全部 —— 而多出来的那 20 条静默排在后面。
            + ((r.overflow || []).length ? `；另有 ${r.overflow.length} 条超出每轮上限，本次不动` : '')
            + (r.note ? `。${r.note}` : ''),
          )
          return
        }
        const okCount = (r.applied || []).filter((a) => a.ok).length
        const failCount = (r.applied || []).filter((a) => !a.ok).length
        const manual = (r.manual || []).length
        // needsManualStep 与 manual 是两件事：manual 有命令可转，needsManualStep
        // 连命令都没有。旧实现把后者静默丢弃，于是「0 条可执行」看起来像
        // 「什么都没有」，而真相是「有几条只能人工处理」。
        const needsManualCount = (r.needsManualStep || []).length
        const parts = []
        if (okCount) parts.push(`成功 ${okCount} 条`)
        if (failCount) parts.push(`失败 ${failCount} 条`)
        if (manual) parts.push(`${manual} 条需手动`)
        if (needsManualCount) parts.push(`${needsManualCount} 条只能人工升级`)
        // ── 复验证据必须显示（2026-12-12 真机事故）─────────────────────────
        // `verification` 是 Host 真去盘上查到的版本（dist-info / package.json /
        // `--version`），不是命令的退出码。只报「成功 N 条」而不显示证据，等于把
        // exit 0 当成「装好了」—— `uv tool upgrade` 退出 0 却装坏平台子包，正是
        // 本插件要抓的那类事故。
        // ── 超上限的条目必须报（2026-12-12）─────────────────────────────
        // Host 一次只跑 autoApplyMax 条（默认 3），其余进 overflow。旧实现
        // 完全不显示它，于是「成功 3 条」读起来像「全好了」，而屏幕上那 20 行
        // 明明还是「可更新」—— 用户会以为插件坏了。这里必须说清楚：做了一部分，
        // 剩下的再点一次继续。
        if ((r.overflow || []).length) {
          parts.push('另有 ' + r.overflow.length + ' 条超出每轮上限未处理（再点一次「更新」继续）')
        }
        // ── 备份路径必须显示（2026-12-12）───────────────────────────────
        // `skill-raw` 覆盖 SKILL.md 之前会把原文改名成 `SKILL.md.bak-<stamp>`。
        // 这是用户唯一能把改动改回去的线索，藏在 JSON 响应里等于没给 ——
        // 他只会看到「成功 1 条」，然后发现自己的内容变了却不知道去哪找原文。
        const backedUp = (r.applied || []).filter((a) => a.ok && a.backup)
        if (backedUp.length) {
          const bText = backedUp.slice(0, 2).map((a) => a.name + ' → ' + a.backup).join('；')
          parts.push('原文已备份 ' + backedUp.length + ' 条：' + bText)
        }
        // 「成功但没有 evidence」的条数单独报：那不是成功，是没验。
        const verifiedRows = (r.applied || []).filter((a) => a.ok && a.verification)
        const unverifiedRows = (r.applied || []).filter((a) => a.ok && !a.verification)
        if (verifiedRows.length) {
          const evText = verifiedRows.slice(0, 3).map((a) => {
            const v = a.verification || {}
            const via = v.via ? '（' + v.via + '）' : ''
            return a.name + ' ' + (v.expected || '?') + '→' + (v.actual || '?') + via
          }).join('；')
          parts.push('已复验 ' + verifiedRows.length + ' 条：' + evText)
        }
        if (unverifiedRows.length) {
          parts.push(unverifiedRows.length + ' 条未复验')
        }
        setNotice(parts.length ? parts.join('，') + '。' + (r.note ? ' ' + r.note : '') : '没有可执行的条目。')
        // 升级后必须重跑审计：盘上快照已经旧了，继续显示「可更新」会骗人。
        await runAudit(false)
      }, [runAudit])

      /** 启用/停用一格。 */
      const runToggle = useCallback(async (row, enabled) => {
        setBusy('toggle:' + row.name); setError(null); setNotice(null)
        // entryId 必须原样带回：MCP 的显示名与 loader entry id 之间没有可推导
        // 规则（`xerj` ↔ `mcp-xerj`），让 Host 反查会碰上重名风险。
        const r = await callBridge('toggle', { name: row.name, kind: row.kind, enabled, entryId: row.entryId ?? null })
        if (!mounted.current) return
        setBusy(null)
        if (!r.ok) { setError(r.error); return }
        // 生效方式按 kind 分开说，否则用户会被误导：
        //   · skill 改的是 SKILL.md 的 frontmatter，下一次技能目录刷新即生效；
        //   · MCP / 插件动的是 loader 与 profile patch，必须重启 DSH。
        setNotice(row.kind === 'skill'
          ? `${row.name} 已${enabled ? '启用' : '停用'}（已改写 SKILL.md 的 frontmatter）。下一次技能目录刷新即生效，不必重启 DSH。`
          : `${row.name} 已${enabled ? '启用' : '停用'}。MCP 与插件要重启 DSH 才完全生效。`)
        // 本地先把这一行的 enabled 翻过来，**再**去刷新状态。
        //
        // 为什么必须乐观更新：`refreshStatus` 只 `setStatus`，而面板的行来自
        // `report.rows` —— 它只由 `runAudit` 写。于是 MCP/plugin 停用之后
        // rows 一个字节都没变，按钮文字自然还是「停用」，用户看到的就是
        // 「点了没反应」（2026-12-18 真机反馈，xerj / semble 那一批）。
        //
        // 不能改成「停用后也跑 runAudit」：一次审计要联网、实测 130~250 秒，
        // 为了改一个按钮文字把面板拖进几分钟的忙碌是更坏的体验。而这里
        // 要的事实——「这一格现在是开还是关」——Host 的 toggle 返回体里就有
        // （`ok:true` 表示它真的改写了 patch/loader）。所以按返回值本地落地，
        // 与 Host 一致，且不需要联网。
        setReport((prev) => {
          if (!prev || !Array.isArray(prev.rows)) return prev
          return {
            ...prev,
            rows: prev.rows.map((x) => (x.name === row.name && x.kind === row.kind
              ? { ...x, enabled } : x)),
          }
        })
        // skill 的 enabled 由审计时读 SKILL.md 得来，且刷新技能目录后行会整个
        // 重建 —— 那种情况重跑审计是对的（且 skill 行不带 entryId，量也小）。
        if (row.kind === 'skill') await runAudit(false)
        else await refreshStatus()
      }, [refreshStatus, runAudit])

      /**
       * 请求中止当前这一轮审计。
       *
       * 语义必须如实：这次调用只**发出请求**，不代表已经停了 —— Host 侧的
       * 中止是协作式的，在下一行开始前才生效，已发出的那几行要收尾。
       * 所以这里只置 `cancelling` 并写一句「已请求」，真实状态继续靠
       * 状态轮询（`job.running` 变 false）去发现。
       */
      const runCancel = useCallback(async () => {
        setCancelling(true); setError(null); setNotice(null)
        const r = await callBridge('cancel', { what: 'audit' })
        if (!mounted.current) return
        if (!r.ok) { setCancelling(false); setError(r.error); return }
        setNotice(r.accepted
          ? '已请求中止：正在跑的那几行会收尾，其余不再开始。列表会在它真正停下后刷新。'
          : (r.reason || '当前没有正在跑的审计。'))
        // 不在这里 setCancelling(false)：让它一直显示「停止中…」直到状态轮询
        // 看到 job.running === false，再由下面的 effect 复位。
        if (!r.accepted) setCancelling(false)
      }, [])

      /** 卸载一格（skill 是改名归档，不是真删）。 */
      const runRemove = useCallback(async (row) => {
        setBusy('remove:' + row.name); setError(null); setNotice(null)
        const r = await callBridge('remove', { name: row.name, kind: row.kind, confirm: true })
        if (!mounted.current) return
        setBusy(null)
        setConfirming(null)
        if (!r.ok) { setError(r.error); return }
        setNotice(r.note || `${row.name} 已移除。`)
        await runAudit(false)
      }, [runAudit])

      /** 反查一个 skill 的来源。 */
      /** 勾/取消勾一条。 */
      const toggleSel = useCallback((row) => {
        const key = row.kind + ':' + row.name
        setSelected((prev) => {
          const next = new Set(prev)
          if (next.has(key)) next.delete(key)
          else next.add(key)
          return next
        })
      }, [])

      /**
       * 批量停用 / 启用 / 卸载：把选中项**按 kind 分组**，每组发一次 `names[]`。
       *
       * 为什么必须分组：`/toggle` 与 `/remove` 都要求 `kind`（skill 改 frontmatter、
       * mcp 动 loader、plugin 动 bundle —— 三条完全不同的落地路径），而复选框是
       * **跨 kind** 的。一次请求带两种 kind 只能二选一地错，所以按 kind 拆开、
       * 逐组执行、把每组结果都摊给用户看。
       *
       * 逐组之间**不中止**：某一组请求级失败（未知字段、kind 缺失）时立刻报错返回，
       * 但组内是 Host 侧 runEach 逐条独立跑的 —— 一条失败不牵连同组其它条。
       */
      const runBatchAction = useCallback(async (action, picked, extra = {}) => {
        const groups = new Map()
        for (const r of picked) {
          if (!groups.has(r.kind)) groups.set(r.kind, [])
          groups.get(r.kind).push(r.name)
        }
        setBusy('batch:' + action); setError(null); setNotice(null)
        const segs = []
        const fails = []
        for (const [kind, names] of groups) {
          const r = await callBridge(action, { names, kind, ...extra })
          if (!mounted.current) return
          // 请求级失败（未知字段 / names 空 / kind 缺失）没有 results，必须原样报出来。
          // 否则「0 成功 0 失败」会被读成「没什么可做的」—— 而实际情况是请求被拒了。
          if (!Array.isArray(r.results)) {
            setBusy(null)
            setError(`${KIND_LABEL[kind] || kind}：${r.error || '未知错误'}`)
            return
          }
          const okN = r.results.filter((x) => x.ok === true).length
          const badN = r.results.length - okN
          segs.push(`${KIND_LABEL[kind] || kind} ${okN} 成功${badN ? ` / ${badN} 失败` : ''}`)
          for (const x of r.results) {
            if (x.ok !== true) fails.push(`${x.name}：${x.error || '失败'}`)
          }
        }
        setBusy(null)
        setConfirming(null)
        const verb = action === 'remove' ? '卸载' : (extra.enabled === true ? '批量启用' : '批量停用')
        setNotice(`${verb}完成 —— ${segs.join('，') || '没有可执行的条目'}。`
          + (fails.length ? ` 失败原因：${fails.slice(0, 3).join('；')}${fails.length > 3 ? ` 等 ${fails.length} 条` : ''}` : ''))
        setSelected(new Set())
        await runAudit(false)
      }, [runAudit])

      const runFindSource = useCallback(async (row) => {
        setBusy('source:' + row.name); setError(null)
        const r = await callBridge('find-source', { name: row.name })
        if (!mounted.current) return
        setBusy(null)
        if (!r.ok) { setError(r.error); return }
        setSources((prev) => ({ ...prev, [row.name]: r }))
      }, [])

      /**
       * 把查到的来源（或「这是我自己写的」）写回 upstreams.json。
       *
       * 为什么必须有这个动作：`find-source` 是一次性的 —— 它每跑一次都要走
       * skills.sh 检索（实测 99 个候选）+ 下载 1~5 个正文，单条数秒。结论用完
       * 就丢，下一轮审计又回到 unknown，用户看到的永远是那句
       * 「分不清是上游更新还是本地手改」。查到一次就该记住一次。
       *
       * `kind` 走的是人工归类：`self-developed` 表示「本来就没有上游」，
       * 与「我没查到上游」是两件不同的事，面板要分开显示。
       */
      const runRecordSource = useCallback(async (row, payload) => {
        setBusy('record:' + row.name); setError(null); setNotice(null)
        const r = await callBridge('record-source', {
          name: row.name,
          // 确认时刻由这里统一填写：两个调用点都不该各自记时间，
          // 漏一处就会让 `_ackAt` 缺失，指纹判据退化成按相似度猜。
          ackAt: new Date().toISOString(),
          ...payload,
        })
        if (!mounted.current) return
        setBusy(null)
        if (!r.ok) { setError(r.error || r.reason || '记录失败'); return }
        setNotice(`${row.name}：${r.reason || '已记录'}。下次检查就会按它比对。`)
        // 记完立刻重查一次审计那一行，让状态从 unknown 变过来 ——
        // 不重跑整次审计（那要几十秒），只刷新这一行。
        await runAudit(false)
      }, [runAudit])

      /**
       * 批量「标为自研」。走 bridge 的 `names[]` 分支（`record-source` 已支持）。
       *
       * 为什么不能for-loop调单条：每轮 `runAudit(false)` 会重跑整次审计（几十秒），
       * 52 条就是 52 次全量审计。这里一次请求写 52 条、只刷一次审计。
       *
       * 失败必须逐条报：`runEach` 的 `ok` 语义是「全部成功才 true」，而部分失败
       * 会让 `ok:false`；只显示 `ok` 就会把「51 条成功、1 条失败」说成「失败」。
       */
      const runBatchRecordSource = useCallback(async (picked) => {
        if (!picked.length) return
        setBusy('record:batch'); setError(null); setNotice(null)
        const r = await callBridge('record-source', {
          names: picked.map((x) => x.name),
          kind: 'self-developed',
          reason: '没有找到上游，人工批量确认是本机自有',
          ackAt: new Date().toISOString(),
        })
        if (!mounted.current) return
        setBusy(null)
        if (!Array.isArray(r.results)) {
          setError(r.error || r.reason || '批量记录失败')
          return
        }
        const okN = r.results.filter((x) => x.ok === true).length
        const bad = r.results.filter((x) => x.ok !== true)
        setNotice(`标为自研完成 —— ${okN} 条成功` + (bad.length ? ` / ${bad.length} 条失败` : '') + '。')
        if (bad.length) {
          setError(`${bad.length} 条没写成：${bad.slice(0, 3).map((x) => `${x.name}：${x.error || x.reason || '失败'}`).join('；')}`
            + (bad.length > 3 ? ` 等 ${bad.length} 条` : ''))
        }
        // 只刷一次审计（不是每条一次）。
        await runAudit(false)
      }, [runAudit])

      // ── 派生数据 ──
      const rows = report?.rows ?? []
      const counts = useMemo(() => {
        // `market` 必须显式在列，否则在没有市场条目时过滤器里少一格，
        // 有市场条目时才冒出来 —— 看起来像「有时候多一个按钮」。
        const c = { actionable: 0, outdated: 0, broken: 0, blocked: 0, unknown: 0, 'local-only': 0, diverged: 0, market: 0, current: 0 }
        for (const r of rows) {
          c[r.state] = (c[r.state] || 0) + 1
          if (r.state === 'outdated') c.actionable += 1
          // `broken` 必须进 actionable：它比 outdated 更急（装着但起不来）。
          // 漏掉它，过滤器里「待处理」会把最该修的那几行藏起来。
          if (r.state === 'broken') c.actionable += 1
          // `diverged` 也进待处理：它不是错误，但它是**唯一需要人看一眼 diff** 的状态，
          // 藏在「本地自有」里就等于没人会去看。
          if (r.state === 'blocked' || r.state === 'unknown' || r.state === 'diverged') c.actionable += 1
        }
        return c
      }, [rows])

      const visible = useMemo(() => {
        if (filter === 'all') return rows
        if (filter === 'actionable') return rows.filter((r) => r.state === 'outdated' || r.state === 'broken' || r.state === 'blocked' || r.state === 'unknown')
        return rows.filter((r) => r.state === filter)
      }, [rows, filter])

      /**
       * 分类清单：从**当前 state 筛选结果**里聚合，只列真实有东西的分类。
       *
       * 分类本身由 Host 侧的 lib/categorize.js 判（名字前缀 → 描述正则 → 兜底），
       * client 不重复判一遍 —— 两个地方各判一次，迟早不一致，而不一致时没人
       * 分得清哪边是对的。
       */
      const catList = useMemo(() => {
        const m = new Map()
        for (const r of visible) {
          const id = r.category || 'other'
          if (!m.has(id)) m.set(id, { id, label: r.categoryLabel || id, why: r.categoryWhy || null, n: 0 })
          m.get(id).n += 1
        }
        return [...m.values()].sort((a, b) => (b.n - a.n) || String(a.id).localeCompare(String(b.id)))
      }, [visible])

      // 分类消失（重新审计后该类一条都没了）时必须**自动退回不过滤**：
      // 否则用户看到空列表，而那条分类 chip 已经不在行上，无处可点。
      const catIds = useMemo(() => new Set(catList.map((c) => c.id)), [catList])
      const effCat = catFilter !== null && catIds.has(catFilter) ? catFilter : null

      /** 分类筛选后的行 —— 分组渲染、全选、计数都以它为准。 */
      const shown = useMemo(
        () => (effCat === null ? visible : visible.filter((r) => (r.category || 'other') === effCat)),
        [visible, effCat],
      )

      /** 全选 / 取消当前筛选下的全部条目（不影响其它分类里已勾的）。 */
      const selectShown = useCallback((on) => {
        setSelected((prev) => {
          const next = new Set(prev)
          for (const r of shown) {
            const k = r.kind + ':' + r.name
            if (on) next.add(k)
            else next.delete(k)
          }
          return next
        })
      }, [shown])

      /** 已选中的行（按 rows 顺序，**不依赖**当前分类/状态筛选）。 */
      const selectedRows = useMemo(
        () => rows.filter((r) => selected.has(r.kind + ':' + r.name)),
        [rows, selected],
      )
      const canApplySel = useMemo(() => selectedRows.filter(canAutoOf), [selectedRows])
      /**
       * 选中项里「确实没有上游坐标」的那部分 —— 批量「标为自研」只碰这些。
       *
       * 判据必须和行内按钮（下面 `SELF_MADE_VERDICTS.has(src.verdict) && !src.repo
       * && !src.path`）**逐字一致**，否则会出现「单条点不了、批量却能标」的裂缝：
       * 有上游坐标的行一旦被批量写进 self-developed，那条坐标就永久失效了
       * （`applyOverride` 之后不再反查），等于用一个假结论换掉真事实。
       *
       * 这里把 auditSrc 的摊平逻辑重写一遍而不是抽公共函数：auditSrc 是**渲染期**
       * 的局部量，工具栏在它外面。抽出来要动十几个调用点，收益不抵风险；
       * 代价是两处都得跟着 SELF_MADE_VERDICTS 变 —— 所以判据用同一个 Set
       * 常量，只重复三行字段检查。
       */
      const selfMadeSel = useMemo(() => selectedRows.filter((r) => canMarkSelfMade(
        // 批量侧只有审计行（没有手动 find-source 的 sources 覆盖），
        // 所以从行字段直接摊成 src 的形状喂给同一个判据。
        { verdict: r.sourceVerdict, repo: r.repo, upstream: r.upstream, path: r.sourcePath },
        r,
      )), [selectedRows])
      const allShownPicked = shown.length > 0 && shown.every((r) => selected.has(r.kind + ':' + r.name))

      /** 按类别分组显示：MCP / Skill / 插件各一段，与宿主管理页的信息层级一致。 */
      const grouped = useMemo(() => {
        const order = ['mcp', 'skill', 'plugin']
        const map = new Map()
        for (const r of shown) {
          const k = r.kind || 'other'
          if (!map.has(k)) map.set(k, [])
          map.get(k).push(r)
        }
        return order.filter((k) => map.has(k)).map((k) => [k, map.get(k)])
      }, [shown])

      /**
       * 把同一上游仓库的多个 skill 合成一组（2026-12-18 用户要求）。
       *
       * 实测本机 219 条有上游的 skill 只分布在 35 个仓库里，其中 9 个是集合仓库：
       *   elementalsouls/claude-bughunter  68 个
       *   Dark-Night0/Claude-Red           51 个
       *   ajtazer/heckit                   25 个
       *   obra/superpowers                 15 个
       *   earthtojake/text-to-cad           9 个  ← cad / implicits / fea / pcb / render …
       * 它们**是一体的**：同一个仓库下的一组 skill，各自单改一个没有意义，
       * 面板上分散成 68 行反而看不出「这一整包落后了」。
       *
       * 归并键用**归一后的仓库坐标**，不是名字前缀 —— 名字不可靠
       * （claude-bughunter 里有 `hunt-*`、`offensive-*`、`meme-coin-audit` 混在一起）。
       * 只有「同上游 ≥2 个」才分组：单个的保持原样，不制造无意义的一行。
       */
      const skillGroups = useMemo(() => {
        const keyOf = (r) => {
          const raw = String(r.upstream || (r.repo ? `github:${r.repo}` : '') || '')
          const m = /^(?:github:)?\s*([\w.-]+\/[\w.-]+)$/i.exec(raw.trim())
          return m ? m[1].toLowerCase() : null
        }
        const byRepo = new Map()
        for (const r of shown) {
          if (r.kind !== 'skill') continue
          const k = keyOf(r)
          if (!k) continue
          if (!byRepo.has(k)) byRepo.set(k, [])
          byRepo.get(k).push(r)
        }
        // 只保留真正成组的（≥2）
        const out = new Map()
        for (const [k, list] of byRepo) if (list.length >= 2) out.set(k, list)
        return out
      }, [shown])

      /** 折起来的组（默认全展开：用户第一次看到的是明细，不是 9 个黑盒）。 */
      const [collapsedGroups, setCollapsedGroups] = useState(() => new Set())
      const toggleGroup = useCallback((repo) => {
        setCollapsedGroups((prev) => {
          const next = new Set(prev)
          if (next.has(repo)) next.delete(repo)
          else next.add(repo)
          return next
        })
      }, [])

      // ── 渲染 ──
      // 审计是否在跑，以 Host 的作业状态为准；本地 busy 只在它还没回来时兜底
      // （点了按钮、请求已发出、但 Host 快照还没刷新到这轮 —— 这个窗口很短）。
      // 「忙」有三个来源：审计在跑（Host）、升级在跑（Host）、本组件刚发出请求（本地兜底）。
      // 前两个才是跨挂载有效的判据，本地 busy 只覆盖「请求发出去了但快照还没刷到」这一小段。
      const auditing = jobRunning || busy === 'audit'
      const applying = upgrading || busy === 'apply' || busy === 'dryrun'
      // 进度文案：有总数才显示百分比，否则只显示已处理行数。
      // 254 秒里用户需要看到的正是「它还在动」。
      const auditLabel = auditing
        ? (job?.total > 0
            ? `检查中 ${job.done}/${job.total}`
            : (job?.elapsedMs > 3000 ? `检查中 ${Math.round(job.elapsedMs / 1000)}s` : '检查中…'))
        : '立即检查'
      const headParts = []
      if (auditing) {
        // 正在跑时副标题必须让位给进度 —— 否则写着「上次检查 21:37」而按钮
        // 写着「检查中」，两个时间点互相矛盾。
        headParts.push(job?.total > 0 ? `正在检查 ${job.done}/${job.total}` : '正在检查…')
        if (job?.elapsedMs > 0) headParts.push(`已用 ${Math.round(job.elapsedMs / 1000)} 秒`)
      } else if (status?.audited) {
        headParts.push(`上次检查 ${String(status.at || '').replace('T', ' ').slice(0, 19)}`)
        const actionable = (status.tally?.outdated || 0) + (status.tally?.blocked || 0)
        headParts.push(actionable > 0 ? `${actionable} 条需要处理` : '没有需要处理的')
      } else if (status) {
        headParts.push(status.hint || '还没有审计结果')
      } else {
        headParts.push('读取状态中…')
      }

      // 来源反查预算用尽时，必须**在面板上说一句**。否则「这一轮没轮到它」会
      // 被读成「市场里没有」—— 那正是用户报「市场里搜不到」的来源之一。
      // Host 旧版没有这两个字段，所以只在真正拿到数字时才显示。
      const srcQuota = (typeof report?.sourceLookupBudget === 'number'
        && typeof report?.sourceLookupsThisRun === 'number'
        && report.sourceLookupsThisRun >= report.sourceLookupBudget)
        ? report
        : null

      return h('div', { style: css.root },
        h('div', { style: css.head },
          h('div', { style: css.headRow },
            h('div', { style: css.title }, 'MCP 与 Skill 更新'),
            h('button', {
              style: css.btnPrimary,
              disabled: auditing || applying || busy !== null,
              onClick: () => void runAudit(false),
              title: auditing
                ? '审计正在 Host 侧运行，关掉面板或切会话都不会中断它'
                : (applying ? '升级正在进行，完成后会自动刷新' : '重新审计 MCP / Skill / 插件（命中缓存则不重复联网）'),
            }, auditLabel),
            h('button', {
              style: css.btn,
              disabled: auditing || busy !== null,
              onClick: () => void runAudit(true),
              title: '忽略缓存，重新查询所有上游（会消耗 GitHub 配额）',
            }, '强制'),
            // 停止当前审计（2026-12-18 用户要求：「停止功能包含的不止是停止更新
            // 还有检查」）。一轮全量审计实测 5–13 分钟，原来**没有任何中止路径**。
            //
            // 只在真的在跑时出现，且点了之后不假装已停 —— 中止是协作式的：
            // Host 在下一行开始前才可能停下，已发出的那几行要收尾（各有 90 秒
            // 硬超时）。所以这里只把 notice 写成「已请求」，按钮变成「停止中…」并
            // 保持禁用，真实状态继续靠那 1.5 秒一次的状态轮询去发现。
            jobRunning
              ? h('button', {
                  style: css.btnWarn,
                  disabled: cancelling,
                  onClick: () => void runCancel(),
                  title: '请求中止这一轮审计。正在跑的那几行会收尾，其余不再开始',
                }, cancelling ? '停止中…' : '停止')
              : null,
          ),
          h('div', { style: css.sub }, headParts.join(' · ')),
          // 自动更新开关：这一块以前完全缺失，所以「自动更新」在内核里通、在界面上
          // 没有入口 —— 用户只能看到「有更新」而永远等不到自动升级。
          h(AutoUpdateSwitch, {
            cfg: cfgState, cfgBusy, cfgError,
            onToggle: onToggleAutoUpdate,
          }),
          report !== null && counts.actionable > 0
            ? h('div', { style: css.headRow },
                h('button', {
                  style: css.btn,
                  disabled: busy !== null,
                  onClick: () => void runApply(null, true),
                  title: '只计算会动哪些行，不安装、不改任何文件（Host 侧的 dryRun 分支）',
                }, busy === 'dryrun' ? '试算中…' : '试运行'),
                h('button', {
                  style: css.btnPrimary,
                  disabled: busy !== null || applying || auditing,
                  onClick: () => void runApply(null, false),
                  title: applying ? '升级在 Host 侧进行中，关掉面板也会继续' : undefined,
                }, applying
                  ? (upgrade?.count ? `升级中（已用 ${Math.round((upgrade.elapsedMs || 0) / 1000)}s）` : '升级中…')
                  : `全部升级（${counts.outdated}）`),
                h('span', { style: { ...css.sub, marginLeft: 'auto' } }, '只升可代跑的，其余给命令'),
              )
            : null,
        ),

        error !== null ? h('div', { style: { ...css.err, margin: '8px 12px 0' } }, error) : null,
        srcQuota !== null
          ? h('div', { style: { ...css.sub, margin: '8px 12px 0', opacity: 0.85 } },
              `来源反查已用满本轮预算（${srcQuota.sourceLookupsThisRun}/${srcQuota.sourceLookupBudget}）。`
              + '标着「无法判定」的条目里有一部分其实是**这一轮还没轮到**，不是市场里没有 —— '
              + '调大 sourceLookupBudgetPerRun 或点「强制」再查一次。')
          : null,
        notice !== null ? h('div', { style: { ...css.ok, margin: '8px 12px 0' } }, notice) : null,

        // 批量工具栏：只有真的选中了东西才出现。常驻会吃掉本来就窄的侧栏。
        selectedRows.length > 0
          ? h('div', { style: css.batchBar },
              h('span', { style: css.batchCount }, `已选 ${selectedRows.length}`),
              h('button', {
                style: css.btn,
                disabled: busy !== null,
                onClick: () => selectShown(!allShownPicked),
                title: effCat === null
                  ? '全选当前筛选下的全部条目'
                  : `全选「${(catList.find((c) => c.id === effCat) || {}).label || effCat}」下的条目`,
              }, allShownPicked ? '取消本页' : '全选本页'),
              canApplySel.length > 0
                ? h('button', {
                    style: css.btnPrimary,
                    disabled: busy !== null || applying || auditing,
                    onClick: () => void runApply(canApplySel.map((r) => r.name)),
                    title: `批量升级这 ${canApplySel.length} 条（只有能代跑的进这一批，其余留在列表里给命令）`,
                  }, `更新 ${canApplySel.length}`)
                : null,
              h('button', {
                style: css.btn,
                disabled: busy !== null,
                onClick: () => void runBatchAction('toggle', selectedRows, { enabled: true }),
                title: '把选中项全部启用（skill 删掉 frontmatter 的 disable，MCP/插件写回 enabled）',
              }, '启用'),
              h('button', {
                style: css.btn,
                disabled: busy !== null,
                onClick: () => void runBatchAction('toggle', selectedRows, { enabled: false }),
                title: '把选中项全部停用（不删任何文件）',
              }, '停用'),
              // 批量「标为自研」：52 条无上游 skill 逐条点不成立（用户原话
              // 「有一小部分 skill 是自己的」，这个集合会持续存在）。
              // 只在选中项里确实有可标条目时才出现 —— 常驻一个灰按钮会让人
              // 误以为「我能标但没选中」。
              selfMadeSel.length > 0
                ? h('button', {
                    style: css.btn,
                    disabled: busy !== null,
                    onClick: () => void runBatchRecordSource(selfMadeSel),
                    title: `把选中项里 ${selfMadeSel.length} 条没有上游坐标的记录标为「自研/本机自有」`
                      + '（只在 kind 或 repo/path 为空时才允许；有坐标的条目会被跳过并单独报出来）',
                  }, `标为自研 ${selfMadeSel.length}`)
                : null,
              confirming === '__batch__'
                ? h('span', { style: { display: 'flex', gap: 4 } },
                    h('button', {
                      style: css.btnDanger,
                      disabled: busy !== null,
                      onClick: () => void runBatchAction(
                        'remove',
                        selectedRows.filter((r) => r.kind !== 'mcp'),
                        { confirm: true },
                      ),
                    }, `确认卸载 ${selectedRows.filter((r) => r.kind !== 'mcp').length}`),
                    h('button', { style: css.btn, onClick: () => setConfirming(null) }, '取消'),
                  )
                : h('button', {
                    style: css.btnDanger,
                    disabled: busy !== null,
                    onClick: () => setConfirming('__batch__'),
                    title: 'MCP 只能停用不能卸载（卸载要改 overall-mcp 的 registry.json，本插件不代改），所以这一批只卸载插件与 skill',
                  }, '卸载'),
              h('button', { style: css.btn, disabled: busy !== null, onClick: () => setSelected(new Set()) }, '清空'),
            )
          : null,

        report !== null
          ? h('div', { style: css.filterRow },
              ...[
                ['actionable', `待处理 ${counts.actionable}`],
                ['outdated', `可更新 ${counts.outdated}`],
                ['broken', `装了但坏了 ${counts.broken}`],
                ['blocked', `已封禁 ${counts.blocked}`],
                ['unknown', `无法判定 ${counts.unknown}`],
                ['market', `市场来源 ${counts.market}`],
                ['local-only', `本地自有 ${counts['local-only']}`],
                ['diverged', `本地领先 ${counts.diverged}`],
                ['current', `已最新 ${counts.current}`],
                ['all', `全部 ${rows.length}`],
              ].map(([key, label]) => h('button', {
                key,
                style: filter === key ? css.filterBtnOn : css.filterBtn,
                onClick: () => setFilter(key),
              }, label)),
            )
          : null,

        // 分类筛选行：与上面的状态筛选**正交**。点一个分类只看类内条目，
        // 再点一次退出。数字是该分类在**当前状态筛选下**的条数 —— 所以
        // 切状态时这些数字会变，这是对的：先筛状态、再筛分类。
        report !== null && catList.length > 1
          ? h('div', { style: css.catRow },
              h('span', { style: css.catLead }, '分类'),
              ...catList.map((c) => h('button', {
                key: c.id,
                style: effCat === c.id ? css.filterBtnOn : css.filterBtn,
                title: c.why || '按名字与描述归类（Host 侧 lib/categorize.js）',
                onClick: () => setCatFilter(effCat === c.id ? null : c.id),
              }, `${c.label} ${c.n}`)),
            )
          : null,

        h('div', { style: css.body },
          report === null
            ? h('div', { style: css.empty },
                h('div', null, '点「立即检查」盘点 MCP、Skill 与插件的更新情况。'),
                h('div', null, '审计只读：不会安装或改动任何东西。'),
              )
            : grouped.length === 0
              ? h('div', { style: css.empty }, '这个筛选下没有条目。')
              : grouped.map(([kind, list]) => h('div', { key: kind, style: css.group },
                  h('div', { style: css.groupHead },
                    h('span', null, KIND_LABEL[kind] || kind),
                    h('span', { style: css.pill }, String(list.length)),
                  ),
                  // skill 组内再按上游仓库折叠：同一仓库的那一堆是一体的，
                  // 分散成几十行会淹没「整包落后」这个真正该看到的结论。
                  // 非 skill、或该上游只有一个成员的，原样平铺。
                  (() => {
                    if (kind !== 'skill') return list.map((row) => renderRow(row))
                    const emitted = new Set()
                    const nodes = []
                    for (const row of list) {
                      const repo = (() => {
                        const raw = String(row.upstream || (row.repo ? `github:${row.repo}` : '') || '')
                        const m = /^(?:github:)?\s*([\w.-]+\/[\w.-]+)$/i.exec(raw.trim())
                        return m ? m[1].toLowerCase() : null
                      })()
                      const grp = repo ? skillGroups.get(repo) : null
                      if (!grp) { nodes.push(renderRow(row)); continue }
                      if (emitted.has(repo)) continue
                      emitted.add(repo)
                      const collapsed = collapsedGroups.has(repo)
                      const outdatedN = grp.filter((x) => x.state === 'outdated').length
                      const canUpd = grp.filter(canAutoOf)
                      nodes.push(h('div', { key: 'grp:' + repo, style: { marginBottom: 6 } },
                        h('div', {
                          style: {
                            display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer',
                            padding: '4px 6px', borderRadius: 4,
                            background: 'var(--dsw-alias-bg-secondary, rgba(127,127,127,0.10))',
                          },
                          onClick: () => toggleGroup(repo),
                          title: collapsed ? '展开这一组的明细' : '收起这一组',
                        },
                          h('span', { style: { opacity: 0.7 } }, collapsed ? '▸' : '▾'),
                          h('span', { style: { fontWeight: 600 } }, grp[0].repo || repo),
                          h('span', { style: css.pill }, `${grp.length} 个`),
                          outdatedN ? h('span', { style: css.pill }, `${outdatedN} 可更新`) : null,
                          // 整组更新：一次把组内**能代跑的**都交给 apply。
                          // bridge 的 names[] 本就支持批量，且人工触发不受
                          // autoApplyMax 限制（那个上限只约束定时任务）。
                          // 注意 busy 判断只能用组件级的 `busy`：`isBusy` 是
                          // renderRow 内部按行算的局部量，这里取不到。
                          canUpd.length
                            ? h('button', {
                                style: { ...css.btn, marginLeft: 'auto' },
                                disabled: busy !== null,
                                onClick: (e) => {
                                  e.stopPropagation()
                                  void runApply(canUpd.map((x) => x.name))
                                },
                                title: `把这一组里可代跑的 ${canUpd.length} 个一次更新`,
                              }, `更新整组 ${canUpd.length}`)
                            : null,
                        ),
                        collapsed ? null : h('div', { style: { paddingLeft: 12 } },
                          grp.map((r) => renderRow(r))),
                      ))
                    }
                    return nodes
                  })(),
                )),
        ),
      )

      /**
       * 渲染一行。
       * @param {object} row - 审计行。
       */
      function renderRow(row) {
        const stateColor = STATE_COLOR[row.state] || 'var(--dsw-alias-label-secondary, inherit)'
        // 判据只在 Host 算一次（actions.js 的 canAuto，用 update.js 的 isAutoShaped）。
        // 这里**不得**再看 autoKind —— auto='never' 不是 null，那正是「面板给按钮、
        // Host 静默丢弃」的成因。
        //
        // ⚠ 版本错配窗口：client.js 由宿主从磁盘下发（刷新页面即生效），而 Host 侧
        // index.js / lib/*.js 要重启 DSH 才换。于是「刷新了页面但没重启」时，
        // Host 返回的行里没有 canAuto，`row.canAuto === true` 会让**所有**更新按钮
        // 消失 —— 比原来的错更糟。所以 canAuto 缺失时必须回退，并标注「Host 未更新」。
        //
        // 回退用的是**白名单**，不是 `autoKind !== null`：那份判据正是本 bug 的成因
        // （auto='never' 不是 null）。白名单必须与 lib/update.js 的 isAutoShaped 逐字
        // 一致 —— gate 有一条静态判据盯着它们不漂移。
        const staleHost = row.canAuto === undefined
        const canAuto = canAutoOf(row)
        const canApply = row.state === 'outdated' && canAuto
        const canCommand = row.state === 'outdated' && !canAuto && row.command
        // 上游确有新版本，但既不能代跑也没有命令可转（本地 git checkout / 裸二进制）。
        // 必须给出可见说明，否则「点了没反应」会重演一次。
        const needsManual = row.state === 'outdated' && !canAuto && !row.command
        // 已经停用的行，按钮要写「启用」并传 enabled:true —— 否则点一下只是
        // 再写一次 disabled:true，用户看到的是「按了没反应」。
        const isOff = row.enabled === false
        // skill 也能开关（2026-12-12 前的判据里没有 'skill'，所以「关闭」按钮
        // 在 skill 行上从来不出现）。它的开关不写 profile patch，而是改
        // SKILL.md 的 frontmatter —— Host 侧 `toggle` 的 skill 分支负责落地。
        // 判据只需 row.dir：没有目录就没法写文件，那种行不给按钮。
        const canToggle = row.kind === 'skill'
          ? Boolean(row.dir)
          : (row.kind === 'mcp' || row.kind === 'plugin') && (isOff || row.entryId || row.kind === 'plugin')
        const canRemove = row.kind === 'plugin' || row.kind === 'skill'
        // `src` 必须比相似度先取：相似度要绑定到**即将被钉的那个仓库**。
        // 归一成裸 owner/repo，用于判断「这个相似度描述的是哪个仓库」。
        // 审计行里本来就带着来源结论（sourceVerdict/sourceUrl/sourceReason/
        // sourceSimilarity，48 条 found）。原来面板只认 `sources`——那是**手动点
        // 「来源」按钮**之后才有的一条本地 state，于是「记为上游」这个动作
        // 藏在一次点击后面，用户看到 48 条已知来源却无处可钉。
        // 这里把审计行摊成同一形状，手动查到的结果仍然优先覆盖它。
        const auditSrc = (() => {
          const v = row.sourceVerdict
          if (!v) return null
          return {
            verdict: v,
            reason: row.sourceReason || null,
            repo: bareRepo(row.repo) ? row.repo : (bareRepo(row.upstream) || null),
            // `path` 必须一起带出来：下面「标为自研」的判据用的是「有没有上游坐标」，
            // 而坐标是 repo **和** path 两个字段。只判 repo 会漏掉「repo 有、path 没有」
            // 那种半坐标（钉不住，但也确实有上游）。
            path: row.sourcePath || null,
            url: row.sourceUrl || null,
            similarity: typeof row.sourceSimilarity === 'number' ? row.sourceSimilarity : null,
            fromAudit: true,
          }
        })()
        const src = sources[row.name] || auditSrc
        // 相似度的来源必须是「要钉的那个仓库」，否则判据与事实不对应：
        // 拿 A 仓库的相似度去判 B 仓库该不该钉，是 2026-12-12 实测踩到的坑
        // （cli-anything：审计行指 craftos-dev/craftbot@0.56，
        //  find-source 重跑后指 HKUDS/CLI-Anything）。
        const pinRepo = bareRepo(src && src.repo) || bareRepo(row.upstream)
        const auditSimRepo = bareRepo(row.contentFingerprint?.repo || row.upstream)
        const srcSim = (() => {
          // ① 本轮 find-source 的结论优先：它描述的正是 src.repo。
          if (src && typeof src.similarity === 'number') return src.similarity
          // ② 审计行的相似度只有在「同一个仓库」时才能借用。
          const auditSim = typeof row.sourceSimilarity === 'number' ? row.sourceSimilarity
            : (typeof row.contentFingerprint?.similarity === 'number' ? row.contentFingerprint.similarity : null)
          if (typeof auditSim !== 'number') return null
          if (!pinRepo || !auditSimRepo || pinRepo !== auditSimRepo) return null
          return auditSim
        })()
        // 低于「同一份正文」门限才算灰区。没有相似度（没下载到上游正文、或
        // 相似度描述的是另一个仓库）时不算：那是「没比过」，不是「比过但不像」。
        const pinShaky = typeof srcSim === 'number' && srcSim < CONTENT_SAME_MIN
        const isBusy = busy !== null && busy.endsWith(row.name)

        return h('div', { key: row.kind + ':' + row.name, style: css.row },
          // 复选框：批量操作的入口。勾选状态存在组件级 Set 里（跨分类保留），
          // 不放进 row —— 审计行来自 Host，每次刷新都是新对象，存进去就丢了。
          h('input', {
            type: 'checkbox',
            style: css.check,
            checked: selected.has(row.kind + ':' + row.name),
            onChange: () => toggleSel(row),
            title: '选中这一条，用于批量停用 / 卸载 / 更新',
            'aria-label': `选中 ${row.name}`,
          }),
          h('div', { style: css.rowMain },
            h('div', { style: { display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 } },
              h('span', { style: css.name, title: row.name }, row.name),
              h('span', { style: { ...css.pill, color: stateColor, borderColor: stateColor } },
                STATE_LABEL[row.state] || row.state),
              // 分类角标：让「Host 把它归到哪一类」在行上直接可见，
              // 点分类 chip 之前就知道自己会看到什么。
              row.categoryLabel
                ? h('span', {
                    style: { ...css.pill, opacity: 0.8 },
                    title: row.categoryWhy || '按名字与描述归类（Host 侧 lib/categorize.js）',
                  }, row.categoryLabel)
                : null,
              row.managed === 'dsh-native' ? h('span', { style: css.pill }, '原生') : null,
              row.classification
                ? h('span', {
                    style: { ...css.pill, opacity: 0.85 },
                    title: CLASS_TITLE[row.classification] || '',
                  }, CLASS_LABEL[row.classification] || row.classification)
                : null,
              row.enabled === false ? h('span', { style: { ...css.pill, opacity: 0.7 } }, '已停用') : null,
              // skill 的「已停用」有两种成因，混成一个角标会误导：
              //   · disabled  → 我们（或用户）主动写的 disable-model-invocation，点「启用」即可回来；
              //   · invalid   → frontmatter 里有被宿主拒绝的旧键，整条被静默丢弃；
              //                 点「启用」修不了，必须手改文件。
              // no-frontmatter 同理（宿主根本不解析它）。这三种都要能看见。
              row.kind === 'skill' && row.invocationState
                ? (row.invocationState.state === 'invalid'
                    ? h('span', {
                        style: { ...css.pill, opacity: 0.9, borderColor: 'var(--dsw-alias-state-error, #e5484d)', color: 'var(--dsw-alias-state-error, #e5484d)' },
                        title: row.invocationState.reason || 'frontmatter 无效，宿主已丢弃这条 skill',
                      }, 'frontmatter 无效')
                    : row.invocationState.state === 'no-frontmatter'
                      ? h('span', {
                          style: { ...css.pill, opacity: 0.9 },
                          title: row.invocationState.reason || '没有 frontmatter',
                        }, '无 frontmatter')
                      : null)
                : null,
              // Host 侧代码没换（刷新页面不会重载 Host 模块）。这一行必须显式标注，
              // 否则用户看到的是「有的行有按钮、有的没有」，而原因无从得知。
              staleHost
                ? h('span', {
                    style: { ...css.pill, opacity: 0.85 },
                    title: 'Host 侧插件代码仍是旧版本（浏览器已刷新，但 index.js/lib 要重启 DSH 才重载）。此时按钮按旧逻辑推断，可能点了没反应。',
                  }, 'Host 未更新')
                : null,
              // 有更新但既不能代跑、也没有命令可转。旧行为是这一行给出「更新」按钮、
              // 点下去什么都不发生，所以角标必须显式，别让人以为本地已经是最新。
              needsManual
                ? h('span', {
                    style: { ...css.pill, opacity: 0.85 },
                    title: row.caveat || row.note || '这一类安装形态只能人工升级',
                  }, '需人工')
                : null,
            ),
            h('div', { style: css.meta },
              // 按 commit 判时，local 与 latest 不是同一度量，不能并列成「x → y」。
              row.basis === 'commit'
                ? (row.state === 'current'
                    ? `commit 已跟上上游 head（${String(row.latest || '').slice(0, 8)}）`
                    : `本地 commit → 上游 head ${String(row.latest || '').slice(0, 8)}…（无 release/tag，只能比 commit）`)
                : (row.state === 'outdated' || row.state === 'current'
                    ? `${row.local || '?'} → ${row.latest || '?'}`
                    : (row.local ? `本地 ${row.local}` : '未记录版本')),
              row.channel ? ` · ${row.channel}` : '',
              row.upstream ? ` · ${row.upstream}` : '',
              // 本地版本号与上游不是同一套命名（例如 pyproject 里的 0.1.0 对上
              // 游 tag 无意义）。不标出来，用户会以为“0.1.0 vs v2.1.0”是可比的。
              row.localVersionUnreliable ? ' · 版本号不可比（按 commit 判）' : '',
            ),
            // 实际描述：skill 来自 SKILL.md frontmatter（含块标量 `>` / `|` 与跨行引号），
            // MCP 来自服务自报的 about 或 bundle 的 locale/zh-CN.json。
            // 没有就**明说「无描述」** —— 空着会被读成「描述是空字符串」，
            // 而「作者没写」和「我们没取到」是两件不同的事，都要能看见。
            row.description
              ? h('div', { style: css.desc, title: row.description }, row.description)
              : (row.kind === 'skill' || row.kind === 'mcp'
                  ? h('div', { style: { ...css.desc, opacity: 0.55 } }, '无描述')
                  : null),
            row.note ? h('div', { style: { ...css.meta, whiteSpace: 'normal' } }, row.note) : null,
            src
              ? h('div', { style: { display: 'flex', alignItems: 'flex-start', gap: 6, ...css.meta, whiteSpace: 'normal' } },
                  h('span', { style: { flex: 1, minWidth: 0 } },
                    (() => {
                      // 184 条 market 行全部 `sourceUrl: null` —— 它们是从 workbuddy
                      // 的市场缓存里认出来的（「这个目录登记在市场里」），缓存没记
                      // 来源市场，所以**拼不出商品页**。原来这里会显示「已找到」，
                      // 让人以为点一下就能去看上游，其实是空信息。
                      // 现在：有可点的坐标就显示坐标，没有就显示 reason（含为什么没有）。
                      const loc = src.repo || src.registry || src.url
                      if (loc) return `来源：${loc}`
                      if (src.verdict === 'market') return '来源：市场（无商品页坐标）'
                      return `来源：${src.reason || '未知'}`
                    })()),
                  // 查到仓库 → 「记为上游」把它钉进 upstreams.json；
                  // 查不到 → 「标为自研」把「本来就没有上游」和
                  // 「我没查到」分开记下来。两种都只在有结论时出现。
                    pinShaky && pinning === row.name
                      ? h('span', { style: { display: 'flex', gap: 4, alignItems: 'center', flexWrap: 'wrap' } },
                          h('span', { style: { ...css.meta, whiteSpace: 'normal', flex: 1, minWidth: 0 } },
                            `匹配度 ${srcSim} 低于 ${CONTENT_SAME_MIN}：可能是另一个同名技能，钉错会拿它的正文覆盖本地文件。`),
                          h('button', {
                            style: css.btnDanger, disabled: busy !== null || isBusy,
                            onClick: () => {
                              setPinning(null)
                              void runRecordSource(row, {
                                repo: src.repo,
                                path: src.path ?? row.contentFingerprint?.path ?? null,
                                similarity: srcSim,
                                localSha: row.contentFingerprint?.localSha ?? null,
                                upSha: row.contentFingerprint?.upSha ?? null,
                                reason: src.reason ?? null,
                              })
                            },
                          }, '确认钉住'),
                          h('button', { style: css.btn, onClick: () => setPinning(null) }, '取消'),
                        )
                      : src.verdict === 'found' && src.repo
                        ? h('button', {
                            style: pinShaky ? css.btnWarn : css.btn,
                            disabled: busy !== null || isBusy,
                            onClick: () => {
                              // 灰区先只翻出一行风险说明，第二次点击才真钉。
                              if (pinShaky) { setPinning(row.name); return }
                              void runRecordSource(row, {
                                repo: src.repo,
                                path: src.path ?? row.contentFingerprint?.path ?? null,
                                // 相似度只是辅助说明；真正钉住内容的是 row.contentFingerprint 里的两个 sha（judge 那一轮已经下载过上游正文，这里不重复下载）。
                                similarity: srcSim,
                                localSha: row.contentFingerprint?.localSha ?? null,
                                upSha: row.contentFingerprint?.upSha ?? null,
                                reason: src.reason ?? null,
                              })
                            },
                            title: pinShaky
                              ? `匹配度仅 ${srcSim}（< ${CONTENT_SAME_MIN}），可能不是同一份技能：点一下先看风险，再点一下才真钉`
                              : `把 ${src.repo} 记为这个 skill 的上游（连同内容指纹），之后不必再反查`,
                          }, pinShaky ? '记为上游…' : '记为上游')
                    // skill-source.js 的 verdict 全集：found / market / local /
                    // no-match / unknown / ambiguous / unreachable / too-short。
                    // `local` 是 sidecar 已标注本机自有 —— 同样该钉下来，
                    // 否则每轮都白跑一次反查。
                    // **有上游坐标的行不得出现「标为自研」。**
                    //
                    // `SELF_MADE_VERDICTS` 里的 `unknown` 含义是「查了但没定下来」，
                    // 不是「确认没有上游」。可这一行如果已经带着 repo+path（`diverged`
                    // 与部分 `unknown` 都是这样），点下去就会把「本机自有」写进 sidecar，
                    // 从此这条再也不会去查上游 —— 用一个假结论换掉一个待查状态。
                    // 判据用「有没有坐标」而不是「state 是什么」：state 还会加，坐标是硬的。
                    // 判据与批量按钮共用 canMarkSelfMade：两处写两份必然漂移，
                    // 漂移的表现是「单条点不了、批量却能标」（或反过来），而不是崩溃。
                    : canMarkSelfMade(src, row)
                      ? h('button', {
                          style: css.btn,
                          disabled: busy !== null || isBusy,
                          onClick: () => void runRecordSource(row, {
                            kind: 'self-developed',
                            reason: '没有找到上游，人工确认是本机自有',
                          }),
                          title: '标为「自研/本机自有」：之后不再反复反查，也不再显示成「来源未知」',
                        }, '标为自研')
                      : null)
              : null,
          ),
          h('div', { style: css.actions },
            canApply
              ? h('button', {
                  style: css.btnPrimary, disabled: busy !== null || isBusy,
                  onClick: () => void runApply([row.name]),
                  title: row.command || '',
                }, isBusy ? '…' : '更新')
              : null,
            canCommand
              ? h('button', {
                  style: css.btn, disabled: true, title: row.command,
                }, '手动')
              : null,
            row.kind === 'skill'
              ? h('button', {
                  style: css.btn, disabled: busy !== null || isBusy,
                  onClick: () => void runFindSource(row),
                  title: '查这个 skill 从哪来（sidecar → frontmatter → GitHub 代码搜索）',
                }, src ? '重查' : '来源')
              : null,
            canToggle
              ? h('button', {
                  style: css.btn, disabled: busy !== null || isBusy,
                  onClick: () => void runToggle(row, !isOff),
                  title: isOff
                    ? (row.kind === 'skill'
                        ? '重新启用（删掉 SKILL.md 里的 disable-model-invocation，下一次技能目录刷新即恢复）'
                        : (row.entryId ? '重新启用（写回 enabled）' : '重新启用'))
                    : (row.kind === 'skill'
                        ? '停用（往 SKILL.md 写 disable-model-invocation: true；不删除任何文件，用户仍可显式加载）'
                        : '停用（不删除；MCP 会从 loader 摘掉，重启后不再拉起）'),
                }, isOff ? '启用' : '停用')
              : null,
            canRemove
              ? (confirming === row.name
                  ? h('span', { style: { display: 'flex', gap: 4 } },
                      h('button', {
                        style: css.btnDanger, disabled: busy !== null || isBusy,
                        onClick: () => void runRemove(row),
                      }, isBusy ? '…' : '确认'),
                      h('button', {
                        style: css.btn, onClick: () => setConfirming(null),
                      }, '取消'),
                    )
                  : h('button', {
                      style: css.btnDanger, disabled: busy !== null,
                      onClick: () => setConfirming(row.name),
                      title: row.kind === 'skill' ? '改名归档（可恢复），不是删除' : '卸载 bundle',
                    }, '卸载'))
              : null,
          ),
        )
      }
    }

    return {
      // 只需 `slots`：`sidebar.panellist` 与 `main` 都是**槽名**，不是服务；
      // 注册它们只要求 slots 可用（参考 dsh-overall-mcp 的 `inject = ["slots"]`）。
      // 多写不存在的服务名会让 apply 直接抛错、整块面板不渲染。
      // `sidebarRight*` 是右侧栏 chip 用的，保留但它们缺失时不应阻止主面板。
      inject: ['slots', 'sidebarRightTabs', 'sidebarRight'],
      apply(ctx) {
        const openPanel = () => {
          try {
            ctx.sidebarRight.openTab(TAB_KIND)
          } catch (error) {
            console.warn('[auto-update] openTab failed:', error)
          }
        }

        // 面板类型：右侧栏按 kind 打开。`title` 是 chip 上显示的名字。
        ctx.effect(
          () => ctx.sidebarRightTabs.register({
            id: TAB_ID,
            kind: TAB_KIND,
            priority: 'extension',
            title: () => 'MCP 与 Skill 更新',
          }),
          'auto-update: right sidebar tab type',
        )

        // 面板主体。key 必须等于上面注册的 id。
        ctx.slots.inject('sidebar.right.pane.tab', () => ctx.slots.register({
          name: 'sidebar.right.pane.tab',
          key: TAB_ID,
        }, (props) => h(PanelBoundary, null, h(AutoUpdatePanel, props))))

        // ── 左栏入口（用户 2026-12-11 要求）─────────────────────────────
        //
        // 原来只有会话头部的一个小按钮和侧栏底部的一条，用户报「太小了，也不
        // 明显」。宿主自己的「自动化任务/上下文洞察/记忆系统/免费搜索」都在左栏
        // 的 `sidebar.panellist` LIST 槽里，所以这里也走那条路：一行图标 + 文字，
        // 位于工作区列表**上方**。
        //
        // `order: 0` 让它排在「自动化任务(10)/记忆系统」之前，也就是紧跟在会话区
        // 下面、工作区上面的位置。宿主按 order 升序排，同号顺序不保证，所以不和
        // 内置项抢同一个 number。
        ctx.slots.inject('sidebar.panellist', () => {
          const off = ctx.slots.register({
            name: 'sidebar.panellist',
            id: PANEL_ID,
            order: 0,
            // 纯字符串而不是 locale 函数：本 bundle 没有 locale 命名空间，
            // 经命名空间解析会渲染成 key 本身。
            label: 'MCP 与 Skill 更新',
          }, PanelGlyph)
          return typeof off === 'function' ? off : () => {}
        })

        // ── 工作区上方的显眼入口（用户 2026-12-11 第二次要求）──────────
        //
        // 第一版只注册了 `sidebar.panellist`：那是**图标行**，在 264px 宽的侧栏里
        // 是 16px 的字形 + 12px 文字，和宿主自己的「插件 / 自动化任务 / 记忆系统」
        // 混在一列里 —— 用户的原话是「太小了，也不明显」。
        //
        // `sidebar.session.action` 是**新建会话那一行的 HOC**，位置在滚动区
        // （工作区列表）**之上**，宽度是整条侧栏。挂在这里的按钮是真正意义上
        // 「工作区上面」的入口，而不是挤在图标堆里。
        //
        // 这个槽是 hoc 类型：占位者收到宿主的 `children`（新建会话按钮本体），
        // 必须把它原样交回去，自己只做装饰。
        //
        // ⚠ **必须包一层纵向 flex 容器，不能直接返回数组**。宿主那个容器
        // （`SidebarRoot.module.css` 的 `.newSessionRow`）是
        // `display:flex; align-items:center; gap:6px` 的**横向**行，数组的两个
        // 子节点会并排：入口按钮和「新建会话」各占半行，文字被挤断。
        // 2026-12-11 就是这么渲染出来的，改成下面这层 column 才正常。
        ctx.slots.inject('sidebar.session.action', () => {
          const off = ctx.slots.register({
            name: 'sidebar.session.action',
            id: PANEL_ID,
          }, (props) => {
            const wide = props?.wide !== false
            // 宿主把占位者的返回值整个塞进 `.newSessionRow`，而那是
            // `display:flex; align-items:center; gap:6px` 的**横向**行。
            // 直接返回数组会让入口按钮和「新建会话」并排挤在半行里 —— 于是包一层
            // 纵向容器：外层占满行宽、内层上下叠放，入口在上面、新建会话在下面。
            return h('div', {
              key: 'au-entry-wrap',
              style: { display: 'flex', flexDirection: 'column', gap: 6, flex: '1 1 auto', minWidth: 0 },
            },
              h('button', {
                type: 'button',
                style: wide ? css.btnLarge : { ...css.btnLarge, padding: '6px 0' },
                onClick: openPanel,
                title: '检查并更新已装的 MCP 与 Skill',
              }, wide ? 'MCP 与 Skill 更新' : '更新'),
              props?.children ?? null,
            )
          })
          return typeof off === 'function' ? off : () => {}
        })

        // 中栏宽页。key 必须与上面 LIST 的 id 逐字一致 —— 不一致时点图标
        // 什么都不会发生，且**不报错**（最容易误判成「没装上」）。
        ctx.slots.inject('main', () => {
          const off = ctx.slots.register({ name: 'main', key: PANEL_ID },
            () => h(PanelBoundary, null, h('div', { style: css.page }, h(AutoUpdatePanel, {}))))
          return typeof off === 'function' ? off : () => {}
        })

        // 会话头部保留一个快捷入口（不占对话区），但不再是唯一入口。
        ctx.slots.inject('conversation.session.header.utilities', () => ctx.slots.register({
          name: 'conversation.session.header.utilities',
          id: TAB_ID,
          order: -4,
          label: () => 'MCP 与 Skill 更新',
          inject: () => ({ openAutoUpdatePanel: openPanel }),
        }, (props) => h('button', {
          style: css.btn,
          onClick: () => props.openAutoUpdatePanel?.(),
          title: '打开 MCP 与 Skill 更新面板',
        }, 'MCP 与 Skill 更新')))
      },
    }
  },
})
