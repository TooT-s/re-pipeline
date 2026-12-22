# 本地自有插件的 0.3.0 兼容性评估与改造

宿主：**DSH 0.3.0-rc.4**（`resources/runtime/primary-runtime/runtime.json` → `desktopVersion`）。
评估对象：profile `desktop` 里以 `link:` 挂载的 6 个本地包（实体都在本工作区）。
结论先行：**没有一个本地插件需要为 0.3.0 改接口**；但兼容性**验证手段本身**有两个缺陷会让
人误判成「不兼容」，已修复并加了门禁。

## 一、判定依据：接口有没有变

`@local/*` 只用四个接口：`ctx.tools.register` / `ctx.inject` / `ctx.get` / `ctx.effect`。
逐个在 asar 里核对 0.3.0-rc.4 的实际实现：

| 接口 | 0.3.0-rc.4 实测 | 结论 |
|---|---|---|
| `cordis@4.2.1` `lib/index.js` | `inject` 出现 **42 次** | 存在 |
| `dsh-tools` `lib/index.js` (39356B) | `schemas` **0 次**、`definitions` **0 次**、`getAll` **10 次** | 旧的两参探测会落空，但插件已按此适配 |
| `register(tool)` | **单参** | 本地插件已全是单参 |
| `getAll(scope)` | scope 缺省合法（"omitted reads only the unscoped selection"） | 调用方式正确 |

`@local/dsh-audit-cold` 是唯一真正踩过 `tools.register` 契约变化的，改动已在仓库里：
`v3/out/plugin/index.js:1704-1716` 改成 `getAll()` → `schemas()` → `definitions()` 的探测链，
`index.js:3640-3643` 四处改单参，`index.js:3581` 注释记录 0.3.0 会静默丢弃 `{ when }`。
`v3/out/plugin/test/compat-030.test.mjs` 把这五条钉住，**121 个测试全绿**。

官方升级指南（asar 内 `dsh/node_modules/@deepseek-ai/dsh/docs/upgrade-guide/`）在
`v0.2.2-rc.5 → v0.3.0-rc.4` 区间只有 6 条主题，**没有一条触及上述接口**：
`client-ui-rewind-removed`、`cua-bundle-retired`、`chat-tools`、`computer-use-skill`、
`cua-default-enabled`、`cua-native-cleanup`。

## 二、六个本地包的实测

| 包 | 形态 | 结果 |
|---|---|---|
| `@local/dsh-audit-cold` 3.0.12 | `v3/out/plugin` | 121 测试全绿 |
| `@local/dsh-host-crash-guard` 1.1.0 | `plugins/dsh-host-crash-guard` | `smoke.mjs` → `RESULT: ALL PASS` |
| `@local/dsh-auto-update` 0.2.0 | `plugins/dsh-auto-update` | 4 工具注册成功，审计出数；bridge 在真实宿主上通 |
| `@local/context-mode-mcp` 1.0.0 | `plugins/context-mode-mcp` | 仅 `cordis.patch.yml`，insert 一个 `dsh-mcp-client` |
| `@local/xerj-mcp` 1.0.0 | `xerj-mcp-bundle` | 同上；`xerj_status` 报 8.13.0 / health green |
| `@local/re-stack-mcp` 1.0.0 | `re-stack-mcp-bundle` | 同上；`stack_list` 返回全部后端 |

三个 patch-only bundle 依赖的配置键在 `dsh-mcp-client@0.3.0-rc.4`（118389B）里全部存在：
`serverName`×58、`transport`×59、`failOnStartupError`×3、`command`×8、`args`×24、`env`×10、`stdio`×7。

全量扫描 `tmp/compat-full-scan.mjs`（27 包）：**blocked 2 / ok 25**。这两个都不是本地代码：
`dsh-ops@0.5.7`、`dsh-overall-mcp@1.0.11`，而且都已在
`~/.dsh/profiles/desktop/cordis.patch.yml` 里 `disabled: true`。

## 三、真正要改的是「验证手段」，不是插件

### 缺陷 1：诊断探针路径写死，任何一次 smoke 都会覆盖宿主证据

`plugins/dsh-auto-update/index.js` 的 `__probe()` 把「这一代代码是否加载、bridge 是否挂上」
写到固定路径 `~/.dsh/auto-update/bridge-probe.json`。而 `smoke.mjs` 用**假 ctx**（没有
`inject`/`webServer`/`fiber`）驱动 `apply()`，于是它写下的 `hasInject:false` 与宿主无关，
却覆盖了宿主的真实证据。

### 缺陷 2：探针不自证来源，测试与宿主的证据在文件里一字不差

两种情况写出的 JSON 只有 `pid`/`at` 不同，读的人无法分辨「测试替身不完整」与
「宿主缺少该能力」。

两者合起来，在本次升级核查中造成了一次**完整误诊**：读到的
`{"hasInject": false, "error": "ctx.inject is not a function"}` 被当成「0.3.0 删掉了
`ctx.inject`」；而同一时刻真实宿主上
`POST http://127.0.0.1:3478/api/dsh-auto-update/status` 返回 **200** 与真实数据，
对照 `POST .../__nope__` 返回 **401 unauthorized** —— bridge 一直是通的。

### 改法

```js
// plugins/dsh-auto-update/index.js
const PROBE_FILE = process.env.DSH_AU_PROBE_FILE
  || join(homedir(), '.dsh', 'auto-update', 'bridge-probe.json')
const PROBE_ORIGIN = process.env.DSH_AU_PROBE_FILE ? 'test' : 'host'
// 探针内容新增 origin + 写者身份（execPath / ppid / argv1）
```

```js
// plugins/dsh-auto-update/smoke.mjs
process.env.DSH_AU_PROBE_FILE = ... ?? '…/tmp/bridge-probe.smoke.json'
console.log('=== 测试替身（非宿主）：没有 inject / webServer / fiber ===')
```

即：路径可重定向、探针自证来源、测试默认不碰宿主文件、日志自带横幅。

### 缺陷 3（做第二次修正时才发现）：`origin` 只证明「有没有设环境变量」

第一次改完我读回宿主探针文件，看到 `origin:"host"` 就以为拿到宿主证据了 ——
再查 pid 才发现 **57500 已经退出**，那是我自己一个不带 `DSH_AU_PROBE_FILE` 的
插桩脚本写的。也就是说 `origin` 只回答「这个进程设了那个变量吗」，
**不回答「这个进程是不是宿主」**。于是再补三个字段：`execPath`（区分 Electron
宿主与裸 node）、`ppid`、`argv1`，让「写者是否仍在」可以反查。

## 四、门禁（否则下次同样会误诊）

`tmp/gate_auto_update_probe_isolation.py`，fast 档 4.0s，已登记进
`tmp/gates.json`（settled 84 条）与 `tmp/run_all_gates.py` 的 `ORDER`。

它不只 grep 源码，而是**行为对照**：起子进程用假 ctx 跑 `apply()`，分别在
不设/设置 `DSH_AU_PROBE_FILE` 两种条件下断言落点与 `origin`。并且：

- **不污染被测证据**：子进程的 `USERPROFILE`/`HOME` 指向临时目录，另断言真实
  `bridge-probe.json` 的 `(mtime, size)` 未变；
- **三个变异体都被杀**：`hardcoded-path`（路径不可重定向）、`no-origin`（不自证来源）、
  `no-writer-id`（不记写者身份），实测 `--all-mutations` →
  `所有 3 个变异体均被杀 / PASS 3 FAIL 0`。

`tmp/gate_manifest_check.py` → **PASS 11 / FAIL 0**。这个自检在我忘记把新 gate 登记进
`ORDER` 时确实报了 `[FAIL] C4 盘上的都已登记 ORDER 漏=['auto_update_probe_isolation']`，
说明判据有效。

## 五、必须写明的一条限制

**运行中的宿主仍在跑旧代码。** 探针文件 mtime `16:45:37` 早于 `index.js` 的 `17:07:36`，
而宿主替换已装包的 JS 模块代需要重启。所以：

- 改造**已在源码与门禁层面完成并验证**（smoke 实测不再覆盖宿主文件、三个变异体被杀）；
- 但「运行实例已用新代码」**尚未成立**，重启后才成立。当前 bridge 的 200 响应
  来自旧代码——它本来就正常，与本改造无关。

那条被污染的 `bridge-probe.json` 已删除，权威结论改记在
`~/.dsh/auto-update/bridge-live-evidence.json`（含阳性/阴性对照）。删而不是留，
是因为它带着一个**已退出的 pid 57500** 且没有 `execPath`，任何人再读都会重犯同一个误判。

## 六、另一处顺手修正

`reports/dsh-upgrade-plan-030rc4.md` 的升级命令写的是 `dsh plugin … install`，
但 `dsh plugin` 把参数原样转发给 pnpm，pnpm 的 `install` 不接受位置包规格，必须用 `add`。
已改（两处）。

## 七、改造过程中连带修掉的三个自家缺陷

这三条都不是 DSH 版本问题，而是**本仓库的验证工具自己的毛病**，且每一个都会
制造假信号。按发现顺序：

### 7.1 `gate_count_claims.py` 用文件大小判断「草稿是否已交付」

原判据是 `if _a.strip() != _b.strip() and len(_a) < len(_b)` 才把
`tmp/agent-text-audit/AGENTS.slim.md` 纳入检查。当时 AGENTS.md 与草稿**恰好都是
12596 字节**，`12596 < 12596` 为假 → 跳过。我给 AGENTS.md 加了 65 字节后
（12661 > 12596），条件翻成真，于是一份早已交付、数字冻结在「44 条 / 81 条」的
副本被拉进检查，凭空造出 2 条 FAIL。gate 自己的注释（`:31-32`）就写明不该查它。

改成由内容决定：AGENTS.md 里若已有 slim 的出处标记
`Slimmed from the classified original`，即说明草稿已交付，不再检查它。
双向验证过：当前状态 → 不检查（正确）；把该标记从 AGENTS.md 去掉再算 → 仍会检查
（没有把判据改瞎）。

### 7.2 新 gate 的输出形态不被 runner 的 `classify()` 认

我第一版只印中文 `GREEN — …` / `RED: …`，runner 判成 `CRASH 没有可判定的结论行`。
`classify()` 只认 R2（`PASS n … FAIL n` 带数字）或 R5（行首 `PASS|FAIL|SKIP|通过|失败`）。
后果不是「绿变红」，而是**把真结论压成 CRASH** —— 于是「判据跑了且不通过」与
「判据没跑」在报表上完全等价，正是本仓库明令禁止的语义混淆。
两份输出都补了 `PASS n  FAIL n` 汇总行。

### 7.3 `subprocess.run` 未指定编码，读线程被 GBK 打死

在 Windows 上子进程输出含中文，默认 GBK 解码抛 `UnicodeDecodeError`，
`_readerthread` 直接崩，真实输出被吞。已显式 `encoding="utf-8", errors="replace"`
并给子进程设 `PYTHONIOENCODING=utf-8`。

## 八、最终状态

| 检查 | 结果 |
|---|---|
| `tmp/gate_auto_update_probe_isolation.py`（直跑） | `GREEN — 探针可隔离，且能自证来源` / `PASS 3 FAIL 0` |
| `--all-mutations` | `所有 3 个变异体均被杀` / `PASS 3 FAIL 0` |
| `tmp/gate_manifest_check.py` | `PASS 11 FAIL 0` |
| `tmp/run_all_gates.py`（默认 fast 档） | `跑完 46 个：GREEN 46 / 非绿 0` |
| `tmp/gate_count_claims.py` | `PASS 4 FAIL 0`（含阳性对照） |

台账 `tmp/gates.json`：**84 条**（fast 47 / medium 23 / slow 14），
由 `tmp/build_gate_manifest.py` 重建，`cost`/`deps` 均已声明
（`MANUAL_COST` 记 0.3s 实测、`MANUAL_DEPS` 记 index.js + smoke.mjs + 自身）。
AGENTS.md 的计数声明同步为 84 / fast 47，并注明 `skill_description` 属 OPTIONAL、
默认档实跑 46 条 —— 这个差值是既有的设计，不是本次引入的。

