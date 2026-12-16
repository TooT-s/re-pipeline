# 自动更新能做什么、不能做什么（2026-12-10 实测）

这篇文档只讲边界。每一条都对应一次真实运行留下的收据或对照实验，
没有一条是设计推演。

## 0. 一句话结论

| 类别 | 无人值守能升？ | 真实机制 |
|---|---|---|
| **MCP（uv / npm）** | ✅ 能 | 先结束占用进程再重试，成功率高 |
| **MCP（plugin-manager / bundle）** | ❌ 不能 | 同插件，受 HMR 事务限制 |
| **插件（plugin-manager）** | ⚠️ 有条件 | 见 §3：HMR 热重载后失败，排队等干净上下文 |
| **skill（skillhub-zip）** | ⚠️ 仅限市场来源 | 见 §4：280 个里只有 21 个有 market 元数据 |
| **skill（GitHub / 手工放入）** | ❌ 不能 | 见 §4：0/280 带 `repository` frontmatter |

## 1. MCP：必须「先杀进程再升级」

Windows 实测（uv / semble 0.8.0 → 0.9.0）：

- MCP server 由宿主**按需拉起**。杀掉 pid 12624 后 **0.8 秒**内 pid 5412 已重生。
- 运行中的 `.exe` **既不能删也不能改名**，`Rename-Item` 报
  `The process cannot access the file because it is being used by another process`。
  所以 uv 的 `failed to remove file ... (os error 32)` 是必然结果，不是网络问题。
- 单次 `uv tool upgrade` 必然失败；「kill → 立刻 upgrade」循环 **第 3 次**通过，
  随后 MCP 进程自动重生（新 pid），用户无感知。

实现：`runPackageCommand()` 重试 4 次，每次先把占用者清掉
（`releaseExecutableLocks()`，只杀路径匹配 `\uv\tools\` / `\npm\` 的同名进程，
绝不按名字模糊杀）。

## 2. `uv tool upgrade` 的假成功

对用 `==X.Y.Z` 精确版本装过的工具，uv 回：

```
Nothing to upgrade
hint: `semble` is pinned to `0.8.0` (installed with an exact version pin);
      reinstall with `uv tool install semble@latest` to upgrade to a new version.
```

退出码 **0**。只信 exit code 会每轮记一条 `ok:true` 而永远升不上去 ——
比失败更糟：失败有告警，假成功只留一条漂亮收据。

实现：`detectNoop()` 识别这类文本，改写成 `uv tool install <name>@latest` 再跑一次
（这是唯一能解开版本钉的形态）。实测 0.8.0 → 0.9.0 通过，
`attemptLog = [{attempt:1,noop:true},{attempt:2,via:'unpin',ok:true}]`。

## 3. 插件：HMR 事务会挡下定时轮

宿主 `runExclusive` 用 `AsyncLocalStorage` 判嵌套：

```js
runExclusive(op) {
  if (this.executing.getStore()) return Promise.reject(
    new Error('HMR transactions cannot be nested'))
  ...
}
```

而 ALS 的 context **会穿过 `setTimeout`**（实测：`run()` 里起的 timer 回调
`getStore()` 仍返回 `true`，`run()` 之外返回 `undefined`）。所以：

- 插件的 `apply()` 若在 HMR 热重载事务里被调用 → 定时轮继承该 store →
  `updateBundle` 一律被拒。
- 收据证据（同一目标、同一天，唯一变量是上下文）：

| 时刻 | 触发者 | 结果 |
|---|---|---|
| 22:25:31 | 定时轮 | `ok:false, blockedBy=hmr-nesting` |
| 22:31:37 | 工具调用 | `ok:true, 0.5.64→0.5.65, ms=63435` |

**为什么不能「剥离上下文」**：`AsyncResource` 必须在 ALS 域**之外**预先构造才有效
（在域内 `new` 会继承父 store）。而 `DETACHED_RESOURCE` 是模块加载时构造的 ——
插件被 HMR 重载时，**模块加载本身就在事务内**，所以它一样是脏的。
证据：新代码装载后（收据里出现 `blockedBy=hmr-nesting` 这个新字段），
22:25:25/31/36 三条**依然**全部失败。

**现在的做法：承认它，排队等干净上下文。**

1. 定时轮遇到 `hmr-nesting` → 写进 `$DSH_HOME/auto-update/pending.json`
2. 下一次 `auto_update_apply(confirm:true)`（工具调用上下文是干净的）顺手补做
3. `auto_update_report` 无条件报出 `pending`，不让它无声消失

实测闭环：`pendingCleared: 1` 出现在 22:35:31 的 workbuddy 升级结果里。
**所以「无人值守」的真实形态是：检测无人值守，执行在下一个干净时机。**
重启 DSH 后 `apply()` 在启动期装载（不在 HMR 事务里），定时轮也能直接成功。

## 4. skill：市场覆盖率的诚实数字

「市场里搜不到」有两个不同的成因，不能混：

**① 本地目录名带后缀**。`agent-browser__skillhub` 这种目录名直接拿去搜会 0 命中，
剥掉 `__skillhub` 后 **7/8** 命中。插件的 `collectSkills()` 早已优先用
sidecar 里的 `slug` 而不是目录名，所以这条不影响自动更新。

**② 本来就不在市场里**。用 270 个真实 skill 名逐个搜（SkillHub）：

| 结果 | 数量 | 占比 |
|---|---|---|
| 精确命中 | 23 | 38% |
| 只有模糊相似名 | 8 | 13% |
| 完全 0 命中 | 29 | 48% |

样本 60 个。真实审计里 283 个 skill 的分布更直白：

```
skill/current = 17    skill/local-only = 264    skill/unknown = 2
```

**264 个 local-only 的定义是「无版本、无上游仓库（手工放入或来源元数据缺失）」** ——
它们不是「市场搜不到」，而是**从来没有上游版本可比**。指望自动更新它们等于
要求插件去猜一个不存在的仓库。

要升级这类 skill 只有手工路线：重下 GitHub 仓库或重新放入。
`frontmatter` 里带 `repository:` 的 skill 数 = **0/280**，
所以「走 GitHub releases 自动升级 skill」在本机没有数据基础，不实现。

## 5. 已知坏版本封禁

`bad-versions.json` 机制：`rust-anything 5.2.0` 的 Windows 平台二进制
（`rust-anything-win32-x64`）从未发布，`npm i -g` 会 exit 0 并删掉旧 exe
→ MCP 起不来。这条已封禁，`heldByBlocked` 里持续报出。
上游修好后删掉对应条目即可恢复。

## 6. 判据与门禁

`tmp/gate_auto_update.mjs`，**GATE PASS pass=156 fail=0**（2026-12-10）。

新增用例全部带阳性 + 阴性对照，因为「工具坏了」与「它说不需要」在证据上等价：

- 锁冲突：阳性=报 `in-use` 且 `attempts>1`；阴性=非锁失败**只跑 1 次**
- 假成功：阳性=`Nothing to upgrade` 被判出并改写；阴性=6 种真实/报错输出都不误判
- HMR：阳性=标 `hmr-nesting` 且 hint 给出解法；阴性=普通 404 不被误标
- ALS：①守护存在 ②真的剥掉 ③不污染父域，三条同时成立才算过
- pending：阳性=同 name 只留一条且 `tries` 递增；阴性=`to` 不匹配时不清

## 7. 还没做的

- `plugin-manager` 类 MCP（bundle 形态）与插件共用 `updateBundle`，同样受 §3 限制
- skill 的 GitHub 路线未实现（§4：本机 0/280 有 `repository`）
- `dsh-connect-workbuddy` 等 @local link: 目录形态永远 `auto:never`（只给命令）
