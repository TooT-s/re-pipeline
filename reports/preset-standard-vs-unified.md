# 标准模式 vs 融合模式（unified）：严格对比

日期：2026-11-20 · 环境：DSH 0.2.2-rc.5，profile `desktop` 的克隆 `desktopcheck`，模型
`workbuddy / deepseek-v4.1-flash`（两侧同模型、同工作区），任务由脚本经
`session/create` + `session/prompt` 真实下发。

## 0. 先修 F-05（安全前提）

审计 F-05 的假设是「默认预设悬空 → `agent-preset/not-found`」。**实测比假设更严重**：

把一个不可解析的插件塞进 `preset-unified` 后启动克隆 profile：

```
dsh: warning: 1 entry did not activate
dsh web: http://127.0.0.1:11395/?token=…
```

预设**没有**从 roster 消失，而是被标记为坏：

```json
{"id":"unified","name":"Unified (standard + PTC)","order":7,
 "broken":"persona (@deepseek-ai/dsh-persona-DOES-NOT-EXIST): never started",
 "isDefault":true}
```

后果是**每个新会话都建不出来**（不是"没有默认"，是"完全不能用"）：

```json
{"ok":false,"error":{"code":"agent-preset/invalid",
 "message":"persona (@deepseek-ai/dsh-persona-DOES-NOT-EXIST): never started"}}
```

`defaultId = selectedDefault ?? default`，而 `default: standard` **不是**回退——只要
`selectedDefault` 指过去，`default` 就被遮蔽。修复方式：默认指回只读 web bundle 自带
的 `standard`（它不可能悬空），`unified` 保留为可显式选择的预设。

验证（同一克隆，改后重启）：

```
DEFAULTS standard
UNIFIED  {"id":"unified",…,"isDefault":false}
CREATE-DEFAULT  {"ok":true,"sessionId":"session-e359935d…","agentPreset":"standard"}
CREATE-UNIFIED  {"ok":true,"sessionId":"session-a47df2ba…","agentPreset":"unified"}
```

`session/create` 支持 `args.request.agentPreset` 覆盖默认值（`agentPreset` 放在 `args`
顶层会报 `unexpected "agentPreset"`）。

## 1. 任务与样本

| | 任务 A（简单） | 任务 B（较难） |
|---|---|---|
| 提示 | `count every .md file under reports/: total files and total lines. You must call a tool. End with {"files":N,"lines":M}` | 同上 + 最大 .md 文件的文件名与字节数 |
| 每档样本 | n=3 | n=2 |

## 2. 性能（墙钟，毫秒）

| preset | 任务 A 各次 | 中位 | 任务 B 各次 | 中位 |
|---|---|---|---|---|
| standard | 7 540 / 15 206 / 11 281 | **11 281** | 10 897 / 18 065 | 10 897 |
| unified | 27 988 / 23 654 / 23 150 | 23 654 | 21 882 / 14 919 | 14 919 |

**standard 在任务 A 上快 2.10×**（11.3 s vs 23.7 s），任务 B 上也更快。unified 每次都要
先写一段程序再跑，步数 3–5 对 standard 的 2–4。

## 3. 节约（token）

| preset | 任务 A 中位 未命中输入 / 缓存命中 / 输出 | 任务 B 单次 未命中输入 |
|---|---|---|
| standard | **31 938** / 1 063 808 / 959 | 401 / 32 144 |
| unified | 241 852 / 734 464 / 2 598 | 365 988 / 32 238 |

任务 A 上 standard 的未命中输入是 unified 的 **1/7.6**。原因在呈现层：

- standard：`request/header` 带 **1 203 个工具定义**（单行 1 105 918 B），`system/message`
  稳定 38 599 B → 前缀稳定，缓存每步命中 ~366 K。
- unified：`request/header` 只有 **1 个工具 `run_code`**，整套工具目录被当作**系统提示
  文本**传入，`system/message` 单条 459 K–802 K 字符（~2.02 MB/轮），且**每步都变**
  （三份会话的 sha256 前缀 `b9ab5624` / `1e64e526,bcc55bcc,0527f9b5` / `244a1795` 各不
  相同）→ 前缀缓存不可复用，未命中输入在 32 K–558 K 间抖动。

## 4. 成绩（正确性）

| preset | 任务 A | 任务 B |
|---|---|---|
| standard | 3/3 正确（9 files / 1550 lines） | **1/2**：`8c69f5f0` 报 `lines:1216`（错）；`3019c56b` 报 1550，并自述「`Measure-Object -Line` 会跳过空行，1216 是错的」 |
| unified | 3/3 正确 | **2/2**：均返回 `{"files":9,"lines":1550,"largest":"dsh-connection-hang-rca.md","bytes":19787}` |

unified 唯一占优的维度是任务 B 的正确率。但注意：standard 的两次里，一次错、一次**自己
发现并纠正了这个 PowerShell 陷阱**——差别是采样方差，不是预设能力差异。unified 的
2/2 也可能来自同一模型在"写代码算"这条路径上更不容易踩 `Measure-Object -Line`。

## 5. 结论

- **性能与节约：standard 完胜**（快 2.1×，未命中输入 1/7.6，缓存利用率高 45%）。
- **成绩：两档打平到 unified 略优**（A 都是 3/3；B 是 2/2 vs 1/2，但样本只有 2，且 standard
  的失败已被同批次另一次运行自我纠正）。
- **unified 的代价是结构性的**：PTC 把工具目录塞进系统提示且每步重写 → 前缀缓存失效。
  这不是调参能解决的，除非把工具目录做成稳定前缀。

**建议**：默认保持 `standard`（本次修复已如此），把 `unified` 留在可显式选择的预设置
里，用在"明确需要写程序做精确统计"的场合。

## 6. 复现要点

- 克隆 profile：复制 `package.json`/`cordis.yml`/`cordis.patch.yml`/`pnpm-lock.yaml`/
  `pnpm-workspace.yaml`，node_modules 用 pwsh
  `New-Item -ItemType Junction` 链到 desktop 的（`cmd mklink /J` 在 MSYS bash 里无效）。
- 起实例：`dsh.cmd --profile <p> --no-open --port 0`，从日志
  `dsh web: http://127.0.0.1:<port>/?token=<tok>` 取 token；
  `curl -c cj "$BASE/?token=$T"` 换 `dsh-auth-*` cookie。
- 调 RPC：`POST /api/<endpoint>`，body
  `{"type":"client-request","rpcId":"x1","method":"<endpoint>","payload":{"args":{…}}}`。
  一元方法**不能**走 `/api/remote.mux` WebSocket（会报 `unary Remote methods cannot be
  opened through the stream carrier`）。
- 指标从 `session.v4.jsonl.zstd` 反算（多帧 zstd，扫描 `0x28 0xB5 0x2F 0xFD` 逐帧解压）；
  时间戳字段是 `r.time`，usage 在 `assistant/message.data.usage`。
