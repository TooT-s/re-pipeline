# 聚合器 cli/mcp 理念核查 —— 对照 CLI-Anything HARNESS.md

核查对象：`ops/stack_mcp.py`、`ops/re-mcp.py`、`ops/recli.py`、`ops/cli_backends.py`、
`ops/stdio_guard.py`、`ops/mcp-*.ps1`、`ops/*-batch.py`（9 个）
基准：`C:\Users\20484\.agents\skills\cli-anything\references\HARNESS.md` §"Principles & Rules"（非协商条款）

测量时间：2026-12-04 01:0x Asia/Shanghai
测量脚本：`reports/dsh-mcp-cost.py`（真实握手 tools/list）、`reports/probe-one-mcp.py`

---

## 0. 先说结论

这套栈**在"证据哲学"上是 CLI-Anything 的近亲，在"接口契约"上是它的反面**。

- 近亲：`recli.py` 的头部 docstring 直接引用了 HARNESS.md 的验收哲学
  （"不许只看 exit code，必须程序化验证产物"），并把 unknown/fail/pass 三态落进退出码。
  `ghidra-batch.py:197-206` 甚至有注释解释"0 是合法结论，但枚举异常必须登记 unknown"。
  这是自愿遵守，不是被逼的。
- 反面：HARNESS.md 里那条最容易被机器验证的硬性要求 —— **每条命令必须支持 `--json`**、
  **REPL 必须是默认行为** —— 在当前代码里是 **0/9** 与 **0/22**。

一句话：**判据设计得很讲究，包装层从未按契约交付。**

---

## 1. 逐条对照表

| # | HARNESS.md 原则 | 现状 | 证据 |
|---|---|---|---|
| 1 | 真实软件是硬依赖，不得用 Python 重实现渲染 | ✅ 遵守 | 全部 batch 脚本都是 subprocess 调真实 CLI；`cli_backends.py:476` 注释明确避免把"imports 降级"误判 |
| 2 | 失败要响亮清晰（unambiguous） | ⚠️ 部分 | 三态模型存在（`recli.py` 21 处 unknown），但 `stack_mcp.py` 全后端列举会**永久挂起无回复**（见 §2） |
| 3 | 尽可能幂等 | ⚠️ 仅 1 处显式 | `jeb-batch.py:136` 有"幂等"注释；`jadx-batch.py` 复用输出目录导致旧产物冒充新结果（上轮 F-06） |
| 4 | 必须提供 introspection（info/list/status） | ⚠️ 6/9 | `bn-batch.py`/`jadx-batch.py`/`jeb-batch.py`/`kuna-batch.py`/`angr-batch.py` 有 info；`android-batch.py`/`ghidra-batch.py`/`triage-batch.py` 无 |
| 5 | **每条命令必须支持 `--json`** | ❌ **0/9 用 `--json`** | 实际用 `--envelope`（每文件 2~6 处）。功能等价但**契约名不符**，且 `recli.py` 完全没有 `--json` 参数定义 |
| 6 | **REPL 必须是默认行为**（`invoke_without_command=True`） | ❌ **0/22** | 全 `ops/` 树无 `prompt_toolkit`/`ReplSkin`/`invoke_without_command`。`grep -ln` 命中的两处是 `fh.readlines()` 与 `proc.stdout.readline`，与 REPL 无关 |
| 7 | E2E 必须调真实软件并程序化验证产物 | ✅ 遵守（强项） | `Evidence.assert_*` 一族 + `TEST.md` 式纪律；`test_re_upgrade.py`/`test_kuna_flow_warns.py` 真实跑 |
| 8 | 使用统一 ReplSkin | ❌ 未使用 | 无 `utils/repl_skin.py` |

---

## 2. 硬缺陷：`stack_list` 无 backend 参数时永久挂起

**实测**（`reports/` 下脚本，staged stdin 写入，45s 上限）：

```
stack_list (no backend)      NO REPLY after 45.2s
stack_list(backend=reaudit)   1.0s   173 B   {"reaudit":{"tools":6,"names":[...]}}
```

**根因** `ops/stack_mcp.py:472-486`：

```python
targets = [b] if b else list(BACKENDS)          # 20 个后端
for t in targets:
    ...
    tl = await asyncio.to_thread(worker(t).tools)   # 每个都真正 spawn 进程
```

`worker(t)` 会 `Worker(name, BACKENDS[name])` 并**真正拉起子进程**握手。
20 个后端里有 IDE 常驻类（ida/jeb/ghidra/burp),它们的 stdio 连接要等 GUI
或 HTTP 端口就绪 —— 于是 `stack_list()` 这一个调用要串行等 20 次超时。

**为什么这是"理念"问题而不只是 bug：**
HARNESS.md 要求 introspection 命令是 agent 理解当前状态的**入口**（"info/list/status
commands are critical for agents to understand current state before acting"）。
一个"不传参就永久挂起"的 list，恰恰在最该便宜的地方最贵 —— 而且它挂在网关里，
意味着**任何**想先看有哪些后端的 agent 都会踩。

**这同时是懒加载的正面教材**：`worker()` 是懒启动的（`stack_mcp.py:376-381`），
但 `stack_list` 的"列出全部"把懒启动一次性兑现成 20 次真启动。

---

## 3. 懒加载与 token 的实测基线

### 3.1 常驻成本（真实握手，非估算）

`~/.dsh/overall-mcp/registry.json` 启用 20 个，成功应答 10 个：

| server | tools | schema B | ~tok |
|---|---:|---:|---:|
| jd-mcp-duo | 34 | 37647 | 12549 |
| wireshark-mcp | 54 | 21862 | 7287 |
| pyghidra-mcp | 20 | 20680 | 6893 |
| radare2 | 32 | 13977 | 4659 |
| ida | 6 | 7071 | 2357 |
| binaryninja | 15 | 4315 | 1438 |
| semble | 2 | 3742 | 1247 |
| retools | 5 | 3034 | 1011 |
| reaudit | 6 | 2265 | 755 |
| bnbridge | 4 | 1279 | 426 |
| **合计** | **178** | **115872** | **38,622** |

口径：`tools/list` 的 JSON utf-8 字节 / 3（中文 description 偏保守）。
**这 38.6K tokens 每轮都在上下文里，与本轮是否要做逆向无关。**

### 3.2 网关成本（同一口径）

```
stack_mcp 网关 tools=4  schema=1673 B  ~558 tok
   stack_list  442 B / stack_help 298 B / stack_call 411 B / stack_chain 615 B
启动到 tools/list 应答：0.5s
```

### 3.3 节约量

- 现状 38,622 tok（10 个能应答的）
- 全收进网关 558 tok
- **每轮省 ~38,064 tokens**；若把 11 个握手失败的也算上（它们声明但拿不到工具，
  属于"声明了却不可用"的纯负债），实际负债更大。

### 3.4 一个反直觉的发现

`cyberchef-mcp`（在本机 `.claude.json` 里但 registry 未启用）**483 个工具 / 397,982 B ≈ 132,661 tok**。
`blitzstrike` 142 工具 ≈ 33,161 tok。只要有人启用它们，**单个服务器就能吃掉整个上下文窗口的大半**。
这不是假想——它们就在本机配置里，只是当前 enabled=false。

---

## 4. 注册表 args 丢失（接线层缺陷，不是代码缺陷）

`~/.dsh/overall-mcp/registry.json` 里 5 个启用中的 stdio 服务器 `args` 为空，
而 `.claude.json` 里同一批 server 的原始 args 仍在：

| server | registry args | .claude.json 原始 args | 实测后果 |
|---|---|---|---|
| blitzstrike | `[]` | `["/c","node",".../blitzstrike/dist/index.js"]` | 启动交互式 `cmd`，把 stdin 的 JSON 当命令执行 |
| chrome-mcp | `[]` | `["/c","node",".../mcp-server-stdio.js"]` | 同上 |
| chrome-devtools | `[]` | `["/c","node",".../chrome-devtools-mcp-launcher.js"]` | 同上 |
| burp | `[]` | `["-jar",".../mcp-proxy-all.jar"]` | `java.exe` 打印 usage |
| emulation-mcp | `[]` | `["run","--directory",".../emulation-mcp"]` | `uv` 打印 usage |

**注意**：`args` 为空本身不等于坏 —— `radare2`/`reaudit`/`semble`/`jd-mcp-duo`/
`pyghidra-mcp`/`ilspy-mcp` 的 `cmd` 本身就是完整可执行体，args 空也能正常握手。
真正坏的是那 5 个"cmd 是通用启动器"的条目。

**为什么这是理念问题**：HARNESS.md 原则 2「失败要响亮清晰」。
这 5 个服务器在系统提示里**照常声明**，agent 会以为它们可用；
实际调用才失败。声明与实际能力脱钩，正是"把失败固化成看起来正常"。

---

## 5. 与"懒加载"目标的对应关系

用户要的是「实现懒加载和节约 token」。本核查给出的落点：

1. **网关替换常驻**（省 ~38K tok/轮）：`stack_mcp.py` 已经具备全部机制
   （`worker()` 懒启动、`stack_help` 按需取 schema、`stack_call` 转发），
   缺的只是"把 20 个 server 从 registry 的 enabled 列表移到 BACKENDS 的后端列表"。
2. **先修 `stack_list` 挂起**（否则网关不可用）：`targets = [b] if b else list(BACKENDS)`
   应改为只列**已注册但未启动**的后端，或加 `--only-started` 语义，
   或对每个 worker 加短超时并标 `unprobed`。
3. **注册表 args 补齐**：从 `.claude.json` 回填那 5 个条目，否则网关背后依然是坏后端。
4. **不预装 per-app skill**：cli-anything 的 `app_skill.py show <app>` 就是现成答案，
   82 个 skill 每个都在目录里占 name+description，按需 `show` 才读正文。

---

## 6. 一句话给用户

> 判据设计是全栈最好的部分（三态、unknown、程序化验产物都是真做），
> **接口契约是全栈最差的部分**（`--json` 0/9、REPL 0/22）。
> 懒加载的地基已经存在（`worker()` 懒启动 + `stack_help` 按需取 schema），
> 但被 `stack_list` 的"一次拉全部"抵消了；先把这一处修掉，网关才有资格接管常驻。
