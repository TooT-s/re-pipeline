# semble vs xerj vs grep+read — 同语料实测（2026-11-20）

## 0. 结论（先看这段）

| 场景 | 赢家 | 依据（本机实测） |
|---|---|---|
| 自然语言意图（"哪里做了 X"） | **semble** | hit@1 3/8、hit@5 5/8，中位 ~2.0k tokens |
| 精确符号（`StateCache` 定义在哪） | **xerj def** | 3/3 排第一，~0.5k tokens，18 ms 级；semble 9/9 但 ~2.0k tokens；grep 9/9 但 7.0k tokens / 3 轮 |
| 字面量 / regex / 刚改的未索引代码 | **grep** | 唯一不需要索引、永远最新、可表达任意正则 |
| 组合 | **路由 > 并集** | 路由 14/17@5、中位 1.98k tokens、1 次调用；并集 15/17@5 但 7.5k tokens、2 次调用 |
| 一个工具打天下 | 分场景，没有绝对赢家 | 见 §6 能力矩阵 |

一句话：**semble 强在"语义找代码"，xerj 强在"结构化 + 精确符号 + 已索引工作区"，grep 强在"字面量与最新"。三者不是替代关系，路由组合最划算。**

---

## 1. 安装记录（含踩坑）

```powershell
uv tool install semble          # -> semble 0.7.3
semble --version
# 首次搜索必须走 HF 镜像，否则 huggingface.co 连接超时：
$env:HF_ENDPOINT="https://hf-mirror.com"
semble search "backward slicing" <repo> --top-k 5
```

* 依赖体积：`uv tool` 目录 **93.6 MB**；嵌入模型 `minishlab/potion-code-16M-v2` **32 MB**（HF cache）；索引缓存 7.4 MB / 280 文件。
* 模型只下一次，之后全 CPU、无 API key、无 GPU。
* 本机 `huggingface.co` 不可达、`hf-mirror.com` 可达 —— 不设 `HF_ENDPOINT` 会直接报 `Could not download model ...`。
* 已安装为 **CLI**（`semble` 在 PATH）。**没有**擅自改 DSH profile 加 MCP server；要接 MCP 见 §8。

---

## 2. 测试设计（可复现）

**语料**：`C:\Users\20484\Documents\Default Project\plugs` —— 6 个 Binary Ninja 插件（arborist / binsync / bntextviews / delink / mole / nps），280 个可搜索文本文件，168 个 `.py` + 68 个 `.c`，约 1.2 MB 源码。

* xerj：复用既有索引 `plugs-docs`（2849 docs）。另建 `benchplugs` 验证索引是否过期 → 同样 2849 docs，结论一致（不存在"旧索引拖后腿"）。
* semble：`--content all`，冷建索引 **3.0 s**；之后 CLI 每次调用 ~1.6 s（进程启动 + 模型加载），进程内热查询 **2 ms**。

**17 条查询**（8 语义 + 9 符号），ground truth 全部用 grep 对"定义点"校验过：

语义（自然语言，不含标识符）：
1. backward slicing of MLIL variables in SSA form → `mole/core/slice.py`
2. group discovered paths by matching source and sink functions → `mole/grouping/source_sink.py`
3. parse logical expressions that decide which parameters to slice → `mole/common/parse.py`
4. split a PE or ELF into one object file per function → `delink/emit.py`
5. recover the ADRP page address and pair it with the ADD register → `delink/recover/arm64.py`
6. periodically pull and push user state to the remote server → `binsync/core/scheduler.py`
7. send a path to the language model and get a severity classification → `mole/services/ai.py`
8. manually fix the function type so parameter parsing is correct → `mole/services/path.py`

符号：`MediumLevelILBackwardSlicer`、`SourceSinkPathGrouper`、`CallgraphPathGrouper`、`LogicalExpressionParser`、`SymbolResolver`、`StateCache`、`SchedSpeed`、`aarch64_data_reloc`、`build_group_image`。

**指标**：hit@1/5/10（目标文件是否出现在前 k）；工具返回 payload 的 tokens（字符 /4）；墙钟延迟；grep 的轮数（grep + 读文件次数）。

**公平性说明**：
* 两边同 k=10、同语料、同机器、同一时刻。
* semble 返回 chunk（~800 字符），xerj 返回整段 passage（更大）→ 另测"只返回路径"模式：**semble 335 tokens vs xerj 576 tokens**（JSON 字段更啰嗦），差距不大，所以 §3 的 2.0k vs 5.7k 差异来自"返回多少正文"，不是路径本身。
* grep 基线用与 `grep -rn` 相同输出格式的扫描器实现（本机无 ripgrep），按匹配数排序读文件、最多 8 个——即 semble 官方基线那种"grep 后把命中文件整读"的模型。

---

## 3. 结果

### 3.1 汇总

| 组 | 工具 | hit@1 | hit@5 | hit@10 | 中位 tokens | 中位延迟 |
|---|---|---|---|---|---|---|
| **全部 (17)** | semble | 12 | **14** | 16 | **1 984** | 1.6 s |
| | xerj | 9 | **14** | 15 | 5 733 | **0.59 s** |
| | union（两次调用） | 12 | **15** | 16 | 7 538 | ~2.2 s |
| | router（一次调用） | 12 | **14** | 16 | 1 984 | ~1.6 s |
| | grep+read | 12/17 找到 | — | — | 32 518 | 5 轮 / ~0.1 s |
| **语义 (8)** | semble | **3** | **5** | 7 | **1 995** | 1.6 s |
| | xerj | 0 | **5** | 6 | 8 524 | 0.58 s |
| | union | 3 | **6** | 7 | ~10 500 | — |
| | grep+read | 3/8 | — | — | **101 911** | 9 轮 |
| **符号 (9)** | semble | 9 | 9 | 9 | 1 978 | 1.6 s |
| | xerj | 9 | 9 | 9 | **1 714** | **0.59 s** |
| | grep+read | 9/9 | — | — | 7 028 | 3 轮 |

Token 比（越低越省）：**grep/semble = 16.4×**，**grep/xerj = 5.7×**；
语义类：**grep/semble = 51.1×**，grep/xerj = 12.0×；
符号类：grep/semble = 3.6×，grep/xerj = 4.1×。

### 3.2 逐条（s/x/g = hit@1,5,10）

```
语义  s=001 x=011 g=1  backward slicing of MLIL variables in SSA form
语义  s=111 x=001 g=0  group discovered paths by matching source and sink
语义  s=011 x=000 g=0  parse logical expressions that decide which parameters
语义  s=011 x=011 g=0  split a PE or ELF into one object file per function
语义  s=111 x=011 g=0  recover the ADRP page address and pair it with ADD
语义  s=000 x=000 g=0  periodically pull and push user state to the remote
语义  s=001 x=011 g=1  send a path to the LLM and get a severity classification
语义  s=111 x=011 g=1  manually fix the function type so parameter parsing
符号  s=111 x=111 g=1  MediumLevelILBackwardSlicer
符号  s=111 x=111 g=1  SourceSinkPathGrouper
符号  s=111 x=111 g=1  CallgraphPathGrouper
符号  s=111 x=111 g=1  LogicalExpressionParser
符号  s=111 x=111 g=1  SymbolResolver
符号  s=111 x=111 g=1  StateCache
符号  s=111 x=111 g=1  SchedSpeed
符号  s=111 x=111 g=1  aarch64_data_reloc
符号  s=111 x=111 g=1  build_group_image
```

两个工具都失手的是第 6 条（scheduler）：代码里用的是 `pull`/`push` 之外的词，纯词面/语义都没打中——这条同时也说明**两个检索器会一起错**，并集补不了。

### 3.3 xerj def（专用定义命令）

| 符号 | hit | 字符 | 首条 |
|---|---|---|---|
| StateCache | 2 | 1 996 | `binsync/core/cache.py` ✅ |
| SymbolResolver | 6 | 5 188 | `delink/resolver.py` ✅ |
| aarch64_data_reloc | 2 | 2 289 | `delink/recover/arm64.py` ✅ |

→ 精确符号不要用 `search`，直接 `xerj def`：更省、更准、更快。

---

## 4. 为什么 xerj 在语义类只有 0/8 @1

`xerj_map` 显示 `plugs-docs` 的 `semantic_text` 字段是 `text`，**覆盖率 0.005**（2849 条里 14 条）。实测：

```
xerj_semantic_search(index=benchplugs-docs, field=text, "backward slicing of MLIL variables")
→ 1) docs/04-Pointers.md  2) pyproject.toml  3) LICENSE
```

即：**这份 code 索引里向量臂几乎是空的**，语义查询实际走的是 BM25/词面 + 定义加权。这不是索引过期（新建 `benchplugs` 同样 2849 docs、同样结果），而是当前版本对 code 记录只写入 `code`/`impl`/`body`，没有写 `text` 的向量。

结论：xerj 的"语义检索"能力要成立，得先解决 code 记录的 embedding 覆盖；现阶段它在自然语言查询上只是"词面碰巧撞上"。

---

## 5. grep+read 的敏感性（读几个文件才放弃）

| 读文件上限 | 命中 | 中位 tokens | 中位轮数 |
|---|---|---|---|
| 1 | 2/17 | 19 285 | 2 |
| 2 | 7/17 | 29 109 | 3 |
| 3 | 8/17 | 31 755 | 4 |
| 5 | 11/17 | 32 518 | 6 |
| 8 | 12/17 | 32 518 | 9 |

即使只读 2 个文件（29k tokens），召回也才 7/17；读到 8 个文件才追上 semble 的 12/17，代价是 **16 倍 token**。符号类另说：grep 一次就中（`StateCache` 703 tokens），比两个检索器都便宜。

---

## 6. 能力矩阵

| 能力 | semble 0.7.3 | xerj rc.101 | grep+read |
|---|---|---|---|
| 自然语言检索 | ✅ tree-sitter chunk + Model2Vec 向量 + BM25 + RRF | ⚠️ 仅词面（本索引向量覆盖 0.5%） | ❌ |
| 精确符号/定义 | ✅ 定义加权，9/9@1 | ✅ `def` 命令，3/3@1，最省 | ✅ 但要读文件 |
| 结构化过滤（字段/日期/DSL） | ❌ | ✅ `query_dsl`、`xerj_plan` | ❌ |
| 多目录 / 多仓库 | ✅ 多 path / git URL 合并 | ✅ 一个前缀一个索引，`*-docs` 批量 | ✅ |
| 跨语言 | ✅ ~200 扩展名（未知回退按行切） | ✅ 任意文本，无需语法 | ✅ 任意文本 |
| 增量更新 | ✅ 按 mtime 自动增量 | ✅ `autoindex` 增量 | ✅ 天然 |
| 索引新鲜度风险 | 低（自动失效） | 中（需重跑 autoindex，有 `index_stale` 提示） | 无 |
| 记忆 / 图 / 会话复用 | ❌ | ✅ memory、brain 边、graph | ❌ |
| 冷启动 | 3 s 建索引 / 1.6 s 每次 CLI | 已常驻节点，18 ms/查询 | 0 |
| 查询延迟（热） | 2 ms（进程内） | 18 ms（HTTP） | ~0.1 s |
| 返回体量控制 | `--max-snippet-lines`、`--top-k` | `max_tokens`、`_source` 收窄 | 自己 grep |
| 引用可定位 | ✅ path + 行号 | ✅ `ax_path` + `match_line` | ✅ `path:line` |
| 安装成本 | 94 MB + 32 MB 模型，需 HF | 已有节点（本机已装） | 0 |
| 中文查询 | 未测（模型为 code 专用） | 词面匹配可 | 可 |

---

## 7. 建议（怎么用最划算）

1. **路由优先**（一次调用，14/17@5，~2k tokens）：
   - 查询里出现标识符形态（CamelCase / snake_case / `::` / `_`）→ `xerj def`（或 `search`）；
   - 否则 → `semble search`。
2. **并集只在"宁可多花一倍、也要多捞一条"时用**（15/17 vs 14/17）。
3. **grep 保留给**：精确字面量、regex、刚改没索引的文件、日志/配置里找一个字符串。
4. **xerj 继续当"结构化数据库"用**：字段过滤、日期范围、多目录、记忆、`xerj_map` 看字段——这些 semble 完全没有。
5. **semble 当"陌生代码库的语义入口"**：不用先建索引（自动）、定义优先、snippet 直接可读。

---

## 8. 局限

* n=17、单语料、Python 为主（C 仅 68 个文件且未单独出题），统计力有限；结论是"趋势 + 量级"，不是排行榜。
* 延迟包含进程启动（semble CLI 每次 1.6 s）；接成 MCP 常驻后应按 2 ms 级算。
* grep 基线用同格式扫描器模拟（本机无 `rg`），tokens 口径与真实 `grep -rn` 一致。
* xerj 的向量覆盖是**本机索引构建产物**的属性，换版本/重建可能变化——要下"xerj 没有语义能力"的结论前，应先确认 `semantic_text` 覆盖率。
* 若要接 semble 的 MCP（DSH 里当原生工具用），需要加 config 并重启 DSH；本次未改 profile。

---

## 9. 复现命令

```powershell
# 语料
$corpus = "C:\Users\20484\Documents\Default Project\plugs"

# semble（首次必须镜像）
$env:HF_ENDPOINT="https://hf-mirror.com"
semble search "backward slicing of MLIL variables" $corpus --top-k 10 --format json --content all

# xerj
xerj search "backward slicing of MLIL variables" --prefix plugs -k 10 --json
xerj def StateCache --prefix plugs --json

# 基准脚本
cd "C:\Users\20484\Documents\Default Project\.tmp\semble-bench"
python bench.py            # 三方对比，产出 rows.json
python grepcap.py          # grep 读文件上限敏感性
python compact.py          # 只返回路径的 token 成本
```

---

## 附录 A — 挂成 DSH 原生 MCP 后的实测（2026-11-20）

semble 已作为 DSH 原生 MCP 常驻（无需重启 DSH）：条目写进 `~/.claude.json` 的 `mcpServers`，
`overall_mcp_scan` 扫到后由 `dsh-overall-mcp` 插件 live 挂载，工具立刻以 `mcp__semble__` 前缀出现，
`overall_mcp_list` 里 slot 23、source `claude-code`、enabled/connected 均为 true。

注册参数：

```json
{"type":"stdio",
 "command":"C:/Users/20484/AppData/Roaming/uv/tools/semble/Scripts/semble.exe",
 "args":["--content","code"],
 "env":{"HF_ENDPOINT":"https://hf-mirror.com","HF_HUB_DISABLE_PROGRESS_BARS":"1"}}
```

### A.1 接入时踩到的四个坑（都是真错，不是猜测）

| 症状 | 真因 | 正确做法 |
|---|---|---|
| `semble mcp` → `unrecognized arguments: mcp` | `cli.py:113` 只把 `search\|clear\|find-related\|file-types\|savings\|install\|uninstall` 当子命令，其余分支一律进 `_mcp_main()` | **不带子命令**运行 `semble` 就是 MCP stdio server |
| 启动即退出，`MCP dependencies are not installed` | 缺 `semble[mcp]` extras（starlette/uvicorn/sse-starlette/mcp） | `uv tool install --force "semble[mcp]"` |
| 启动卡住或超时 | server 启动时会访问 HF 模型仓库，本机 `huggingface.co` 不可达 | env 里带 `HF_ENDPOINT=https://hf-mirror.com` |
| 以为要改 `cordis.patch.yml` + 重启 DSH | 那是启动期 patch 层 | 走 `~/.claude.json` + overall-mcp 扫描，热挂载 |

### A.2 工具与成本

`tools/list` 只有两个：

- `search(query, repo, top_k=5, max_snippet_lines=10, content)`
- `find_related(file_path, line, repo, top_k=5, max_snippet_lines=10, content)`

`max_snippet_lines=0` 只回位置（file_path + start/end_line），是最省的一档；默认 10 行是
"函数签名 + 前几行"，足够确认是不是要找的地方。冷启动首查约 3 s 建索引（280 文件），
之后同一 repo 命中会话缓存。

### A.3 `content` 默认值的实测影响

同一条查询 `backward slicing of MLIL variables`（repo=`plugs`, top_k=5）：

- `content=code`（现默认）：`mole/common/helper/function.py:219`、**`mole/core/slice.py:18`**、
  `mole/conf/001-settings.json`、`mole/cli/main.py:34`、`mole/services/path.py:705`
- `content=all`：`function.py:219`、`docs/02-Usage.md:96`、**`core/slice.py:18`**、
  `conf/001-settings.json`、`docs/04-Pointers.md:55`

即：`all` 不改排名第一，但会把 docs 和 `.json` 塞进前五，占掉本该给代码的位置。
即便用 `code`，个别 `.json` 仍会混入。结论：默认 `code`，只在找文档/配置时按次传 `content:"all"`。

### A.4 `find_related`：与 `search` 不同质的能力

从 `mole/common/helper/function.py:219` 出发（top_k=3, 只要位置）：

| file_path | line | score |
|---|---|---|
| `mole/common/helper/function.py` | 236 | 0.804 |
| **`mole/core/slice.py`** | 750 | 0.771 |
| `mole/common/helper/function.py` | 285 | 0.745 |

它在"已知一个锚点、要找同类实现/调用方/测试"时等同于语义版 find-references —— 这类问题
`search` 和 `xerj_def` 都答不了（它们要的是查询词或符号名，不是坐标）。

### A.5 与 CLI 基线的排序一致性

CLI 基线里该查询命中的是 `function.py`（hit@3，`slice.py` 在 rank 2-3），MCP 侧复现同样的
顺序 —— 之前把"没排第一"误当成 MCP 回归，实际是这个查询本来就不在 rank 1，与
hit@5 14/17 的口径一致。CLI 与 MCP 共享同一套排序，差异只在 `content` 配置。

### A.6 落地

- 工作区 `AGENTS.md` §1 已改为路由表（semble / xerj_def / xerj_search / find_related / grep 五路），
  §1.1 固化本文的实测数字，并写明 `xerj_semantic_search` 在本机节点不可用。
- 组合纪律存进 xerj memory（namespace `search-routing`），跨会话按语义召回。
