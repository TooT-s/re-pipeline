# 门禁裁剪清单（基于 24 条从未执行 gate 的实测）

> **读前须知（2026-12-20 补）**：本清单推翻了「门禁只是膨胀」这一判断。实测显示
> 24 条里 22 条立刻给出绿色结论、1 条抓到真实 .NET 回归、1 条因样本腐烂而失效。
> 因此**不建议按数量裁剪**；需要动手的只有 1 条（样本腐烂）与 1 条（真 RED）。

上一份 [gate-roi-measured.md](gate-roi-measured.md) 只测了 4 条。本份覆盖剩余 24 条全部实测。
每条都真跑过，`tmp/gate_final.json` 是原始记录。

## 一、实测总账

| 指标 | 台账 | 实测 |
|---|---|---|
| 24 条合计耗时 | **7,835s（2.18h）** | **3,664s（1.02h）** |
| 比例 | — | **台账高估 2.14 倍** |

上一轮 4 条测出 1.4–1.7 倍，本轮 24 条测出 **2.19 倍** —— 最贵的那条最离谱：
`triage_hard` 台账 3,620s，实测 **871s（3.93 倍）**。

**因此「按台账算全量 3.3 小时」是错的，真实全量约 1.5 小时**（含已测的 4 条）。

## 二、状态分布

| 状态 | 条数 | 含义 |
|---|---|---|
| GREEN | **22** | 跑起来就通过，判据可用 |
| RED | **1** | `triage_hard`，可复现的真实失败 |
| ERROR（样本腐烂） | **1** | `ghidra_hard`，依赖文件已不存在 |

**没有任何一条是「跑了也不产出信息」的空壳。** 这直接回答了「是否只是膨胀」：
不是。24 条里 22 条立刻给出绿色结论，1 条抓到真缺陷，1 条因样本腐烂而失效。

## 三、需要动手的 3 条（不是删除，是修复）

### 3.1 `ghidra_hard` —— 样本腐烂，必须决定「换样本」还是「删」

**实测：0.1 秒崩溃，rc=1，`os.stat` 失败。**

```
MISSING: C:/Users/20484/Desktop/DGLite6111742_x64/DiskGenius.exe
```

全盘浅扫未找到该文件的任何副本。它的 VMP 段判据（`vsize=11878400 rsize=0 exec`）
依赖这个特定样本，**现在无法执行**。

处置建议（二选一，需你定）：
- **换样本**：找另一个带 VMP 段的 PE 并重标基线 —— 但会改变判据的既有基线，需重新验证；
- **删**：`ACE-BASE.sys` 那条阳性对照（G1/G1b）已由 `funcs_pdata_audit` 覆盖，
  VMP 专项判据暂无人用则可删。

**不建议保持现状**：一条会崩的 gate 混在台账里，会让「全绿」这个信号失真。

### 3.2 `triage_hard` —— 真 RED，该修不该删

**实测 871s，PASS 62 / FAIL 2 / SKIP 6，两次复测一致。**

失败的两条：

| 断言 | 内容 | 性质 |
|---|---|---|
| `G14c` | 阳性论证前提：2 个函数撑不起整份二进制的阴性结论 | 论证前提不成立 |
| `G23c` | **阳性对照：未篡改的真 .NET 仍应为 dotnet** | **真实回归** |

`G23c` 是阳性对照失败 —— 意味着 .NET 三态识别（dotnet / not_dotnet / unknown）坏了。
这正是这条 gate 存在的理由（「失败看起来正常」）。**它是本轮唯一抓到真缺陷的 gate。**

处置：**保留并修**，`G23c` 应作为独立 issue。删了它就没人看 .NET 识别了。

6 条 SKIP 里有 `G25a`（依赖 DiskGenius）—— 与 3.1 同源。

### 3.3 `coverage_denominator` —— 依赖部分缺失但当前仍 GREEN

**实测 185.7s，GREEN 5/0。** 但它引用两个不存在的路径：

```
MISSING: C:/Users/20484/Downloads/putty.exe
MISSING: C:/Users/20484/Downloads/Programs/doubao_work_desktop_doutui_hw_dbwork_
```

它现在绿，说明这两条路径走的是**可选分支或 SKIP 分支**。风险是它随时可能因样本缺失转红。

处置：**保留**，但把缺样本的分支显式标成 SKIP 并在台账里注明依赖，避免未来误报。

## 四、建议保留的 21 条（附实测耗时）

按实测耗时降序。全部 GREEN、依赖完整、判据有效：

| gate | 实测 | 台账 | 覆盖对象 |
|---|---|---|---|
| `ghidra_readside_caps` | 962.2s | 1575.2s | ghidra 五个读动词 caps |
| `funcs_pdata_audit` | 260.0s | 345.0s | .pdata 交叉核对函数表 |
| `coverage_denominator` | 185.7s | 251.1s | coverage 分母 |
| `five_way_collision` | 182.3s | 259.6s | 五路 CLI 碰撞 |
| `caps_contract` | 168.4s | 272.2s | caps 截断信号 |
| `caps_nonpaged` | 157.3s | 231.7s | B 类 6 处 caps |
| `note_run_selfcheck` | 133.3s | 146.0s | 自检：note_run 会红 |
| `format_family_collision` | 131.6s | 226.4s | zip 喂 native 前端 |
| `proc_tree_selfcheck` | 100.7s | 115.9s | 自检：proc_tree 会红 |
| `mlil_truth` | 83.7s | 116.4s | bn mlil 真值 |
| `jadx_caps` | 74.0s | 97.6s | jadx 截断 |
| `aggregator_collision` | 61.7s | 104.4s | 聚合层不改写驱动 |
| `yara_selfcheck` | 55.5s | 89.6s | 自检：yara 会红 |
| `dex_legal` | 40.8s | 54.5s | dex appended_bytes |
| `backend_collision` | 33.2s | 51.3s | 五后端 funcs 碰撞 |
| `sturb_corpus_verdict` | 31.9s | 41.5s | 全库 verdict 分布 |
| `apk_collision` | 28.0s | 40.8s | jeb vs jadx 类表 |
| `sturb_verdict_selfcheck` | 25.3s | 34.4s | 自检 |
| `jeb_disasm` | 22.9s | 32.7s | jeb disasm 操作数 |
| `caps_rest` | 21.3s | 29.5s | kuna/angr/ida caps |
| `de4dot_selfcheck` | 17.6s | 26.8s | 自检：de4dot argv |
| `sturb_score` | 16.1s | — | sturb-score 三条件 |

## 五、结论：不该按数量裁剪

| 你的假设 | 实测判定 |
|---|---|
| 「单纯膨胀」 | **不成立**。24 条中 22 条立刻通过，无空壳；1 条抓到真实 .NET 回归 |
| 「浪费等待时间」 | **部分成立但归因不同**。<br>真实全量 1.5h 而非 3.3h（台账高估 2.19x）；<br>真正的浪费是 **87% 台账成本落在从未执行的 gate 上** |
| 「该裁剪」 | **只有 1 条该动**：`ghidra_hard`（样本腐烂，需换样本或删） |

### 唯一建议的减法

**删或修 `ghidra_hard` 一条**。理由是它已经**不能运行**，不是它没用。

其余 23 条要么在产出绿色信号（22 条），要么抓到了真缺陷（`triage_hard`）。
按成本砍其中任何一条，省下的都是分钟级时间，换走的是它覆盖的那一类缺陷的检测能力。

### 该改的不是 gate 数量，是这件事

`tmp/gate_runs.json` 早就在打印「从未执行」清单，但没人看。28 条 never-run gate 中
出现 1 条样本腐烂、2 条真红 —— 比例 3/28 ≈ 11%。**长期不跑的门禁会腐烂，
而腐烂是静默的。**

建议：把「逾期未执行」从提示变成阻断项，而不是删 gate。

## 六、变异三向验证（11 条，覆盖 6 个后端 + 聚合器两层）

「跑通且不误报」不等于「能抓到缺陷」。用 4 个隔离 git worktree 并行派 4 个 agent，
各自只改一条互不重叠的驱动，做 注入 → 变红 → 恢复 三向验证。

### 6.1 首轮验证的 7 条

| gate | 被测对象 | 注入的缺陷 | 结果 |
|---|---|---|---|
| `caps_rest` | `ops/kuna-batch.py` strings | `ev.cap(total)` 单参 → returned 缺失 | **RED 7/4**：`K2 returned=None` |
| `dex_legal` | `ops/jadx-batch.py` `_dex_headers` | `legal = 112 + d_size`（漏 ID 表区） | **RED 14/4**：rA 1.000 → 0.67/0.79/0.85 |
| `aggregator_collision` | `ops/cli_backends.py` `cli_call` 出口 | 聚合层把 `verdict=pass` 改写成 `fail` | **RED**：`A3 agg='fail' env='pass'` |
| `callees_caps` | `ops/bn-batch.py` callees | `ev.cap(count, count)` | **RED**：`K1 caps.total==65 → 得 1` |
| `bn_readside_limit` | `ops/bn-batch.py` relocs | `total = len(out)` | **RED 28 FAIL**：`relocs/L2 total=2 → 真实 1429` |
| `xrefs_limit` | `ops/ghidra-batch.py` xrefs | `total = len(rows)` | **RED**：`R2 total=2 real=4` |
| `limit_effective` | `ops/cli_backends.py` `BACKEND_FLAGS` | 移除 `--limit` 传递 | **RED 15 FAIL**，全在 `cli-ida` 一侧 |

### 6.2 并行第二轮的 4 条

| gate | 被测对象 | 注入的缺陷 | 基线 | 变异体 | 抓到它的断言 |
|---|---|---|---|---|---|
| `ghidra_readside_caps` | `ops/ghidra-batch.py` | `ev.truncated(False)` 钉死 truncated | PASS 30/0 (1023s) | **RED**（C3 全红，C1/C2 保持绿） | `classes/namespaces/strings C3a limit=1 truncated` |
| `mlil_truth` | `ops/bn-batch.py` mlil | `block_count = len(rows) if lim` | PASS 10/0 (85s) | **RED 6 FAIL** | `M2 --limit 1 时 block_count 仍是 358 → 得 1` |
| `jadx_caps` | `ops/jadx-batch.py` search | `ev.cap(matched)` 丢 returned | PASS 21/0 (100s) | **RED 1 FAIL** | `H2 search 截断时 truncated 为 True → 得 None` |
| `jeb_disasm` | `ops/jeb-batch.py` `assert_disasm` | J5 渲染降级记成 pass | PASS 14/0 (28s) | **RED 1 FAIL** | `J5 渲染降级 -> unknown → 实际 pass` |

**隔离性验证**：每条变异都精确落在它声称要抓的那一条判据上，其余判据保持绿。
`ghidra_readside_caps` 最清楚 —— C1（caps 已登记）与 C2（total==真值）在变异体下仍 PASS，
只有 C3（truncated）变红；`jadx_caps` 同理只红 H2，S1–S4/A1–A4/C1–C3/P1–P3 全绿。

**未完成的一格（已补齐）**：`ghidra_readside_caps` 的「恢复必绿」在 agent 侧未复跑（它按指令没跑长任务）。
lead 在主工作区用**与 `.mt-a` 恢复态逐字节相同**的文件（sha256 `ae1acdaa…56e`，`cmp` IDENTICAL）
补跑，得 **rc=0，PASS 30/0，1982s**。三向验证现已完整。

> 补跑比 agent 的基线（1023s）慢近一倍（1982s），且 `datatypes` 段最慢。
> 这条 gate 的耗时波动区间约 1000–2000s，台账记的 1575s 落在这个区间内 —— 属合理。


## 七、并行验证暴露的系统性问题：worktree 不含 gitignore 的运行时依赖

4 个 agent 里有 3 个报告了同一件事：新建 worktree 只含**版本化文件**，
而 `.gitignore` 排除了它们运行所需的一切：

| 缺失项 | 被哪条 gitignore 排除 | 影响 |
|---|---|---|
| `ops/jebdriver/`（JebProbe.py / JebRunner.class） | `/ops/*` | `jeb_disasm` 直接 SKIP/rc=2 |
| `ops/jadxdriver/`（JadxProbe.class） | `/ops/*` | `jadx_caps` exit 2 |
| `corpus/native/arm64-v8a/*.so` | `/corpus/*` | `mlil_truth` 拿不到函数表，rc=3 |
| `corpus/android/*.apk` | `/corpus/*` | `jadx_caps` / `jeb_disasm` 缺样本 |
| `corpus/windows/putty.exe` | `/corpus/*` | `ghidra_readside_caps` truth=0 全线假红 |
| `tmp/jd_small/`（22MB / 3403 java） | `/tmp/*` | `jadx_caps` exit 2 |

4 个 agent 都从主工作区**只读复制**补齐后基线才正常。这不是 agent 的错，是
**gate 的可复现性假设不成立**：这些 gate 只能在「已经存在这些派生物的机器上」运行，
换一台干净 clone 的机器会全线假红。

这条比任何单条 gate 的存废都重要 —— 它意味着 `--full` 在干净环境里跑出来的红不可信。

## 八、`ghidra_readside_caps` 的 flake（agent 报告，未复现）

`mt-ghidra` 报告：首次装好 fixture 后基线得 **27/3**，3 条 FAIL 全在 `namespaces`
（`caps={}`、`n=None`）；单独复现同一调用返回正常（`caps={"returned":1,"total":117,"truncated":true}`），
复跑得 30/0。判定为偶发。

**这条未复现，我只记录不改**。可能原因有二：驱动在 `namespaces` 上有瞬时失败，或
gate 对该动词没有重试。若要定性，需按 AGENTS.md 的纪律做测量（连跑 N 次统计红率），
不能凭单次观测下结论。

## 九、实验限度

- 基线每条只跑 1 次（`mlil_truth` / `funcs_pdata_audit` / `triage_hard` / `ghidra_readside_caps` 有再次观测）。
- 变异验证覆盖 **11/24**。其余 13 条（`funcs_pdata_audit`、`coverage_denominator`、
  `five_way_collision`、`caps_contract`、`caps_nonpaged`、`note_run_selfcheck`、
  `format_family_collision`、`proc_tree_selfcheck`、`yara_selfcheck`、`backend_collision`、
  `sturb_corpus_verdict`、`apk_collision`、`sturb_verdict_selfcheck`、`sturb_score`、
  `de4dot_selfcheck`）只有「能跑通、不误报」这一条证据，**不能断言它们一定能抓到缺陷**。
- `mlil_truth` 与 `funcs_pdata_audit` 首次测量曾被测量器本身打断（记 RED/rc=3），
  干净复测后均为 GREEN，本表采用复测值。
- `ghidra_readside_caps` 的变异体是 rc=124（跑满 1800s 被 kill），FAIL=6 是**已完成 5 个动词**的
  真实计数，`datatypes` 段未跑到 —— 不是全量计数。


