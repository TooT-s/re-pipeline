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

## 六、变异三向验证（7 条，覆盖 4 个后端 + 2 个聚合层）

「跑通且不误报」不等于「能抓到缺陷」。对本批中 3 条代表性 gate 补做了
注入 → 变红 → 恢复 的三向验证（另 4 条在上轮 [gate-roi-measured.md](gate-roi-measured.md) 已完成）：

| gate | 被测对象 | 注入的缺陷 | 结果 |
|---|---|---|---|
| `caps_rest` | `ops/kuna-batch.py` strings | `ev.cap(total)` 单参 → returned 缺失 | **RED 7/4**：`K2 returned=None`、`K3 truncated=None` |
| `dex_legal` | `ops/jadx-batch.py` `_dex_headers` | `legal = 112 + d_size`（漏 ID 表区） | **RED 14/4**：rA 从 1.000 掉到 0.67 / 0.79 / 0.85 |
| `aggregator_collision` | `ops/cli_backends.py` `cli_call` 出口 | 聚合层把 `verdict=pass` 改写成 `fail` | **RED**：`A3 verdict 非信封值: agg='fail' env='pass'` |

上轮已验的 4 条：`callees_caps`、`bn_readside_limit`、`xrefs_limit`、`limit_effective`。

**7 条全部「改坏必红、恢复必绿」。** 覆盖的后端：BN、ghidra、ida、kuna、jadx；
覆盖的层：驱动计数逻辑、聚合器传参、聚合器出口改写。

未做变异验证的 17 条（16 GREEN + 1 RED）：
`ghidra_readside_caps`、`funcs_pdata_audit`、`coverage_denominator`、`five_way_collision`、
`caps_contract`、`caps_nonpaged`、`note_run_selfcheck`、`format_family_collision`、
`proc_tree_selfcheck`、`mlil_truth`、`jadx_caps`、`yara_selfcheck`、`backend_collision`、
`sturb_corpus_verdict`、`apk_collision`、`sturb_verdict_selfcheck`、`jeb_disasm`、
`sturb_score`、`de4dot_selfcheck`。

它们目前只有「能跑通、不误报」这一条证据，**不能据此断言它们一定能抓到缺陷**。

## 七、实验限度

- 基线每条只跑 1 次（`mlil_truth` / `funcs_pdata_audit` / `triage_hard` 复测过）。
- 变异验证只覆盖 7/24，其余 17 条见上节。
- `mlil_truth` 与 `funcs_pdata_audit` 首次测量曾被测量器本身打断（记 RED/rc=3），
  干净复测后均为 GREEN，本表采用复测值。第一次 `mlil_truth` 仅 9.6s
  （正常 83.7s），说明那次根本没跑完 —— 这是测量方法的问题，不是 gate 的问题。

