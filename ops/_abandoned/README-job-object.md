# ops/_abandoned —— 第二批：claude.exe job-object 调查（2026-12-06）

这批 **19 个脚本**是 2026-12-06 那轮「claude.exe job-object 三方对账」调查的产物，
调查结论已落成 `refs/claude-code/latest/FINDING-three-sword-crosscheck.md` 与
`FINDING-unused-re-mcp-round.md`，脚本本身已用完。

## 为什么是「搬走」而不是「留着」

判据不是「有没有被 import」（19 个里没有一个被正式入口引用），而是
**能不能在别的样本上重跑**。仓库里 19 个脚本有 14 个把样本路径硬编码成
`refs/claude-code/latest/cli-extract/package/claude.exe` 或
`refs/claude-code/latest/job-sites.exe`：

```
adjudicate_canary.py:16        TARGET = r'refs\claude-code\latest\cli-extract\package\claude.exe'
gs_bitness_aware.py:26         ('TARGET  claude.exe', r'refs\...\claude.exe', None)
loadconfig_pe64.py:27          TARGET = r'refs\claude-code\latest\cli-extract\package\claude.exe'
iat_names.py:11                BIN = r'refs\claude-code\latest\cli-extract\package\claude.exe'
verify_sites_pe.py:12-13       ORIG = ... claude.exe / SYNTH = ... job-sites.exe
three_way.py:14-15             BNF/GHF = refs/claude-code/latest/{bn,ghidra}-funcs.json
make_sites_pe.py               SRC = ... claude.exe → OUT = ... job-sites.exe
```

其余几个（`bn_jobsites` / `bn_map_sites` / `bn_section_funcs` /
`gh_show_calls` / `cookie_3way` / `cookie_and_cfg_followup` / `dyn_job_sites` /
`bn_explain_divergence` / `bn_crosscheck` / `gh_force_sites` / `gh_near_calls` /
`gh_verdicts`）硬编码的是**那 8 个争议站点的 VA 表**（`0x140E3D343` 一类），
换样本即全部失效。它们不是工具，是**一次调查的中间证据生成器**。

## 值得留下的手法（这才是搬进这里而不是删掉的理由）

| 文件 | 手法 |
|---|---|
| `adjudicate_canary.py` | 阴性结论必须配阳性对照：扫**全部 8 个 .text 段**（不是只扫第一个），且拿 `kernel32.dll`/`notepad.exe` 做已知 /GS 对照 |
| `gs_bitness_aware.py` | 同一判据在 **PE32 与 PE32+** 上分别验证 —— 位宽不同则 LoadConfig 结构不同，一套偏移套两种位宽是典型 bug |
| `loadconfig_pe64.py` | PE32+ `LoadConfig` 手工解析（不靠 pefile 的高层封装），再与 /GS cookie 交叉核对 |
| `make_sites_pe.py` | **造最小 PE 保原 VA**：每个争议站点一个 section，381 MB 样本压到 42 KB，让 BN/Ghidra 能在同样字节上比对（原本加载 381 MB 不可行） |
| `verify_sites_pe.py` | 造出来的 PE 必须**逐字节证明**与原样本在争议处相同，否则「在合成样本上没看到」不等于「原样本没有」 |
| `three_way.py` / `gh_verdicts.py` | 三方对账时**每家只用自己的输出**，不把任一家当 ground truth；分歧必须落到字节级解释 |
| `bn_crosscheck.py` | 反面教材 + 修法：上一版把 `=> if refs = 0 ...` 当结论印出来，而实测是 15 —— 「判据不从自己的输入推导」的实例 |
| `bn_crosscheck.py` docstring | 判 `.pdata` 声明的函数边界时，只看**字节**：起点前一个字节是否 ret/int3/nop、起点是否能解成标准序言、终点是否是 padding 首字节 |
| `dyn_job_sites.py` | 8 个 `SetInformationJobObject` 站点全部进 unicorn 跑一遍，读真实结构体而不是读反编译猜测 |

## 使用规则（与第一批相同）

**它们不是工具链的一部分**，不被 `cli_backends.py` 注册、不被任何 gate 覆盖、
不进 `run_all_gates.py`。要复用请把手法抄出来，**不要搬回 `ops/` 顶层** ——
顶层是已注册驱动的目录，混进未注册脚本会让 `cli_backends.py selfcheck`
（注册表 vs 驱动源码 AST 比对）和 AGENTS.md 的计数同时失真。

`inventory_heavy_samples.py` 与 `probe_heavy_samples.py` **没有**搬进来：
它们有通用 CLI、无硬编码样本路径、在本机任意 PE 上都能跑（实测双双 `rc=0`），
属于可复用驱动，留在 `ops/` 顶层。
