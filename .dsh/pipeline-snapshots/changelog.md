# 流水线升级日志

按 `AGENTS.md` 与任务书第四部分第 4 条维护：**每次升级一个组件，就在这里追加一行**。
格式固定，便于机器读也不易糊弄：

```
日期 | 组件 | 旧版本 → 新版本 | 契约测试结果 | 是否回滚 | 备注
```

判据只看**契约测试结果**列：`FAIL=0` 才算通过；`SKIP` 必须在备注里写清「未生效」。
升级前必须已有快照目录（`python scripts/pipeline_snapshot.py save`），否则本次升级不合规。

## 记录

在此行之上追加新记录；最早的记录在最下面。

| 日期 | 组件 | 版本变化 | 契约测试 | 回滚 | 备注 |
|---|---|---|---|---|---|
| 2026-12-23 | OCR 桥两个致命缺陷修复 + `bridge` 判据组（commit c96bc13） | 桥自身：`res: null` 约定 + 处理器显式 `.catch(...)` + `MARVIS_UPSTREAM_OVERRIDE` seam；新增 `bridge` 组 9 项；台账 46→47 行 | 全量 166 项 PASS 162 / FAIL 0 / SKIP 4；`--only bridge` 9/9 连跑 3 次；阶段 11 验收 17 项 PASS 15 / FAIL 0 / SKIP 2 | `git revert c96bc13` | **桥是例行崩溃，不是偶发**：`sendWithRetry` 非 200 分支已 `arrayBuffer()` 读完 body 却仍把 `res` 放回返回值，调用方见 `res` 非空跳过 fail-closed 再读一次 → `TypeError: Body is unusable` → 无 catch → 进程退出。触发条件是风控 403（code 4100404，实测约每两次一次），重试 4 次耗尽必到。**判据口径踩两次**：① 403 臂期望写成 502（照「fail-closed 就该回 502」的印象），实际桥对重试救不回的上游失败是**原样透传**（源码 `:249`），改成 403；回归凭据失败回 502 时根本没走到目标分支，判 SKIP 而非 FAIL。② 探针写裸 `.catch(` 而非完整形态 `handle(req, res).catch(`，源码里 `main().catch(...)` 让变异体永远存活。**新增阴性对照**：把两个修复点都改回缺陷形态实跑，实测「进程已退出=True rc=1；请求异常=ConnectionResetError」，证明 `live[403]` 的 PASS 有判别力——没有它，「桥没崩」与「这条判据根本不看崩溃」等价。详见 AGENTS.md §6.2.1.15 |
| 2026-12-23 | 活跃 profile 事实核查 + `dsh.active_profile` 判据（commit 7c160c4） | 无 → 新判据 3 态（PASS/FAIL/SKIP）+ 内联变异体；AGENTS.md 新增 §6.2.1.13 | 全量 143 项 PASS 137 / FAIL 0 / SKIP 6；ledger 7 current | `git revert 7c160c4` | **任务书称 web profile，实测跑 desktop**（`DSH_PROFILE` 由 harness 注入，注册表无此变量；`profiles/web/package.json` 依赖为空，superpowers 与 oh-my-dsh 都在 desktop）。判据第一版是重言式 `declared == PROFILE`（同一变量推导），FAIL 分支永不可达 → 改成「声称 vs 盘上事实」；变异体方向也踩过一次（把「检查真在拦」判成「变异未生效」）。三臂实测：desktop→PASS / no-such-profile-zzz→FAIL / 不设→SKIP |
| 2026-12-23 | R-005 机器化 + 台账双向核对（commit a66fc1f） | R-005 从散文证据 → `--only rule_discipline` 6 项 AST 数据流判据；`check_inventory()` 增反方向 `groups_registered`（豁免集实测收敛为空） | 全量 141 项 PASS 135 / FAIL 0 / SKIP 6；`--only rule_discipline` 6/6；`--only inventory` 4/4；ledger 7 current | `git revert a66fc1f` | 修掉两个死循环（`cur = cur.func.value if ... else cur` 在 `func` 是 Name 时自赋值）；taint 改为按最内层作用域分桶（原全文件级造成 6 处同名误伤）；`json.loads` 定为反污染边界（字典键是契约，日志文案才是脆的）；白名单必须真实命中否则判红；两个内联变异体 + 3 个植入探针守着。**本轮自己踩的坑**：`in` 匹配方向写反（查常量而非容器）、`re.*` 判成 `Attribute`（应为 `Name`，导致一处都扫不到）——都是「判据声称扫了、实际没扫」。详见 AGENTS.md §6.2.1.6 |
| 2026-12-23 | 文档计数声明判据化（commit ce443a2） | 新增 `doc_counts` 组 3 项；`semgrep.cli/rules_parse/clean_own_code` 统一崩溃重试 | PASS 126 / FAIL 0 / SKIP 6（132 项） | `git revert ce443a2` | 起因：全量 130 项 FAIL=0 的同时，它给自己背书的数字是错的——AGENTS.md 台账写 hooks 9 项、preshell 25 项，实际 12 与 39。新增正则抓 `<组>.* N/N` 与实跑条数比对，只在全量生效（`--only` 下 SKIP 否则造假 FAIL）、抓不到任何声明判 FAIL、附 off-by-one 变异体。**首次运行即抓到真实缺陷两次**：植入旧数字 → FAIL；新写的 §6.2.1.11 原文复述旧 N/N → 该节自己判红，遂改为「此处不再复写原值」。另抽 `run_retrying_crash()` 修 flaky：本机 semgrep.exe 间歇性返回 0xFFFFFFFF，手工复跑即 0，三处调用共用；重试严格限于 `crash_like()`，**exit 1 绝不重试**（否则等于给真实违规两次机会）。R-005 因本文件改动两次自动 stale，均重跑 `tmp/_r005_check.py` 语义复查（record() 181 处 / 外部输出上的 In-NotIn 匹配 0 处 / 自产协议 1 处属契约）后 seal |
| 2026-12-23 | 层 1 编辑时闸门六处硬违规修复（H1–H6，第三轮三轴审查产出） | lang_check.py: 21 后缀静默→+19 UNVERIFIED/+2 真检查；hook_post_edit.py: rc==3 裸 reason→additionalContext | PASS 86 / FAIL 0 / SKIP 6（92 项） | `git checkout HEAD -- scripts/lang_check.py scripts/hook_post_edit.py scripts/pipeline_contract_test.py AGENTS.md verify/ledger.tsv` | H1 `.ps1` 由被证伪的"无只读检查器"改为 `[Parser]::ParseFile`（经 stdin，路径拼进 -Command 会退化成 -196608）；H2 根因在 `dsh-hook-protocol@0.3.0-rc.4/lib/index.js:278`，裸 `{"reason":..}` 的 rank=0 整条蒸发，改 `additionalContext` 后协议层实测 `ctx_len=153`；H3 `.jsx .pyi .pyx .kts .scala .hh .fs .rb .php .pl .lua .jl .r .swift .m .mm .bash .zsh .psm1 .bat .cmd` 21 项静默；H4 `no_silent_code_extension` 只探 6 个已在 UNVERIFIED 的后缀→改探 CODE_EXTS 全集并新增 `code_exts_declaration_agrees`；H5 docstring 缺三态；H6 混合场景 exit=3 却印「闸门通过」。**变异矩阵 7/7 全抓**（`tmp/_mut_decl.py`），过程中发现声明判据硬编码 `{".py",".pyi",".ps1",".psm1"}` 会让「关闭 .ps1 分支」变异体存活，去掉后两判据覆盖互补；`unverified->silent` 只有行为判据抓得到 |
| 2026-12-23 | 六层流水线首次落地（commit e5d88b6） | 无 → 层1(编辑时)+层2(提交前)+台账+快照+契约测试 | PASS 42 / FAIL 1 / SKIP 6 | `git revert e5d88b6` | 唯一 FAIL 是 `hooks.config_loaded`（hooks.json 晚于进程启动，需重启 harness 后重测）；SKIP 6 项 = ocr 端点/活体 MCP/bend/变异测试/semgrep/100x，均**未生效** |
| 2026-12-23 | precommit_checks.py 私钥判据精度修正 | 子串匹配 → 整行匹配 | PASS 42 / FAIL 1 / SKIP 6（同上次，未复跑全量） | `git checkout e5d88b6 -- scripts/precommit_checks.py` | 原判据把闸门自己的标记表判成私钥（5 处）。修正后真 PEM 头仍命中（两组阳性对照），自身不再误报（阴性对照） |
| 2026-12-23 | pipeline_contract_test.py ocr SKIP 判据 | 解析 CLI 文案 → 只认退出码+配置项语义 | `--only preshell,ocr` PASS 14 / FAIL 0 / SKIP 1 | `git checkout e5d88b6 -- scripts/pipeline_contract_test.py` | 原代码用 `"api" in out` 判 SKIP，会把限流/5xx 误报成 SKIP（违反 §6.7 第 6 条）。7/7 判据自测通过 |
| 2026-12-23 | 闸门自身三处假通过修正 + snapshot 契约组 + 台账悬空引用清零 | 契约 89 项（PASS 83 / FAIL 0 / SKIP 6） | `git checkout e5d88b6 -- scripts/ .dsh/pipeline-inventory.tsv AGENTS.md .semgrep.yml` | 新增 `snapshot` 组 5 项（含阴阳双对照）、`inventory` 组 2 项；台账 12 行 `--only node/python/git` 悬空引用改为 `toolchain`；修 `lang_check` 三态优先级（失败1 > 未验证3 > 通过0）；`.semgrep.yml` 补入 .gitignore 白名单（此前**未入库**）。**本轮抓到自身三处假通过**：① 阶段 11 脚本把 `"SKIP"` 当 `ok` 传 → 未生效被判通过；② 子进程 GBK 解码失败输出为空仍按 rc=0 判 PASS；③ 台账声称 `--only node` 等不存在的契约。详见 AGENTS.md §6.2.1.9 |
