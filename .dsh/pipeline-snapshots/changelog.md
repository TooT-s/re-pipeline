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
| 2026-12-23 | 层 1 编辑时闸门六处硬违规修复（H1–H6，第三轮三轴审查产出） | lang_check.py: 21 后缀静默→+19 UNVERIFIED/+2 真检查；hook_post_edit.py: rc==3 裸 reason→additionalContext | PASS 86 / FAIL 0 / SKIP 6（92 项） | `git checkout HEAD -- scripts/lang_check.py scripts/hook_post_edit.py scripts/pipeline_contract_test.py AGENTS.md verify/ledger.tsv` | H1 `.ps1` 由被证伪的"无只读检查器"改为 `[Parser]::ParseFile`（经 stdin，路径拼进 -Command 会退化成 -196608）；H2 根因在 `dsh-hook-protocol@0.3.0-rc.4/lib/index.js:278`，裸 `{"reason":..}` 的 rank=0 整条蒸发，改 `additionalContext` 后协议层实测 `ctx_len=153`；H3 `.jsx .pyi .pyx .kts .scala .hh .fs .rb .php .pl .lua .jl .r .swift .m .mm .bash .zsh .psm1 .bat .cmd` 21 项静默；H4 `no_silent_code_extension` 只探 6 个已在 UNVERIFIED 的后缀→改探 CODE_EXTS 全集并新增 `code_exts_declaration_agrees`；H5 docstring 缺三态；H6 混合场景 exit=3 却印「闸门通过」。**变异矩阵 7/7 全抓**（`tmp/_mut_decl.py`），过程中发现声明判据硬编码 `{".py",".pyi",".ps1",".psm1"}` 会让「关闭 .ps1 分支」变异体存活，去掉后两判据覆盖互补；`unverified->silent` 只有行为判据抓得到 |
| 2026-12-23 | 六层流水线首次落地（commit e5d88b6） | 无 → 层1(编辑时)+层2(提交前)+台账+快照+契约测试 | PASS 42 / FAIL 1 / SKIP 6 | `git revert e5d88b6` | 唯一 FAIL 是 `hooks.config_loaded`（hooks.json 晚于进程启动，需重启 harness 后重测）；SKIP 6 项 = ocr 端点/活体 MCP/bend/变异测试/semgrep/100x，均**未生效** |
| 2026-12-23 | precommit_checks.py 私钥判据精度修正 | 子串匹配 → 整行匹配 | PASS 42 / FAIL 1 / SKIP 6（同上次，未复跑全量） | `git checkout e5d88b6 -- scripts/precommit_checks.py` | 原判据把闸门自己的标记表判成私钥（5 处）。修正后真 PEM 头仍命中（两组阳性对照），自身不再误报（阴性对照） |
| 2026-12-23 | pipeline_contract_test.py ocr SKIP 判据 | 解析 CLI 文案 → 只认退出码+配置项语义 | `--only preshell,ocr` PASS 14 / FAIL 0 / SKIP 1 | `git checkout e5d88b6 -- scripts/pipeline_contract_test.py` | 原代码用 `"api" in out` 判 SKIP，会把限流/5xx 误报成 SKIP（违反 §6.7 第 6 条）。7/7 判据自测通过 |
| 2026-12-23 | 闸门自身三处假通过修正 + snapshot 契约组 + 台账悬空引用清零 | 契约 89 项（PASS 83 / FAIL 0 / SKIP 6） | `git checkout e5d88b6 -- scripts/ .dsh/pipeline-inventory.tsv AGENTS.md .semgrep.yml` | 新增 `snapshot` 组 5 项（含阴阳双对照）、`inventory` 组 2 项；台账 12 行 `--only node/python/git` 悬空引用改为 `toolchain`；修 `lang_check` 三态优先级（失败1 > 未验证3 > 通过0）；`.semgrep.yml` 补入 .gitignore 白名单（此前**未入库**）。**本轮抓到自身三处假通过**：① 阶段 11 脚本把 `"SKIP"` 当 `ok` 传 → 未生效被判通过；② 子进程 GBK 解码失败输出为空仍按 rc=0 判 PASS；③ 台账声称 `--only node` 等不存在的契约。详见 AGENTS.md §6.2.1.9 |
