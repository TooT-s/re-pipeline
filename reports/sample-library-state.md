> 从 AGENTS.md 移出（2026-12-14）。原文逐字保留，未做删改。
> 移出原因：AGENTS.md 每轮都注入（上限 65244 字节），而本节是历史证据，按需读即可。

### 0.5 现状（2026-12-06 04:25）

样本库已建成并压测过一轮：

| 桶 | 数量 | 体积 | 校验 |
|---|---|---|---|
| `corpus/android/` APK | 60 | 490.5 MB | sha256 全通过 |
| `corpus/windows/` 真 PE | **2** | **3.3 MB** | sha256 全通过 |
| `corpus/windows/` 分发包 ZIP | 3 | 493.7 MB | sha256 全通过 |
| `corpus/native/arm64-v8a/` .so | 138 | 81.0 MB | 138/138 是 aarch64 |

- 来源：F-Droid（清华 TUNA 镜像，5094 应用 / 2996 含 native code）+ 5 个公开
  下载条目（其中 2 个是真 PE：7z2408-x64.exe / putty.exe；另 3 个是**分发包
  ZIP**：notepad++-portable.zip / SysinternalsSuite.zip / PowerShell-7.4.6-win-x64.zip）。
- **`stat` 于 2026-12-08 改为按真实 magic 分桶（commit `9271b12`）**：原实现完全
  信任 `manifest.items[*].kind`，而 `cmd_exe` 对 PE_SAMPLES 5 条一律写
  `"kind": "pe"` —— 于是报 `pe n=5 / 497.1 MB`，真相是 **2 / 3.3 MB**：计数虚高
  2.5x、体积虚高 **149.3x**。现在新增 `_magic_kind()`（magic 优先，扩展名只在
  zip 内区分 apk；`MZ` 必须叠 `PE\0\0`@e_lfanew 才算 pe，否则 `mz-stub`），并把
  「声明与真实不符」作为 `declared_wrong` 字段 + `assert_note` **持续报出来**。
  gate `tmp/gate_magic_kind.py` **PASS 31 / FAIL 0**，六分支各有人造阳性对照
  （库里只覆盖 pe/zip 两支，apk/so/mz-stub/other 零样本 —— 不造对照，
  「它认得 apk」就是未验证的声明）。
- **`cmd_exe` 仍写 `"kind": "pe"`**（历史 manifest 已按此归档，改它会让 `verify`
  的 65 条对不上）；分发包的 `kind` 留到下次重跑 `fetch` 时修，`declared_wrong`
  会一直把这件事报出来。
  `corpus/manifest.json` 是真账（65 条），已纳入 git；二进制不入 git，靠它复现。
- **压测结论见 [reports/sample-stress-findings.md](reports/sample-stress-findings.md)**：
  138 个真实 .so 翻出 1 个真缺陷（空符号表被当成 error，已修 → `fix/hunt-empty-candidates`），
  并证明 **`hunt` 的命中判据在本库上误报率 100%**（唯一 hit 来自 `mersenne_twister_engine`，
  伪随机数被报成"藏着明文"）。
- **`hunt` 的命中判据已修（2026-12-07，commit `533cd01`），而且是两头都坏**：
  判据太松（`strs` 非空就算命中，minlen=4 每 MB 约 7400 个假阳性）**并且**
  收集太窄（`on_write` 只看单次 store，`strb` 逐字节写 size=1 < minlen=4，
  逐字节拼出的明文永远收不到 —— 那正是 sturb 混淆的形态）。现在用
  `_sturb_score`（词表/URL/语言结构三选一，`--hunt-min-score` 默认 3）判命中，
  并把写入区间合并后整体重读。全库复测：命中 1 个，是 libsodium 的
  `expand 32-byte k`（Salsa20 sigma 常量，真串）；被拒 64 个唯一串全部 0 分。
  **报告里「换 seed 跑两遍」的建议是错的**——unicorn 确定性，两次运行完全一样。
  阳性对照是人造样本 `tmp/hunt_positive.so`（`tmp/make_hunt_positive.py` 用
  struct 手拼 arm64 ELF，无 NDK 也能造），33 次 `strb` 拼出已知明文。
  用它的输出前先读 [reports/sample-stress-findings.md](reports/sample-stress-findings.md) §8。
- `sturb` 已全库压测并**修好判据**（→ `fix/sturb-score`，已合并）：原来只数一份 44 词硬编码
  词表，阳性对照证明 `SELECT password FROM ...` 100% 正确还原却被丢弃（score=1 < min_score=3）。
  现改为「词表 | URL 方案名 | 语言结构」三选一 + 解码结果不得含 `\x00`。
  四段 gate 全 PASS：自造 25 条 24/25、**金标准 7/7**（`libsaasCorePlayer.so` 上报告人工确认过
  的 7 条密文，delta 与长度逐条吻合）、全库误报 **1 个唯一串**（`OuSy[w_zavcx`，跨 2 库 ×
  2 个 minlen = 4 行）、138 库扫描面逐样本不变。
  诚实边界：**判据修好后 corpus 138 库上并没有多检出真串**（全库 n=2，两条都是同一误报串
  `OuSy[w_zavcx`）——逐字节 `sturb` 是对 `libsaasCorePlayer` 定向使用的手法，不是编译器共性。
- `sturb` 的 **envelope 判据**也已修（→ `fix/sturb-verdict`，已合并）：原来 137/138 个库报
  `verdict=fail` / `exit=1`，因为「解出至少 1 条字符串」对阴性样本恒 fail —— 而「这个库没有
  这类混淆」是**正确结论**。现按前提分档：无槽位 / 无连续段 / 无 `ldrb->sub` 环 都判
  `not_applicable`；有环但默认 delta 未命中判 `unknown`（partial/exit 2，诚实的不确定）；
  加 `--sturb-exhaustive` 穷举 256 个 delta 仍 0 命中才降为 `not_applicable`（**证明不存在**）。
  138 库分布：`fail/rc1` ×137 → **`pass/rc0` ×126 + `partial/rc2` ×12**；金标准仍 7/7。
  三个量不要混：`funcs_with_sturb`（含零散槽位，历史指标，改了会让基线失效）、
  `funcs_with_runs`（其中存在连续段的那部分，只有它进解码）、`n_delta`（有解密环，是嫌疑
  不充分 —— 12 个 partial 穷举 256 delta 后真漏判 0 个，`ldrb->sub` 在 base64/CRC/哈希里遍地都是）。
- `ops/` 49 个已注册 .py；`uc-batch` 实测：`sweep --budget 40` **26.89 s → 0.77 s**，
  `build_uc` **635 ms → 3.4 ms**。已放弃的审计脚本收在 `ops/_abandoned/`（只入库 README）。
- 已知未做：`sturb_scan` 对「完全 strip 且无 `.eh_frame`」的库静默返回 `funcs=0/n=0`
  （本库 138 个里 0 例，是理论情形而非已观测缺陷）；**PE 侧只跑了 `die`，而且是 2 个
  真 PE**（`7z2408-x64.exe` / `putty.exe`）—— 原措辞「5 个 PE 只跑了 `die`」是错的，
  那 5 条里有 3 条是分发包 ZIP，见本节上面的 magic 分桶。
  （`hunt` 的命中判据已于 2026-12-07 修好，见上。）
- **60 个 APK 的 dex/Java 侧已于 2026-12-08 压测并修好一个真缺陷**（commit `2f43474`，
  分支 `fix/dex-legal-bytes`）。`_dex_headers` 原写 `legal = hsize + d_size`，漏掉
  `data_off - hsize` 那一整段 ID 表，于是 `appended_bytes = zip_size - legal` 把
  **正常 APK 的 ID 表**当成「壳追加上去的加密载荷」：
  - 72/72 个 corpus dex 同时满足 `naive != decl` **且** `true == decl`（答案唯一）
  - 修前 60/60 无壳 APK 都印「另外 N MB 是壳追加上去的」，虚报合计 **48.8 MB**
  - 判别力反而变好：正常样本 `rA` 从 0.671–0.875 变成**恰好 1.000**，壳 0.0676
    → 分离度 10.9x → **14.8x**；壳样本改后仍 `fail`（没漏判）
  - gate `tmp/gate_dex_legal.py` **PASS 20 FAIL 0**；全量回归 60/60 `rA=1.000`、
    `appended=0`，`biz=0` 恰好 7 个（与驱动注释逐字吻合）
  - 新增 `ids_bytes` 字段把 ID 表单独暴露，证据里能区分「ID 表」与「真追加」
  - 修这个缺陷时我自己又犯了两个错，都留档在 commit message 里：语义方向判反
    （把壳的签名 `legal < decl` 判成 unknown）、`mode="eq"` 该写 `"equal"`
    （`_compare` 落到兜底 False，被 record 的矛盾守卫抓成 fail）
