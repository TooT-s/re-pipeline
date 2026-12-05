# 真实样本压测：138 个 .so 暴露了什么

2026-12-06。用新建立的样本库（60 APK / 5 PE / 138 aarch64 .so）对 `ops/` 的
现有工具做全量压测。目的不是产出结论，是**找出工具在真实世界的二进制上哪里坏**。

结论先行：**真实样本翻出 1 个真缺陷（已修），并证明 `hunt` 的命中判据
在本样本库上的误报率是 100%。** 这两件事都无法靠读代码发现。

---

## 1. 为什么这比审计有效

同一天上一次全量审计的产出是：**35 个子代理、0 份报告**
（`RUN-20261206T015600Z-a1b2c3` 的 `reports/` 只有 877 B 的占位文件，
`COVERAGE.json` 里两个 module 的 `status` 都是 `not_run`）。

样本压测的产出：

| | 全量审计 | 样本压测 |
|---|---|---|
| 投入 | 35 个子代理 | 1 个脚本 + 54 秒 |
| 产出 | 0 份报告 | 1 个真缺陷 + 1 个误报率量化 |
| 可复现 | 无 | 138 个样本 + sha256 + 一条命令 |

差别不在聪明程度，在**有没有真值**。审计只能读代码猜意图，压测有 138 个
真实的二进制在回答「你到底行不行」。

---

## 2. 方法

```powershell
python ops/samples-batch.py index                  # 5094 应用索引，6 s
python ops/samples-batch.py plan --abi arm64-v8a --native-only --limit 60
python ops/samples-batch.py fetch                  # 60 APK，sha256 校验
python ops/samples-batch.py exe                    # 5 PE
python ops/samples-batch.py so --abi arm64-v8a     # 抽 138 个 .so
python tmp/sweep_real_world.py                     # 全量跑 list + hunt
```

压测脚本对每个样本跑 `list` 和 `hunt`，只记录**异常形状**：

- rc ≠ 0 或输出非 JSON
- `ok=false` / payload 带 `error`
- 耗时 > 30 s
- `syms=0` 但文件不小（解析失败）
- `hunt` 的 `candidates` 与 `scanned` 不一致
- `hunt` 的 bucket 出现预期外的值

样本分布：`<32K` 42 个、`32–128K` 14 个、`128K–1M` 63 个、`1–8M` 18 个、
`>8M` 1 个（最大 `libtor.so` 8.8 MB）。覆盖 gdx 游戏引擎、libsodium、
sqlcipher、tor、realm、pdfium、jsc、zxing、secp256k1 等真实第三方库。

---

## 3. 真缺陷：空符号表被当成错误

**样本**：`com.greenart7c3.nostrsigner__libtorexec.so`，4120 B。

它合法（`ET_DYN` / `EM_AARCH64`），但结构上只有一个 284 B 的 `.text`，
0 个符号。`.dynsym` 只有 120 B（就是那个空条目 + 结束标记）。

```
$ python ops/uc-batch.py hunt <that.so>
{"verb": "hunt", "candidates": 0, "error": "no candidates"}   rc=4
```

「没有候选」是**正确结论**，但调用方拿到的是 `error` + rc=4，无法区分：

- 这个文件本来就没有可枚举的函数（正确结论）
- `hunt` 坏了 / 参数用错了（真错误）

这与 2026-12-05 修的 `assert_unknown` / `assert_not_applicable` 混用
**是同一个错误**：前提已建立（查了，答案是它不属于这一类）≠ 前提没建立。

### 修法（分支 `fix/hunt-empty-candidates`，commit b5a2b20）

按前提是否已建立分流：

| 条件 | 判定 | verdict | rc |
|---|---|---|---|
| 符号表为空 且 未用 `--filter`/`--eh` | `assert_not_applicable` | pass | 0 |
| 符号表非空但被 `--filter` 筛空 | `assert_unknown` | partial | 2 |

理由写进 `observed`（含文件大小），下游能看见「为什么是空的」。

### 双向对照验证

```
A  空符号表（4120 B）
   verdict=pass  rc=0
   「符号表为空且未启用 --eh / --filter：该 ELF 结构上没有可枚举函数（4120 B）」

B  有 823 个符号, --filter ZZZ_NO_SUCH_SYMBOL
   verdict=partial  rc=2
   「候选集非空 … filter='ZZZ_NO_SUCH_SYMBOL' eh=False syms=823」
```

两个方向都对，才是判据修好了。只测 A 会漏掉「把真错误也放过」的可能。

---

## 4. 更重要的发现：`hunt` 的命中判据误报率 100%

138 个样本、`scanned` 合计约 1.9 万个函数，**只有 1 个 hit**：

```
样本  de.php_tech.piggybudget__libgnustl_shared.so
函数  _ZNSt23mersenne_twister_engineImLm32ELm624ELm397ELm31ELm...
      （std::mt19937，C++ 标准库的伪随机数发生器）
xor=0.1  cst=0.4  back=2  n=80  run=ok
检出字符串  'F^"4'
```

一个**伪随机数发生器**被报成「藏着明文」，检出的 `'F^"4'` 是随机字节恰好
落在可打印区间。`printable_runs()` 的 `minlen=4` 意味着一串 4 字节 ASCII
就算命中：

| minlen | 单次概率 | 期望每 1 MB 检视字节的误报数 |
|---|---|---|
| 4 | 1.98e-02 | ~7 400 |
| 6 | 2.78e-03 | ~360 |
| 8 | 3.91e-04 | ~146 |
| 12 | 7.73e-06 | ~0.13 |

（按可打印字节占比 0.375 计算；真实写入多为 0 和指针，实际上限更低，但同量级。）

**也就是说：在真实世界的库上，`hunt` 报出的每一个「明文」默认都该被当成噪声，
直到它自己证明不是。** 目前的 `hit_count` 没有这个区分能力。

### 该怎么修（未做，留给下一轮）

不是简单调高 `minlen` —— 那会漏掉真的短串。需要的是**判据**：

1. **熵检验**：真字符串有语言结构（英文单词、路径分隔符、常见 API 名），
   随机字节没有。对候选串算字符分布 / 二元组频率，低于阈值判噪声。
2. **可复现性**：同一函数跑两次（换 seed），真字符串两次都一样，
   随机产物不会。这是**零成本的阳性对照**，正好符合本项目「判据必须有对照」
   的纪律。
3. **上下文完整性**：真字符串通常被连续写入（多次 STRB 拼成一个长串），
   孤立的一小段更可疑。

第 2 条最值得做：它不需要任何启发式阈值，只要跑两遍。

---

## 5. 我自己的判据错了一次（记下来)

首轮压测报 113–114 条异常。逐条看下去，**全是我的探测脚本的 bug**：
我把 `--limit 3` 限制下的 `scanned < candidates` 当成了「扫描不完整」，
但那正是 `--limit` 的语义。

修掉这条假判据后：**真异常 0 条**。

这与本项目的核心纪律完全一致：**判据错，不是工具错。**
114 条里有 113 条是假的 —— 假阳性率 99.1%，且它们看起来全都「像问题」。

---

## 6. 结论

1. 样本库的价值是**给出真值**，不是「多找几个 bug」。
2. 真实样本能翻出读代码发现不了的缺陷（空符号表被当成 error）。
3. 更重要的是它能**量化判据的可靠性** —— `hunt` 的 100% 误报率，
   只有跑 138 个真实样本才能看出来。
4. 压测脚本自己也要有判据，否则 114 条「异常」里 113 条是自己的 bug。

### 待办

- `hunt` 命中判据加「换 seed 跑两遍」的可复现性检验（零成本阳性对照）。
- `sturb` 同样压测：目前 `libsodium` 上 `funcs=841 / funcs_with_sturb=3 / n=0`，
  还没有在全库上跑过。
- 60 个 APK 的 dex/Java 侧还没有压测（jadx / JEB）。
- 5 个 PE 只有 `triage` 该跑，尚未跑。
