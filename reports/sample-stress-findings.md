# 真实样本压测：138 个 .so 暴露了什么

> **读前须知（2026-12-19 补）：本文 §4 关于 `hunt` 误报率的结论与 §8 的建议已被实测否掉** —— 「换 seed 跑两遍」不成立（unicorn 是确定性的），真正的缺陷是两个方向相反的判据缺陷，见 §8。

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

---

## 7. `sturb` 全库压测：判据修好了，但没有更多真串

### 7.1 压测结果

138 个样本 / 45.8 s / **函数总数 144381，其中带 sturb 模式 363（0.25%），
还原出的字符串总数 n=0**。异常 63 条，全部同一形状「`with_sturb>0` 但 `n=0`」。

先怀疑是判据问题。但绕开 score 直接看原始候选（`minlen=2, min_score=0`）
得到的是 `'\x00\x00'` / `'Q\x00g\x00gQQQgQgQggggg'` / `'#\x00'` 这类，
**score 全 0，是正确结论** —— 那 363 个「带 sturb 模式」是模式误报
（`mov`+`sturb` 在真实编译器输出里极常见）。

### 7.2 但确实存在一个真缺陷：词表白名单漏判

`_sturb_score`（`ops/uc_batch_lib.py`）只数一份 44 词硬编码词表
（`" the "` `" and "` `" https://"` `" aliyun "` `" logstore "` `" endpoint "` …，
明显是针对阿里云 `libsaasCorePlayer` 调的）。

**造阳性对照证明会漏**（`tmp/mk_sturb_pure.py`，纯 stdlib AArch64 编码器
+ 手写最小 ELF64 容器）：

| 构造的明文 | 还原率 | 旧 score | 结果 |
|---|---|---|---|
| `https://api.example.com/v1/video/player` | 1.000 | 5 | 通过 |
| `SELECT password FROM accounts WHERE uid=` | 1.000 | **1** | **被 min_score=3 丢弃** |
| `read the token in your first file` | 1.000 | 3 | 侥幸通过 |

三条都 100% 正确还原，差别只在词表里有没有那几个词。

### 7.3 九轮标定，每轮都推翻了上一轮

| 轮次 | 判据 | 结果 |
|---|---|---|
| R1 | printable ratio >= 0.95 | 309/516 负样本通过，判据废 |
| R2 | 熵 H >= 2.5 | 39/516（在 top40 有偏样本上看似 0） |
| R3 | n>=8 & H>=2.5 & alpha>=0.9 | 5/516，但那 5 条全是常量表 |
| R4 | nwords>=2 & vowel & mono | 0/516，但只 3 条阳性 |
| R5 | 扩到 25 条阳性 | 结构判据 22/25，仍 0 误报 |
| R6 | 补 `://` 与 TLD | 24/25，0/516 —— **但集合仍是 minlen=4** |
| R7 | 按生产 minlen={8,12} 重取 | 发现标定集合与生产集合**不是同一群** |
| R8 | 按生产语义 max-over-deltas | 误报 **11.2% / 15.3%**（这才是真实水平） |
| R9 | 加 clean（解码无 `\x00`） | 0.9% / 1.5% |
| R10 | 金标准暴露 TLD 子句过宽 | 换成「方案名正则 + 词长/噪声比」，**0/351** |

三个关键教训：

1. **标定的集合必须与生产的集合相同**。R1-R6 用 `minlen=4` 收 run，
   而生产默认 `minlen=12`、CLI 常用 8。长 run 是多个短 run 拼接的结果，
   更容易偶然满足结构判据 —— 所以 516 条负样本**不代表**生产会遇到的集合。
   这与 2026-12-05「阈值和坏掉的统计互相自洽」是同一类错误。
2. **误报必须按生产的真实语义统计**。生产是遍历所有 delta 取最高分，
   而我最初只挑一个「最优」delta 打分 → 得到虚假的 0.00%。
3. **`clean` 是必要条件，不是判据**。`_sturb_decode` 把非可打印字节变成
   `'\x00'`，结果含 `\x00` 就说明这个 delta 没解全。R1 判它无效，那是
   在错集合上得出的结论。

### 7.4 金标准：报告里人工确认过的 7 条

`reports/saascoreplayer-crypto-sls.md` 第 10 节用 `tmp/sturb_deobf.py`
人工确认了 `libsaasCorePlayer.so` 上 7 条 sturb 密文，并与 IDA 反编译的
`src[i] -= K` 交叉验证了 delta。这是**唯一一组外部独立确认过的阳性**。

| 函数 | delta | 长度 | 明文 |
|---|---|---|---|
| `0x14fa9c` | 5 | 142 | `Please provide correct license key before play…` |
| `0x11a524` | 7 | 112 | `license authorization failed…` |
| `0x11c388` | 3 | 112 | 同上（另一条路径） |
| `0x1f6b78` | 2 | 83 | `https://videocloud.cn-hangzhou.dualstack.log.aliyuncs.com/logstores/newplayer/track` |
| `0x1e0360` | 4 | 44 | `https://vod.cn-shanghai.aliyuncs.com/pooooo+` |
| `0x2f2764` | 13 | 30 | `https://dns.alidns.com/resolve` |
| `0x2f927c` | 2 | 61 | `https://alivc-player.oss-cn-shanghai.aliyuncs.com/playerTest/` |

修后判据 **7/7 全部检出，delta 与长度逐条吻合**（`tmp/gate_sturb_golden.py`）。

### 7.5 新判据与四段 gate

任一条成立即算命中（必要条件：解码结果不含 `\x00`）：

- **A** 旧词表 score >= 3 —— 保留原行为，不回归
- **B** URL 方案名 `[A-Za-z][A-Za-z0-9+.\-]{1,15}://`（排除 `;;;://////` 这类填充）
- **C** 语言结构：>=2 个含元音的字母块 + 至少一个 >=4 字母的块
  + 噪声字节（`{}[]$~^|\``）<=12% + 元音比 0.20-0.55 + 单调性 <=0.75

| gate | 内容 | 结果 |
|---|---|---|
| 1a | 自造 25 条真实形态 | 24/25（`Forbidden` 单单词刻意接受漏判） |
| 1b | 金标准 7 条 | **7/7**，delta/长度逐条吻合，多报 3 条 |
| 2 | 全库误报（生产路径 `sturb_scan(min_score=0)` 产生 351 条候选） | **1 个唯一串** `OuSy[w_zavcx`（4 行） |
| 3 | 138 库扫描面（funcs / with_sturb） | 逐样本相等 |

### 7.6 诚实边界：修好判据并没有多检出真串

全库仍是 **n=11**（`libsaasCorePlayer` 单库 7 条金标准 + 4 条可读片段），
`corpus/native/arm64-v8a` 的 138 个 F-Droid 库里 **n=2，两条都是同一误报串
`OuSy[w_zavcx`**（`de.lihotzki.pixelflood__libpixelflood.so` 与
`eu.droogers.smsmatrix__librealm-jni.so` 各 2 个 minlen）。

这跟报告第 10 节的结论一致：逐字节 `sturb` 是**针对 `libsaasCorePlayer`
定向使用**的混淆手法，不是编译器共性产物。修判据的价值不在「多挖到东西」，
而在于**以后遇到同类样本时不会再漏** —— 而这一点只有靠阳性对照才能确认。

### 7.7 envelope 判据：阴性被当成 fail（已修）

§7.1 那轮压测之后，用 `--envelope` 重跑才发现更严重的一层：**138 个库里
137 个报 `verdict=fail` / `exit=1`**，断言是

    [fail] 解出至少 1 条字符串  observed=0

「这个库没有这类混淆」是**正确结论**，却被判成扫描失败。按退出码门控的调用方
（包括 CI，包括我自己写的压测脚本）会把 99% 样本的阴性结论读成「工具坏了」。
这与 `fix/hunt-empty-candidates` 的空符号表是同一族缺陷。

#### 修法：按「前提是否建立」分档

| 前提 | 断言 | verdict |
|---|---|---|
| 无 mov+strb 序列 | not_applicable | pass |
| 有槽位但无连续段 | not_applicable | pass |
| 有连续段但无 ldrb->sub 环 | not_applicable | pass |
| 有环但默认 delta 未命中 | **unknown** | partial |
| 有环且穷举 256 delta 仍 0 | not_applicable | pass |
| `--filter` 过滤后为 0 | not_applicable | pass |

第 4 档保留 `unknown` 是刻意的：默认只试声明的 delta 加 0..25 兜底，打不出
不能证明不存在。加 `--sturb-exhaustive` 穷举 256 个 delta 后才降到
not_applicable —— 那才是「证明不存在」。

#### 三个必须区分的量

| 量 | 定义 | 为什么不能合并 |
|---|---|---|
| `funcs_with_sturb` | 有 >= minlen 个 mov+strb 槽位的函数（含零散） | 这是 12-06 之前就有、并已写进报告的指标（全库 363），改语义会让 138 库基线失效 |
| `funcs_with_runs` | 其中还存在 >= minlen 个连续槽位段 | 干净的 `libandroidndkgif.so` 有 6 个函数满足前者、**0 个**满足后者 |
| `n_delta` | 有 ldrb->sub 解密循环的函数 | 真混淆的标志，但**不充分**（见下） |

#### 穷举 256 delta：12 个 partial 全部是环检测误报

对 12 个「有解密环但默认 delta 未命中」的库做 256 delta 穷举：

| 库 | best score | 结论 |
|---|---|---|
| 10 个 | 0 | 环与 sturb 无关 |
| `libtor.so` | 3（`ReRReRReRReRReRReR@@@RReRRRe@ReR`） | 位图数据 |
| `libjsc.so` | 0 | — |

**真漏判 0 个**。`ldrb -> sub` 在 base64 / CRC / 哈希循环里遍地都是，它只能当
嫌疑信号，不能当混淆证据。

#### 新发现的误报类：周期表数据

穷举把 delta 扩到 0..255 后，判据 C 又多放出来一类：

| 伪串 | 单字节最高占比 |
|---|---|
| `ReRReRReRReRReRReR@@@RReRRRe@ReR` | 0.594 |
| `qEq/q/E////EEqEq/E//q/EqEqEq/q/` | 0.387 |
| 6 条金标准真串 | 0.084 - 0.159 |

阈值取 0.30，两侧都有余量。注意这**挡不住** `OuSy[w_zavcx`（占比 0.083，
12 种字节）这类短随机 ASCII，它需要别的证据（上下文连续性 / 交叉引用），
目前仍会误报，已记在 §8。

#### 判据自检：gate 自己也要有阳性对照

新建 `tmp/gate_sturb_verdict.py`（8 case 四象限回归）后，「8 个全 pass」并不能
说明什么 —— 那些 case 本来就都该 pass。所以补
`tmp/gate_sturb_verdict_selfcheck.py`：往 `ops/` 的副本里注入 3 个错误，
确认 gate 会报 FAIL：

| 注入 | gate 是否抓到 |
|---|---|
| 删掉 `n_delta` 分支 | 抓到（A/F 变 partial） |
| 删掉 `--filter` 分支 | 抓到（D 变 fail） |
| 让 `sturb_scan` 恒返回空 | 抓到（C/D/E 变 partial） |

#### 我在这一轮里写错两次，都是 gate 抓到的

1. 周期守卫写成 `max(s.count(c) for c in set(s)) >= 0.30` —— 那是**计数**不是
   占比，只要有重复字节就恒真，C 分支被整体旁路，gate1a 从 24/25 掉到 6/25。
2. 一开始直接把 `funcs_with_sturb` 的语义改成「有连续段」，导致 gate3
   （138 库基线）失败。正确做法是保留原字段、新增 `funcs_with_runs`。
   否则 gate3 只能靠重造基线通过 —— **那等于自己改考卷**。

#### 结果

| | 修复前 | 修复后 |
|---|---|---|
| 138 库 verdict | fail/rc1 乘 137，pass 乘 1 | **pass/rc0 乘 126**，partial/rc2 乘 12 |
| 金标准 | 7/7，n=11 | 7/7，n=11（不变） |

### 7.8 仍未做

- `sturb_scan` 对「完全 strip 且无 `.eh_frame`」的库静默返回 `funcs=0/n=0`，
  不报错也不 `not_applicable` —— 与 hunt 空符号表同源，尚未修。
  双向对照的做法已经清楚：空符号表 → `assert_not_applicable`，
  有符号但过滤后为空 → `assert_unknown`。

---

## 8. `hunt` 命中判据（2026-12-07 已修，两个独立缺陷）

第 4 节说误报率 100%，第 8 节待办①建议「换 seed 跑两遍」。**那条建议是错的**，
实测否掉了；真正的缺陷有两个，且方向相反。

### 8.1 「换 seed 跑两遍」不成立（建议被实测否掉）

同一函数跑两次，`strs` 完全相同：

```
run1 hits=2 strs=['F^"4']      run2 hits=2 strs=['F^"4']
```

unicorn 是确定性的，随机字节也是确定性的。换 seed 只会换掉一批确定性字节，
不会让它们变得「不一致」。可复现性检验对**确定性模拟器**没有区分力。

### 8.2 缺陷一：命中判据 = `strs 非空`（误报）

`ops/uc-batch.py` 原文一行 `hits = [x for x in results if x.get("strs")]`。
`printable_runs` 的 `minlen=4`，按可打印字节占比 0.375 算单次概率 1.98e-2 ——
每 1 MB 检视字节期望约 7400 个假阳性。`std::mt19937` 的 `'F^"4'` 就是这么来的。

修法：复用已被压测校准的 `_sturb_score`（金标准 7/7），不新造阈值。
`'F^"4'` 得 0 分，`libc.so` / `SELECT password FROM users` / `android/content/pm`
都得 3 分，真串与噪声在这个判据上不重叠。

新增 `--hunt-min-score`（默认 3）与 `--hunt-min-str-len`（默认 4）。
**长度门槛必须独立**：第一版复用了 `--min-len`（sturb 的语义，默认 12），
于是 `--hunt-min-score 0` 也看不到 4 字节串 —— 静默遮蔽证据。
两个动词各有各的长度语义。

### 8.3 缺陷二：逐字节写入的明文永远收不到（漏报，更严重）

这个比误报更根本，是造阳性对照时才暴露的。

`on_write`（`ops/uc_batch_lib.py`）每次 store 只做
`mem_read(address, size)` + `printable_runs(raw, minlen=4)`。而 `strb` 是
**逐字节**写，`size=1` 永远小于 4 —— 一个字节一个字节拼出来的明文根本收不到。
逐字节 `strb` 正是 sturb 混淆的形态（`ops/uc_batch_lib.py:951-957` 的注释自己写了）。

实测人造阳性对照（33 次 `strb` 拼出 `https://api.example.com/v1/secret`）：
```
修复前  insn=103  wc=33  strings=[]          ← 函数执行了, 明文在内存里, 一个字没收到
修复后  insn=103  wc=33  strings=['https://api.example.com/v1/secret']
        strings_from_runs=1
```

修法：`on_write` 记录所有 `size<=4` 的写入区间，跑完合并成连续区间后整体重读
（单区间封顶 4 KB，避免散乱写入把整个地址空间读一遍）。

**两个缺陷方向相反**：判据太松（什么噪声都收）掩盖了收集太窄（真串收不到）。
修判据的时候不会发现收集的洞，因为收不到串时 `strs` 是空的、`hits` 自然也是空的 ——
只有人造一个「已知一定有明文」的样本才能逼出来。

### 8.4 阳性对照：手工构造 arm64 ELF

本机没有 NDK / 交叉编译器（`clang` 不在 PATH，`android-sdk` 里也没有），
所以 `tmp/make_hunt_positive.py` 直接用 `struct` 拼一个最小 ELF64 aarch64 共享对象：

- `.text` @ `0x1000`，103 条指令
- 函数 `payload_decrypt`：`sub sp, sp, #256` 腾出可写空间，然后每字节
  `movz w10, #密文` / `eor w10, w10, w13` / `strb w10, [sp, #i]`，最后 `ret`
- 密文 = `https://api.example.com/v1/secret` 逐字节 XOR `0x5A`
- 输出缓冲用 SP 相对寻址，不依赖任何绝对地址（`emulate` 已把 SP 设到可写页）

用 `movz`/`strb` 展开立即数而不是从 `.rodata` 读，是**故意的**：那正是
sturb 混淆的形态，也正是缺陷二藏身的地方。

ELF 结构上踩过三个坑（都会让 pyelftools 直接抛异常，不是静默错误）：
1. `.symtab` 的 `sh_link` 必须指向一个 `SHT_STRTAB` 节，指 0 会报
   `SHT_SYMTAB section points at section 0 of type SHT_NULL, expected SHT_STRTAB`
2. 必须有第 5 个节描述 `.strtab` 本体（否则 `sh_link=4` 越界）
3. `e_shstrndx` 必须是 `.shstrtab` 在节表里的**索引**（第 2 项），不是 3

### 8.5 全库复测结果

```
样本 138 个 / 35.0s / scanned 合计 34017
命中文件数 1, 命中函数数 1
   app.tice.TICE.production__libsodium.so  crypto_core_salsa20
   score=3  strs=['expand 32-byte kQs']
被拒的函数 31, 涉及 64 个唯一串, 分数分布 {"0": 64}
```

- 唯一命中是 `expand 32-byte k`（Salsa20 的 sigma 常量），**不是误报** ——
  真实的协议常量，出现在 libsodium 里完全合理。旧判据漏掉它（收不到逐字节串），
  新判据抓到并正确判为 3 分。
- 被拒的 64 个唯一串**全部 0 分** —— 拒的都是噪声。
- `'7?NF'` 这类 4 字节噪声曾和真串一起躺在 `hits[].strs` 里稀释证据，
  已改为只保留通过判据的串（完整原始列表仍在 `results[].strs`，
  判据拒绝不等于掩盖）。

### 8.6 gate 与阴性对照

`tmp/gate_hunt_hit_criteria.py` **13/13**，阴性对照（把旧一行判据贴回）**12/13**。
四条判据里最关键的是 **N2「拒绝 ≠ 掩盖」**：`hits == 0` 的同时
`results[].strs` 必须仍有原始串。只测 N1 的话，「把 hunt 改成永远不命中」也能全绿。

**P2 是判据自洽检验**：`--hunt-min-score 0` 时必须能重新接受噪声串 ——
证明拒绝确实来自这个阈值，而不是来自某个「反正永远是 0」的死路径。
第一版这条就 FAIL 了（`hit_count=0` always），由此发现 `--min-len` 复用的坑。

---

## 9. 待办（2026-12-07 更新）

- `sturb_scan` 对「完全 strip 且无 `.eh_frame`」的库静默 `funcs=0/n=0`，需按
  空符号表 / 过滤为空两种情况分别 `assert_not_applicable` / `assert_unknown`。
- 60 个 APK 的 dex/Java 侧还没有压测（jadx / JEB）。
- 5 个 PE 只跑了 `die`，`capa`/`floss`/`yara`/`goresym` 尚未跑。
  （`capa` 在 ACE-Base64.dll 上 vivisect 后端必崩 0xC0000409，3 次重试后
  `verdict=partial`，驱动诚实报 unknown，这是正确行为。）
- `hunt` 的 `results[].strs` 与 `hits[].strs` 现在语义不同（前者全量、后者过判据），
  下游若只看 `results` 会重新看到噪声 —— 文档已注明，无代码强制。
