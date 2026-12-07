# 「没匹配」被报成「没有」—— `filter` 下的 total 语义

2026-12-08。第三例同形缺陷。前两例见
[coverage-denominator-refutation.md](coverage-denominator-refutation.md)。

## 一、可复现的最小对照

样本 `D:/Wuthering Waves/Wuthering Waves Game/Client/Binaries/Win64/AntiCheatExpert/ACE-BASE.sys`
（704 KB 的 `.text`，真实函数 **3348** 个）。

| 调用 | `total` | `truncated` | `verdict` |
|---|---|---|---|
| `cli-ghidra funcs` 无 filter, `limit=3` | **3348** | True | pass |
| `cli-ghidra funcs` `filter=ZZZ_NO_SUCH_FN_ZZZ`, `limit=3` | **0** | **False** | **fail / exit=1** |

同一个二进制、同一次调用族。第二行向消费者宣布了两件错误的事：

1. `total=0` —— 这个二进制里**没有函数**。事实是有 3348 个。
2. `truncated=False` —— 你看到的是全部。事实是过滤把它全屏蔽了。

三个后端行为一致（都是 `verdict=fail exit=1`），但断言构成不同：

| 后端 | `total` | `count` | `caps.returned` | 断言 |
|---|---|---|---|---|
| `cli-ghidra` | 0 | 0 | 0 | 1 pass + 2 fail |
| `cli-bn` | 0 | 0 | 0 | 2 fail |
| `cli-ida` | 0 | 0 | 0 | 2 pass + 2 fail |

`cli-ida` 有 2 条 pass —— 同一情形三个后端给出三种断言形状，说明这不是某一个
driver 的笔误，而是**判据层面缺一个概念**。

## 二、`batch` 动词同病

`cli-ghidra batch {"min_size": 999999999}`（把所有函数都过滤掉）：

```
verdict=fail exit=1
candidates=0 requested=0 decompiled=0 errors=0 chars=0
```

代码 `ops/ghidra-batch.py:2235-2240`：

```python
req = payload.get("requested") or 0
errs = payload.get("errors") or 0
if req:                                    # ← 0 时静默跳过
    ratio = errs / float(req)
    ev.record("反编译错误率", ..., verdict="pass" if ratio <= 0.20 else "fail")
```

`if req:` 为假 → **比率断言被静默跳过且无 `not_applicable` 标记**。剩下的
`assert_count(decompiled, 1)` 与 `assert_count(chars, 1)` 判 fail，于是：

> 消费者读到：反编译这个二进制失败了。
> 事实是：过滤条件没有匹配到任何函数。

`ops/bn-batch.py:2710`、`ops/ida-batch.py:1403`、`ops/jadx-batch.py:846` 是同一段
代码的复制（jadx 那处用 `source_files + err_count` 做分母，形状略异但同类）。

## 三、为什么这是同一类错的第三例

| 实例 | 报的量 | 应该报的量 | 后果 |
|---|---|---|---|
| `by_section` 只列有函数的段 | 「有函数的段」 | **全部可执行段** | 11.9 MB 的 `.vmp` 在输出里不存在 |
| rA/bpm 逐 dex 比值 | 「每个 dex 的比值」 | **体积加权聚合** | 3 个方法的副 dex 把上界抬到 465 |
| `total` 在 filter 后重算 | 「匹配数」 | **扫描面** | 「没匹配」= 「没有函数」 |

共同形态：**判据报的量不是它要报的量，而且退化方向总是「有 → 无」。**
三者都会让 `truncated/coverage/verdict` 读起来像一个完整的结论。

## 四、正确模式其实已经在代码里

`ops/ghidra-batch.py:921` 的 `read_segments` 注释：

```
--limit 此前被静默忽略: 该函数不读 args, 永远返回全部内存块。
现在收集可以停, 计数不能停 —— 与 read_data 同一手法。
```

实现（`:932-936`）：

```python
total = 0
for b in program.getMemory().getBlocks():
    total += 1                                        # ← 计数在 continue 之前
    if len(rows) >= lim:
        continue
    rows.append({...})
```

**「收敛集可以停，计数不能停」这个模式已经存在并且写下了注释**，只是没有用在
`funcs` 的 `filter` 路径上。所以这不是需要新发明的设计，是把已有惯例贯彻到底。

## 五、修复要求（已派给子代理）

1. 三个 driver 都要改：`ops/ghidra-batch.py`、`ops/bn-batch.py`、`ops/ida-batch.py`。
2. 三个数分开：`total` = 扫描面（filter 前）、`matched` = filter 后匹配数、
   `count` = 本次返回数。
3. `filter` 不匹配时 `assert_unknown` / `assert_not_applicable`，明确说明
   **是过滤没匹配，不是二进制没函数**。
4. `batch` 的 `if req:` 空跳要补 `assert_not_applicable("错误率", "候选数 0（过滤条件未匹配）")`。
5. `caps.truncated` 会因此从 `False` 变 `True`（`returned=0 < total=3348`）——
   这是**正确**的，语义是「相对扫描面被截断」，要写进注释。

## 六、gate

`tmp/gate_filter_total.py`（已入库），13 条，全含阳性对照：

- **F1** 基线：无 `filter` 时 `total > 1000`（先证明对照成立，否则后面无意义）
- **F2** `filter` 不匹配时 `total` 不得塌成匹配数
- **F3** `filter` 不匹配不得判 `fail`
- **F3b** 阳性对照：`filter` 匹配到东西时必须 `pass`，防「什么都不判」作弊
- **F4** 第二样本 `hrkill`（只有 1 个函数）

### 这个 gate 自己写坏过一次

第一版 13 条全红，而同一调用在 CLI 上手工跑是 3348。原因：`call()` 辅助函数
把动词名塞进了 args 字典（`a["mode"] = mode`），driver 当成未知键，输出退化成
空 payload。

教训与 `reports/coverage-denominator-refutation.md` §5 同一条：
**生成判据的脚本本身也要被证伪**。一个全红的 gate 和一个全绿的 gate 一样可疑，
两者都必须先用手工可复现的对照锚定。
