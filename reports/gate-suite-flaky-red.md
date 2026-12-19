# 默认档的间歇性红：taplmatch 12 次里红 1 次，根因是共享的固定文件名

> **读前须知（2026-12-20 补）：本文末节否定了文中的一个假设** ——
> 关于 sturb_verdict 的「共享固定路径」猜想不成立，末节已更正为 uc-batch 的 C 层崩溃。

写于 2026-12-20 01:20。

## 现象

连跑两次 `D:/python.exe tmp/run_all_gates.py`（默认 fast 档 42 条，中间无任何改动）：

| 第几次 | 结果 |
|---|---|
| 1 | GREEN 41 / **非绿 1**：`taplmatch RED PASS 9 FAIL 1 (rc=1)` |
| 2 | **GREEN 42 / 非绿 0** |

单独跑 `gate_taplmatch.py` 也基本全绿。

## 量化

连跑 `gate_taplmatch.py` 12 次：**GREEN 11 / RED 1（8.3%）**。
失败的那一次给出具体断言：

```
[FAIL] P6 _abandoned 里带断言的缺陷仍被报出
```

## 根因

P6 会**在 `ops/_abandoned/` 下写一个固定名字的变异体文件**，然后扫描 `ops/` 看它是否被报出：

```python
mut = os.path.join(ROOT, "ops", "_abandoned", "_mutant_verdict.py")   # 固定名
...
finally:
    if os.path.exists(mut): os.remove(mut)                            # 自己删
```

同一时刻只要还有**另一个进程在扫 `ops/`**（默认档里有多条 gate 都会扫 `ops/`，
或者两个 gate 实例并发），就会出现：A 写完 → B 开始扫 → A 在 finally 删掉 →
B 扫到一半文件没了 → `hit_mut=False` → **P6 判红**。

**判据和它的被测对象共用了一个可变文件。** 这不是超时，也不是外部工具抖动。

## 修法

把变异体文件名加进程唯一后缀：

```python
tag = uuid.uuid4().hex[:8]
mut = os.path.join(ROOT, "ops", "_abandoned", "_mutant_verdict_%s.py" % tag)
hit_mut = any(("_mutant_verdict_%s" % tag) in f and n for f, n in per6.items())
```

**修后连跑 12 次：GREEN 12。**

## 我中途做错的一次控制实验

我先构造了一个「去掉 `ev.assert_note`」的变异体，期望 P6 变红，结果 P6 仍是绿的。
当时我误以为「P6 只检查文件名不检查行为」。

实际原因是：P6 检测的形态不是 `assert_note`，而是
**`reason_of` 内把形参 `tail` 当判据**。扫描器对它报的是
`CROSS  tail->reason_of(tail)  -800  截断800字符后传给 reason_of 的形参 'tail'，该形参在函数体内被当判据`。

用**正确**的对照（保留 `reason_of`、去掉 `tail` 当作判据）重测：
**不再被报出 → P6 会变红。** 判据有效。

## 顺带确认：另一条同症状

`sturb_verdict` 前面也出现过「单跑绿、套件里偶发红」。两者同属 fast 档 5–11 秒区间。
本轮只定位并修复了 `taplmatch`；`sturb_verdict` 未复现，**待观察**。
若它再红一次，先按同一思路查「是否也写了共享固定路径」，而不是先怀疑外部工具。

## 一句要记住的

**「重跑一次就绿了」不是解决办法，它只是把不稳定性藏到下一次。**

这条套件是这一路所有结论的地基。地基会偶发抖动，就必须先量出抖动率（这次 1/12），
定位到具体断言，再用「去掉触发形态判据必红」证明修法没有把判据改瞎。

## 修后复测（2026-12-20 01:25）

| 测什么 | 次数 | 结果 |
|---|---|---|
| `gate_taplmatch.py` 单跑 | 12 + 6 | **18/18 GREEN** |
| `gate_sturb_verdict.py` 单跑 | 10 | **10/10 GREEN** |
| `uc-batch.py` 最重的那条 case（`--sturb-exhaustive` libtor.so） | 10 | **rc 全为 0** |
| **完整默认档（42 条）** | **3** | **3/3 `GREEN 42 / 非绿 0`** |

结论：`taplmatch` 的修法有效，`sturb_verdict` 在本轮**没有复现**。

### 关于 sturb_verdict 的观察项，收窄一下

原先的假设是「它可能也写了共享固定路径」。查过：**它不写任何文件**（只有一行
`UC = os.path.join(ROOT, "ops", "uc-batch.py")` 和只读调用）。所以那个假设不成立。

新的、更有依据的假设：它调用 `ops/uc-batch.py`（unicorn）。而 `uc-batch.py:161` 自己写着
**「表现为 0xC0000005 硬崩（Python 层接不住）」** —— 那是 C 层崩溃，`try/except` 抓不到。
代码里用 `gc_every` 主动回收来降低概率，但**不是消除**。

而 `gate_sturb_verdict.py` 对 `rc` 与 `verdict` 做**精确匹配**，没有任何重试：

```python
ok = (v == want_v and rc == want_rc)
```

所以一次 C 层崩溃 → rc 非 0 → 判红。这和「判据太严」是两件事：
崩溃本身是真实的不确定性，判据只是没有区分「结果错」与「工具崩」。

**如果它再红一次，正确的修法不是加重试把红变绿**，而是把 rc 异常（如 `0xC0000005` /
`-1073741819`）判为 `unknown` 而不是 `RED` —— 因为那种情况下**判据没有拿到可判定的结论**，
记成"红"会把工具崩溃说成"verdict 不对"。

本轮 10/10 + 3/3 全绿，所以**暂不动它**，只把这个假设与正确修法写在这里。
