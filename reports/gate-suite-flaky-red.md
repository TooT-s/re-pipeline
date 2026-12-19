# 默认档的间歇性红：taplmatch 12 次里红 1 次，根因是共享的固定文件名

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
