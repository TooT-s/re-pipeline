# deobf 的 CFF 判据：一次阳性对照推翻了自己

日期：2026-12-05
对象：`ops/ida-batch.py` 的 `deobf` 动词
触发：完成 `reports/reverse-orchestration-round3.md` 未完成项 2（「IDA 判定标准缺阳性对照」）

## 一、为什么要做阳性对照

`deobf` 用四个量判定控制流平坦化（CFF）：

```python
opaque_predicates      # 条件跳转的操作数是常量
const_reg_predicates   # 条件跳转的操作数来自常量寄存器
self_compare           # x==x / x-x 自比较
hub_fan_in_ratio       # only_hub_blocks / n_blocks，hub = 入度最高的块
```

判定顺序是「不透明谓词 → 扇入结构」，`hub_fan_in_ratio >= 0.5` 且块数
`>= 20` 才报 `flat`。此前所有结论（`libflutter` 两个函数、`libSecShell`
的 4 块函数「不是 CFF」）都是**阴性**结果，而阴性结论的可信度完全建立在
「这个判据在真 CFF 上会给高分」这个从未验证过的前提上。没有阳性对照，
「判据没报警」和「判据坏了」无法区分。

## 二、造阳性对照：为什么不能用编译器

本机没有 C 编译器。替代路径有三条，全部试过：

| 路径 | 结果 |
|---|---|
| 宿主 `D:\python.exe` 的 keystone | **不存在**（`MISSING: No module named 'keystone'`） |
| IDAPython（`idat.exe`）里的 keystone | 存在，`0.9.2` —— 但 **arm64 后端不支持向后分支** |
| 纯 stdlib 手写 AArch64 编码器 | **可行**，388 字节 97 条指令 |

keystone 的失败是可复现的：`D0: add w1,w1,#1 ; b D0` 这种最简单的后向分支
直接 `KsError(539, 0)`；而 CFF 的全部结构价值就在「状态块跳回 dispatcher」
这条后向边上，所以 keystone 路线被排除。逐变体实测：

```
fwd-b.eq-1     ok=True  insns=5  bytes=16
fwd-b.eq-2     ok=True  insns=9  bytes=28
back-b         ok=False KsError(539, 0)      ← 后向分支
fwd+back       ok=False KsError(539, 0)
```

另有两个 keystone 细节值得记：助记符必须写 `b.eq`（`beq` 报 `KsError(144)`），
且在 `cli-ida script` 里 `raise SystemExit(0)` 会被判成 IDA 失败（exit=1）
并吞掉真实异常 —— 脚本应当正常返回、把错误放进 `payload`。

## 三、阳性对照的形状

`tmp/mk_cff_pure.py` 手写编码器生成 `tmp/cff_positive.elf`（4484 字节，入口
`0x1000`）：

```
D0:                       ← dispatcher，16 条入边
    cmp  w9, #0
    b.eq L0
    cmp  w9, #1
    b.eq L1
    ...                   ← 16 组 cmp/b.eq
    ret
L0:  add w1,w1,#1
     eor w2,w2,w1,lsl #0
     add w3,w1,#2
     b   D0               ← 每条状态块末尾跳回 dispatcher
...
```

反汇编自校验通过：`1000 cmp w9,#0` / `1004 b.eq #0x1084` … `1180 b #0x1000`，
共 97 条指令。这是教科书定义的 CFF：**所有状态块汇入同一个 hub**。

ELF 容器也是手写的（`create_elf`：ELF64 + 单个 PT_LOAD，`p_vaddr == p_offset`，
entry `0x1000`），因为 `cli-ida` / `cli-bn` / `cli-ghidra` 只吃 ELF，不吃裸机器码。

## 四、第一次判定：判据完全失效

```
VERDICT  clean
blocks 51   edges 66   cyclomatic 17
hub 3   hub_indeg 1   only_hub 0   ratio 0.0
dispatchers []
tail_hist {"m_goto": 33, "m_jcnd": 16}
```

教科书级的 CFF 被判成 `clean`。定位到 `ops/ida-batch.py:855-862`：

```python
if opc in _JUMPS or opc == ida_hexrays.m_goto:
    try:
        if tail.d is not None and int(tail.d.t) == ida_hexrays.mop_b:
            row["jump_target"] = int(tail.d.b)
            jtargets[...] += 1
    except Exception:
        pass
```

`m_goto` 的 `d` 是 `mop_z` 而不是 `mop_b`（原代码注释自己都写了
「m_goto 的 d 是 mop_z, 退回 succ」，但**没有真的退回**），所以 **33 条
goto 边一条都没进 `jtargets`**。而 CFF 的 dispatcher 恰恰只被 goto 指向
（状态块末尾一条无条件跳转），于是入度统计只剩 if 分支那部分 →
`hub_indeg=1`、`dispatchers=[]`、`ratio=0.0`。

**这个 bug 让判据对真 CFF 完全失效，且失效方向是「漏报」**：真 CFF 报
clean，于是所有历史阴性结论都不可信。

## 五、修复与第二次判定

`tmp/patch_deobf_goto.py`：`m_goto` 用 `succset[0]` 回填（无条件跳转恰好
1 个后继，`len(succ)==1` 时才回填，避免误伤多后继块）。

修复后同一阳性对照：

```
VERDICT  clean
blocks 51   edges 66   cyclomatic 17
hub 1   hub_indeg 16   only_hub 17   ratio 0.3333
dispatchers [{"block": 1, "refs": 16, "pred": 2}]
```

`dispatchers` 正确识别出 `refs=16` 的块 —— goto 边回来了。但 `ratio=0.3333`
仍低于 `0.5` 阈值，判 `clean`。

原因是 `hub_fan_in_ratio = only_hub_blocks / n_blocks` 的分母是**总块数**，
而这个函数里 IDA 把每个 `cmp; b.eq` 对切成两块（51 块里 16 块是 dispatcher
的 cmp 部分、17 块只指向 hub、其余是 b.eq 目标块和状态块）。分母膨胀把
「17/17 的 goto 都回 hub」稀释成 0.3333。

**结论：0.5 这个阈值不是标定出来的，是凭感觉定的**，且标定时用的正是那个
坏掉的 goto 统计。

## 六、用阳性对照标定阈值

`tmp/calib_cff.py` 在修复后的判据上跑 1 阳性 + 7 阴性（`tmp/cff_calib.json`）：

| 样本 | blk | hub_indeg | only_hub | ratio |
|---|---|---|---|---|
| **POS（16 状态 CFF）** | 51 | **16** | **17** | 0.3333 |
| flutter-8A283C | 163 | 2 | 2 | 0.0123 |
| flutter-82C590 | 10 | 2 | 0 | 0.0 |
| flutter-8A2CBC | 163 | 2 | 2 | 0.0123 |
| saas-AES_ECB_encrypt | 4 | 1 | 1 | 0.25 |
| saas-tbEncryptionCipher | 40 | 2 | 1 | 0.025 |
| saas-checkSdk | 229 | 3 | 1 | 0.0044 |
| smart-start | 26 | 2 | 1 | 0.0385 |

`ratio` 一列证明它不能当阈值：最大的阴性样本 `saas-AES_ECB_encrypt` 只有
4 块，`ratio=0.25` 已到真 CFF（0.3333）的 75%，而它是标准 AES 单块加密 ——
小函数上这个比值纯粹是块数的函数。

`hub_indeg` / `only_hub` 分离得很干净：真 CFF 的 dispatcher 被「每个状态块
一条无条件跳转」指向，入度与状态数同阶（16）；任何正常函数的最高入度块
只是循环头或 if 汇合点（≤3）。**分离度 16 vs 3 = 5.3 倍**。

## 七、新判据（已落地 `tmp/patch_deobf_threshold.py`）

```python
big = n_blocks >= 20
strong_hub = (payload["hub_indeg"] >= 6 and only_hub >= 6)
verdict = ("opaque" if opaque+constreg+selfcmp > 0 else
           "flat" if (big and strong_hub) else
           "clean")
```

两条都要：单看 `hub_indeg` 会被「大函数里某个被多次引用的公共出口」骗过；
单看 `only_hub` 会被「一堆 if 汇聚到同一出口」骗过。

阈值 6 的取法：真 CFF 的状态数下界取 6（低于 6 的状态机谈不上混淆，
编译器本来就生成这种），实测阳性 16 ≫ 6，阴性 ≤ 3 ≪ 6，
落在两者的几何中点附近（√(3×16)≈6.9，取 6 偏保守）。

## 八、验证

| | `verdict` | `hub_indeg` | `only_hub` |
|---|---|---|---|
| 阳性对照 | **`flat`** | 16 | 17 |
| 7 个阴性样本 | 全部 `clean` | ≤ 3 | ≤ 2 |

## 九、对历史结论的影响（已重测）

| 对象 | 原结论 | 重测结果 |
|---|---|---|
| `libflutter` `sub_8A283C`（0x8a2cbc） | 非 CFF（ratio 0.0061） | **仍是 non-CFF**，但现在有可信依据（indeg=2 only_hub=2） |
| `libflutter` `sub_82C590`（0x82c5b0） | 非 CFF（ratio 0.0） | **同上**（indeg=2 only_hub=0，且 10 块不满足 `big`） |
| `libSecShell` 4 块函数 | 非 CFF | **同上**（块数 < 20，不满足 `big` 前置） |

结论没变，但**结论的依据从「坏判据没报警」变成了「判据在阳性对照上确认
有效、且这些样本与阳性样本相差 5 倍以上」** —— 这正是阳性对照的价值。

## 十、可复现命令

```
# 造对照（纯 stdlib，不需要编译器/keystone）
D:\python.exe tmp\mk_cff_pure.py

# 判定
D:\python.exe -c "import sys;sys.path.insert(0,'ops');import cli_backends as C;
print(C.cli_call('cli-ida','deobf',{'binary':r'tmp\cff_positive.elf','target':'0x1000'})['json']['verdict'])"

# 标定（1 阳性 + 7 阴性）
D:\python.exe tmp\calib_cff.py
```

## 十一、方法论教训（比结论本身更重要）

1. **阴性结论的价值上限 = 判据的阳性验证强度。** 在造出阳性对照之前，
   「`deobf` 说它不是 CFF」和「`deobf` 坏了」在证据上完全等价。此前那批
   阴性结论之所以看起来可信，只是因为它们**符合预期**，不是因为被验证过。
2. **没有编译器 ≠ 做不了阳性对照。** 手写 388 字节编码器就把这件
   事做成了；keystone 的 arm64 后端不支持后向分支，但 CFF 的全部结构价值
   就在后向边上 —— 工具的限制恰好压在需求的正中间，此时该换路而不是降级需求。
3. **一个 bug 可以整段失效而不留痕迹。** `m_goto` 的 `d` 是 `mop_z`
   这件事，代码注释里写对了，但实现没跟上；后果是 33 条边全部丢失，
   而输出看起来完全正常（`verdict: clean`、块数/边数/圈复杂度都是合理数字）。
   只有阳性对照能把这种「静默失效」翻出来。
4. **阈值必须标定，不能凭感觉。** 原来的 `0.5` 和坏掉的统计是同一时期定的，
   两者互相自洽，于是谁也没发现对方是错的。
