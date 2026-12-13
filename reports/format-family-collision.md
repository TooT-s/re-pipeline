> 从 AGENTS.md 移出（2026-12-14）。原文逐字保留，未做删改。
> 移出原因：AGENTS.md 每轮都注入（上限 65244 字节），而本节是历史证据，按需读即可。

### 0.6 格式家族碰撞（2026-12-13）：`cli-bn` 在 zip 容器上曾「解析成功但对象错了」

新增 gate `tmp/gate_format_family_collision.py`（**PASS 7 / FAIL 0 / NOTE 1**）堵了一个
跨家族的缝隙：`.so` 侧的 `gate_backend_collision.py` 只比 ida/idalib/ghidra/bn 的 funcs，
APK 侧的 `gate_apk_collision.py` 只比 jeb/jadx 的类表，于是「native 前端被喂进 zip 容器」
两侧都没人管。

实测（`app.smallthingz.reverb_10.apk`，2 226 148 B，magic=`PK\x03\x04`）：

```
cli-ghidra   format="Android APK"           fn=14997   by_section={"method_bytecode": 14997}
cli-idalib   format="APK Android Package"   fn=14997   by_section={"CODE": 14997}
cli-bn       view="Mapped" arch="x86"       fn=488     by_section={"<segment: 0x0-0x21f7e4, r-x>": 488}
```

Ghidra 与 IDA 各自走 **DEX 加载器**（段名是加载器自己起的），两家独立内核报同一个数字。
`cli-bn` 把 zip 当裸二进制猜成 x86，报 488 个「函数」、24575 条「字符串」，
信封仍是 `verdict=pass`（断言只有一句「函数数 >= 1」）。

**真值只能来自独立实现。** `method_ids_size=18447` 是「被引用的方法总数」（含外部库），
不是函数体数；手写 `class_data_item` 解析器本轮**错了三次**，每次都给出「看起来合理」的
数字（`string_ids_off` 写成 `0x38`——那是 size，off 在 `0x3C`；把 `method_idx_diff` 当
绝对值——dex 里是差分累积；修正后又叠加重复）。真值用 **androguard 4.1.4**
（`D:/python.exe`）：`total methods=15307`、**`methods w/ code=14997`** —— 与 ghidra/idalib
**逐位相同**。差 310 是 `code_off==0` 的 abstract/native，没有函数体就没有函数。
**「两家数字相同」不是判据**（可以一起错），「两家 == androguard 独立计数」才是。

**已修**（`ops/bn-batch.py`）：新增 `_container_kind(path)`（magic 判 image/archive/other）
与 `build_payload(..., binary=None)` 里的 `container` / `not_an_image` 标注；
`evaluate()` 的 `mode=="info"` 分支在 `payload["not_an_image"]` 存在时改判
`assert_not_applicable("作为可执行映像解析")` + `cap(0,0)`，不再让「非零计数」冒充
「结构成立」。修后同一 APK：`container={"kind":"archive","detail":"zip container (magic 504b0304)"}`，
断言 `mode="not-applicable"`，与真 ELF 上的 `view=ELF arch=aarch64` 形成阴性对照。

**踩过的坑**：第一次修把 `target` 当路径传进去，而 `target` 是**第二个位置参数**
（decompile 的函数名 / script 的脚本路径），对 info/funcs 是空串 —— `_container_kind("")`
报 `read failed: No such file or directory: ''`，缺陷原地不动。真路径在 `args.binary`。
