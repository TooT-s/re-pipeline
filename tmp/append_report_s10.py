# -*- coding: utf-8 -*-
"""在 reports/saascoreplayer-crypto-sls.md 里追加第 10 节：sturb 混淆。"""
import io
import os

P = r"reports\saascoreplayer-crypto-sls.md"

SEC = u"""
## 10. 逐字节 `sturb` 字符串混淆（静态扫描 100% 漏检）

`checkPlugin` @ `0x14fa9c` 的 IDA 反编译给出的是：

```c
qmemcpy(v29, "Uqjfxj%uwt{nij%htwwjhy%qnhjsxj%pj~%gjktwj%uqf~1%~tz%hfs%{nxny"
             "%,myyux?44mjqu3fqn~zs3htr4", sizeof(v29));
while (v18 != 142) v29[v18++] -= 5;
```

但在整个样本集（96 个文件，UTF-8 与 UTF-16LE 两种形态）搜 `Uqjfxj` /
`uwt{nij` / `htwwjhy` / `m4fuxfwf` / `qnhjsxj` **全部 0 命中**。
`cli-ida strings --filter Uqjfxj` 也是 `count: 0`。

真因：编译器把密文展开成了逐字节的 `mov` 立即数：

```
0x14fd04  mov   w21, #0x6d
0x14fd00  sturb w21, [x29, #-0xd8]
0x14fd04  mov   w10, #0x6c
0x14fd08  sturb w10, [x29, #-0xd7]
...
```

每字节一条 `mov wN, #imm` + 一条 `sturb wN, [x29, #off]`，运行期再整体 `-= K`。
**文件里没有任何明文字节**，`strings` / `grep` / `.rodata` 扫描必然 0 命中；
IDA 显示的 `qmemcpy` 是它把这段模式识别后「美化」出来的结果，字节并不存在于文件。

### 还原方法（`tmp/sturb_deobf.py`）

1. 按 `.eh_frame_hdr` 函数边界逐函数反汇编（不能整段 disasm —— 第一个 PT_LOAD
   从 vaddr 0 起、前 256 字节是 ELF 头，capstone 遇非法编码会立刻停并返回 0 条）；
2. 记录 `mov wN,#imm` 的寄存器值，遇到 `sturb wN,[x29,#off]` 就写入 `slots[off]`；
3. 取 `off` 连续的段（`MINLEN=12`）；
4. **位移量 `K` 从代码里读，不暴破**：找紧邻的 `ldrb wN,[xM,#o]` → `sub wN,wN,#K`
   解密循环，`K` 即位移量；
5. 整体 `-K` 解码，用英文词表打分过滤。

### 全库结果（`tmp/sturb_deobf.py`，`libsaasCorePlayer.so`）

| 函数 | 位移 | 长度 | 明文 |
|---|---|---|---|
| `0x14fa9c` checkPlugin | 5 | 142 | `Please provide correct license key before play, you can visit 'https://help.aliyun.com/zh/apsara-video-sdk/user-guide/license/' for more info.` |
| `0x11a524` | 7 | 112 | `license authorization failed, you can visit 'https://help.aliyun.com/document_detail/434250.html' for more info.` |
| `0x11c388` | 3 | 112 | 同上（另一条路径） |
| **`0x1f6b78`** | **2** | **83** | **`https://videocloud.cn-hangzhou.dualstack.log.aliyuncs.com/logstores/newplayer/track`** |
| `0x1e0360` | 4 | 44 | `https://vod.cn-shanghai.aliyuncs.com/pooooo+` |
| `0x2f2764` | 13 | 30 | `https://dns.alidns.com/resolve` |
| `0x2f927c` | 2 | 61 | `https://alivc-player.oss-cn-shanghai.aliyuncs.com/playerTest/` |

**第 4 条是本报告最关键的补充**：它同时给出了 SLS 的真实 **project =
`videocloud`**、**logstore = `newplayer`**、**topic/track = `track`**，
以及带 `dualstack` 的完整接入域名。前面第 2 节只还原出外层
`cn-hangzhou.log.aliyuncs.com`，这里是完整的上报路径。

### 交叉验证

`cli-ida decompile` 对三条命中分别反编译出 `src[i] -= 2;`（`0x1f6b78`）、
`src[i] -= 7;`（`0x11a524`）、`src[i] -= 5;`（`0x14fa9c`），
与本脚本从 `sub` 立即数读到的位移量逐一吻合 —— 位移量不是猜的。

### 覆盖面

对 52 个 `.so` 批量扫描（`tmp/sturb_batch.py`）：只有 `libsaasCorePlayer.so`
命中 7 条；`libSmartPlayer.so`(105 段) / `libflutter.so`(18) /
`libliteavsdk.so`(34) / `libagora-rtc-sdk.so`(25) 等都有 sturb 段但解不出字符串。
→ **该手法是针对本库定向使用的混淆，不是编译器共性产物**。

### 为什么这个发现重要

静态字符串扫描（`strings` / `grep -a` / IDA 的 Strings 窗口 / `secstring_scan.py`）
对这个库会**系统性漏掉**：授权提示、全部 `aliyun.com` 帮助链接、
SLS 上报端点、DNS 端点、OSS 测试目录。其中 SLS 上报端点是整份报告里
判定「存在真实数据外发通道」的直接证据，而它恰恰是静态扫描看不到的那一类。
"""


def main():
    s = io.open(P, encoding="utf-8").read()
    if "## 10." in s:
        print("already has section 10")
        return
    io.open(P, "w", encoding="utf-8").write(s.rstrip() + "\n" + SEC)
    print("appended, new len", os.path.getsize(P))


if __name__ == "__main__":
    main()
