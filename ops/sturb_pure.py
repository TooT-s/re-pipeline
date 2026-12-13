# -*- coding: utf-8 -*-
"""sturb 纯计算内核的"plain data"形状。

为什么要这一层：fast-anything / rust-anything 只接受 numbers/strings/bytes/
lists/tuples/dicts/sets，而 uc_batch_lib.sturb_scan 的第一个参数是 Elf 对象，
工具直接拒绝录制（已实测）。这里把"取字节"（I/O + ELF 解析，本来就该留在
Python）和"解码字节"（纯计算，可移植）切开：

    decode_sturb(blob, base_addr, minlen, ...) -> [(addr, bytes), ...]

调用方仍走 sturb_scan；这一层只给移植工具和基准测试用。
"""
import struct


def _u32(blob, off):
    return struct.unpack_from("<I", blob, off)[0]


def scan_words(blob, base_addr, minlen=8, max_insn=4000):
    """从一段 AArch64 机器码里按偏移收集 strb 立即数槽。

    **与 sturb_scan 的静态部分接近，但不完全等价** —— 2026-12-13 用
    `tmp/gate_sturb_equiv.py` 在 libflutter.so(300 函数) + libSmartPlayer.so(200)
    上实测：422/500 逐槽位相同，46 个不同。已定位的四类差异见该 gate 的输出，
    最大一类（18 个）是无偏移 `strb wN, [xM]`：生产侧经 capstone 拿到的
    op_str 是 `[x20]`（**不含 `#`**），于是 `if "#" not in mem: continue`
    跳过它；本内核按 imm12 记成槽位 0。下面用 `if imm and ...` 对齐了这条。

    用途边界（重要）：本函数只被基准脚本使用（`ops/bench_sturb2.py`、
    `tmp/bench_kernel.py`），**生产路径永远是 `uc_batch_lib.sturb_scan`**。
    因此「sturb_pure 比 capstone 快 13.9x」是**纯内核 microbench**，
    不是生产优化证据 —— 这正是 gate_sturb_equiv 存在的理由。

    ## 与生产路径的残余差异（2026-12-13 实测，已修到 3.0%）

    修掉四类可修的偏差后（见各分支注释），libflutter 300 函数 **0 不同**，
    libSmartPlayer 200 函数 15 个不同（7.5%）。残余全部来自同一条结构性差异：

        **capstone 遇到第一个无法解码的字就停止，本内核读到底。**

    实测证据：`ea=0x21c8b8`，capstone 只解出 28 条（112 B），下一个字是
    `0xffc00000`（无效编码）；`ea=0x214ee0` 解出 755 条（3020 B），下一个字
    是 `0x401921fb` —— 那是一个 **IEEE754 double 常量**，数据区。
    本内核按掩码逐字匹配，会把数据里偶然长得像 `movz`/`strb` 的字当成指令，
    于是**多出槽位**（本例多出 `only_r=[1240]`、`[-32,1,127]`、`[7,909,910]`）。

    方向是单向的：**生产侧只会更保守**。所以这个内核若用在「是否有 sturb」
    的判定上会假阳性，而它当前的用途（跑分）不受影响。若将来要把它接进
    生产路径，必须先补一条与 capstone 等价的「这是不是合法指令」判据 ——
    那件事不要靠加掩码硬凑，capstone 的解码表就是标准。
    """
    slots = {}
    # 键必须是**寄存器名**（`w8` / `x8`），不能是编号。生产侧 `regs` 的键是
    # capstone 打印的 op_str 操作数文本，而 capstone 对 32/64 位用不同名字：
    # `mov x8, x20` 写的是 `x8`，紧接着 `strb w8, [x20]` 读的是 `w8` ——
    # 在生产侧这**不命中**（两个不同的键）。用编号当键会把它们并成一个，
    # 凭空多出槽位。实测（2026-12-13）：修掉无偏移那条后仍差 28/500，
    # 全部来自这里。
    regs = {}
    n = min(len(blob) // 4, max_insn)
    for i in range(n):
        off = i * 4
        w = _u32(blob, off)
        # movz xN/wN, #imm16  (opc=10, hw=00)。掩码抹掉了 bit31，所以
        # 32 位（0x52800000）与 64 位（0xD2800000）都落进来 —— 按 bit31 取名。
        if (w & 0x7F800000) == 0x52800000:
            sf = (w >> 31) & 1
            name = ("x%d" if sf else "w%d") % (w & 0x1F)
            hw = (w >> 21) & 3
            regs[name] = (((w >> 5) & 0xFFFF) << (16 * hw)) & 0xFF
            continue
        # movn xN/wN, #imm16  (opc=00)。`mov w2, #-0x80` 就是 movn w2, #0x7f。
        # 生产侧用 capstone 打印的十进制（`#-0x80` → int(...,0) = -128）再
        # `& 0xFF`，得到的正是 ~imm16 的低 8 位。
        if (w & 0x7F800000) == 0x12800000:
            sf = (w >> 31) & 1
            name = ("x%d" if sf else "w%d") % (w & 0x1F)
            hw = (w >> 21) & 3
            v = (~(((w >> 5) & 0xFFFF) << (16 * hw))) & 0xFFFFFFFFFFFFFFFF
            regs[name] = v & 0xFF
            continue
        # mov xN,xM / mov wN,wM  (orr Rd, zr, Rm)。同样按 bit31 取宽度。
        if (w & 0x7FE0FFE0) == 0x2A0003E0:
            sf = (w >> 31) & 1
            fmt = "x%d" if sf else "w%d"
            rm = fmt % ((w >> 16) & 0x1F)
            if rm in regs:
                regs[fmt % (w & 0x1F)] = regs[rm]
            continue
        # strb wS, [xN, #imm]  (size=00, opc=00, unsigned offset)
        if (w & 0xFFC00000) == 0x39000000:
            # 源操作数恒为 w 寄存器（strb 是 1 字节写）
            src = "w%d" % (w & 0x1F)
            imm = (w >> 10) & 0xFFF
            # `imm == 0` 必须跳过：capstone 把它打印成 `[x20]`（无 `#`），
            # 生产侧因此不认为它是一个「带立即数的槽」。记成槽位 0 会让
            # 两个实现的槽位集合凭空多出/少掉一条，实测 18/500 个函数如此。
            if imm and src in regs:
                slots[imm] = regs[src]
            continue
        # STRB 带符号 imm9 的三个变体（掩码 0xFFE00C00）：
        #   0x38000000  STURB   `sturb wS, [xN, #simm9]`（无写回）
        #   0x38000400  post-index `strb wS, [xN], #simm9`
        #   0x38000C00  pre-index  `strb wS, [xN, #simm9]!`
        # 生产侧只做 `op_str[find("["):]`，三者都含 `#`，于是偏移都落槽
        # （post-index 语义上是「写完之后再加」，但两边必须一致才算等价）。
        # **漏掉 0x38000000 是最初版本的真实缺陷**：`sturb` 的正规形态
        # （无写回、负偏移）恰好就是它，实测 libSmartPlayer 的 `ea=0x21f758`
        # 因此少 2 个槽（-23/-22），另有 3 个 sturb 负偏移同样漏掉。
        if (w & 0xFFE00C00) in (0x38000000, 0x38000400, 0x38000C00):
            src = "w%d" % (w & 0x1F)
            imm9 = (w >> 12) & 0x1FF
            if imm9 & 0x100:              # 符号扩展
                imm9 -= 0x200
            if src in regs:
                slots[imm9] = regs[src]
            continue
    return sorted(slots.items())


def decode_delta(raw, delta):
    """逐字节 (x - delta) & 0x7F，非可打印落 NUL。"""
    out = []
    for x in raw:
        c = (x - delta) & 0x7F
        out.append(chr(c) if 32 <= c < 127 else "\x00")
    return "".join(out)


def score(s, words=()):
    low = " " + s.lower() + " "
    n = sum(low.count(w) for w in words)
    if "https://" in low:
        n += 4
    return n
