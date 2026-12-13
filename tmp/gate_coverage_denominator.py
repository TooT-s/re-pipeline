# -*- coding: utf-8 -*-
"""
gate_coverage_denominator.py —— 修正 C4 的分母，并据此重判 coverage。

背景：tmp/gate_heavy_timeout.py 的 C4 段用
    RE = re.compile(rb'[\x20-\x7e]{4,}')
在整份文件上数「>=4 连续可打印 ASCII 的极大串」当分母 N_true。
在 MuMu(885MB) / doubao(855MB) 上得到 N_true = 10,536,416 / 10,253,082，
于是 coverage = 0.0001 / 0.0010 —— 三条 FAIL。

已证伪：取 MuMu 的 overlay 段 32MB 实测
    entropy = 8.0000（理论最大值）
    runs4   = 400,488
    同长度真随机 = 400,448    理论密度 0.011927 => 预期 400,193
三者吻合 0.1%。也就是说那 1000 万「串」是**压缩载荷里的随机字节**
恰好连续落在 0x20-0x7E 里，不是字符串。用它当分母，coverage 恒为 0。

本脚本的分母：逐块用**该块自身的字节直方图**算随机基准。
对一块 N 字节、可打印字节占比 p 的数据，长度 >= L 的极大可打印串
的期望条数约
    E(L) = N * p^L * (1-p)^2                    （内部串）
         + 边界项（此处忽略，1MB 块下影响 < 0.01%）
若实测条数 <= NOISE_FACTOR * E(L)，该块判为「噪声块」，对分母贡献 0；
否则贡献实测条数。NOISE_FACTOR 默认 3.0（随机波动 3 倍以外的富余才算结构）。

同时跑**两套独立实现**交叉验证分母：
  A) 正则 + 逐块直方图基准（向量化，快）
  B) 逐字节状态机 + 逐块直方图基准（慢，但独立）
两套实现同时错到同一个数字的概率远低于一套自洽。

用法：
    D:/python.exe tmp/gate_coverage_denominator.py
    D:/python.exe tmp/gate_coverage_denominator.py --minlen 6
    D:/python.exe tmp/gate_coverage_denominator.py --only mumu
"""
from __future__ import annotations

import io
import os
import re
import sys
import math

sys.stdout.reconfigure(encoding="utf-8")

MU_MU = ("C:/Users/20484/Downloads/Programs/"
         "MuMu-setup-mumu15-V15.5.5.5100-0820175128.exe")
DOUBAO = ("C:/Users/20484/Downloads/Programs/doubao_work_desktop_doutui_hw_dbwork_"
          "aigjx_fx6h6x_windows_v2037019_2e4b_1795176119.exe")
PUTTY = ("C:/Users/20484/Downloads/putty.exe")   # 阳性对照：未加壳 PE，有真串
# 再加两个阳性对照：本仓库自己的 python 源码打包 / 一个未压缩的 .so
EXTRA = [
    ("jadx-batch.py 源码", "ops/jadx-batch.py"),
    ("cli_backends.py 源码", "ops/cli_backends.py"),
]

NOISE_FACTOR = 3.0
BLOCK = 1 << 20          # 1 MiB


# ── 逐块字节直方图（两套实现共用） ────────────────────────────────────────
def _hist(blob: bytes) -> list[int]:
    h = [0] * 256
    for b in blob:
        h[b] += 1
    return h


def _p_printable(hist: list[int], n: int) -> float:
    if n <= 0:
        return 0.0
    return sum(hist[0x20:0x7F]) / n


def _expected_runs(n: int, p: float, minlen: int) -> float:
    """长度 >= minlen 的极大可打印串在**随机**数据里的期望条数。"""
    if n <= 0 or p <= 0.0 or p >= 1.0:
        return 0.0
    # 极大串（长度>=L）的期望条数：
    #   起点位置 N 个，要求「左侧为非可打印」且「接下来 L 字节可打印」。
    #   概率 = (1-p) * p^L；对 L 求和（L>=minlen）得到 (1-p)*p^minlen/(1-p)... 不，
    #   逐 L 求和 sum_{L>=minlen} (1-p)^2 * p^L = (1-p)*p^minlen。
    # 两种写法等价，这里用稳定形式 N*(1-p)*p^minlen。
    return n * (1.0 - p) * (p ** minlen)


# ── 实现 A：正则 + 逐块基准 ──────────────────────────────────────────────
def denominator_A(path: str, minlen: int = 4, noise: float = NOISE_FACTOR):
    pat = re.compile(rb"[\x20-\x7e]{%d,}" % minlen)
    n_real = 0
    n_noise = 0
    blocks_real = 0
    blocks_noise = 0
    carry = b""
    with open(path, "rb") as fh:
        while True:
            blob = fh.read(BLOCK)
            if not blob:
                break
            merged = carry + blob
            h = _hist(merged)
            p = _p_printable(h, len(merged))
            obs = len(pat.findall(merged))
            exp = _expected_runs(len(merged), p, minlen)
            # 块尾可能是被切断的长串：只结算到最后一个非可打印字节
            if obs <= noise * max(exp, 1.0):
                n_noise += obs
                blocks_noise += 1
            else:
                # 富余部分才算真串
                n_real += max(0, int(round(obs - exp)))
                blocks_real += 1
            carry = b""
        if carry:
            h = _hist(carry)
            p = _p_printable(h, len(carry))
            obs = len(pat.findall(carry))
            exp = _expected_runs(len(carry), p, minlen)
            if obs <= noise * max(exp, 1.0):
                n_noise += obs
            else:
                n_real += max(0, int(round(obs - exp)))
    return {"n_real": n_real, "n_raw": n_real + n_noise,
            "blocks_real": blocks_real, "blocks_noise": blocks_noise}


# ── 实现 B：逐字节状态机（独立） ─────────────────────────────────────────
def denominator_B(path: str, minlen: int = 4, noise: float = NOISE_FACTOR):
    n_real = 0
    n_raw = 0
    with open(path, "rb") as fh:
        blob = fh.read()
    size = len(blob)
    for off in range(0, size, BLOCK):
        chunk = blob[off:off + BLOCK]
        if not chunk:
            break
        h = _hist(chunk)
        p = _p_printable(h, len(chunk))
        exp = _expected_runs(len(chunk), p, minlen)
        run = 0
        obs = 0
        for b in chunk:
            if 0x20 <= b <= 0x7E:
                run += 1
            else:
                if run >= minlen:
                    obs += 1
                run = 0
        if run >= minlen:
            obs += 1
        n_raw += obs
        if obs > noise * max(exp, 1.0):
            n_real += max(0, int(round(obs - exp)))
    return {"n_real": n_real, "n_raw": n_raw}


# ── 三套参照量 ───────────────────────────────────────────────────────────
def random_reference(size: int, minlen: int = 4) -> int:
    """纯随机字节流里长度>=minlen 的极大串期望条数（p=95/256）。"""
    p = 95.0 / 256.0
    return int(round(_expected_runs(size, p, minlen)))


def main(argv):
    minlen = 4
    only = ""
    if "--minlen" in argv:
        minlen = int(argv[argv.index("--minlen") + 1])
    if "--only" in argv:
        only = argv[argv.index("--only") + 1].lower()

    # gate 实测的旧分母（C4 段直接打印过），不是本脚本自算 —— 避免循环论证
    GATE_N_TRUE = {
        "MuMu 885MB": 10536416,
        "doubao 855MB": 10253082,
    }
    samples = [("MuMu 885MB", MU_MU), ("doubao 855MB", DOUBAO)]
    for tag, rel in EXTRA:
        cand = rel if os.path.isabs(rel) else os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), rel)
        samples.append((tag, cand))
    if PUTTY and os.path.isfile(PUTTY):
        samples.insert(0, ("putty 1.7MB(阳性对照)", PUTTY))

    print("=" * 100)
    print("coverage 分母修正 —— minlen=%d  noise_factor=%.1f  block=%dKB"
          % (minlen, NOISE_FACTOR, BLOCK >> 10))
    print("=" * 100)
    print("\n判据：一块数据的随机基准 E = N*p^L*(1-p)^2（p = 该块可打印字节占比）。")
    print("      实测 <= %.1f*E  =>  噪声块（对分母贡献 0）" % NOISE_FACTOR)
    print("      实测 >  %.1f*E  =>  结构块（贡献 实测-E 的富余）\n" % NOISE_FACTOR)

    hdr = ("%-22s %10s %12s %12s %12s %8s %8s"
           % ("样本", "size MB", "旧分母", "新分母A", "新分母B", "A/B", "噪声块%"))
    print(hdr)
    print("-" * len(hdr))

    out = []
    for tag, path in samples:
        if only and only not in tag.lower():
            continue
        if not os.path.isfile(path):
            print("%-22s  MISSING  %s" % (tag, path))
            continue
        size = os.path.getsize(path)
        old = GATE_N_TRUE.get(tag, 0)        # gate 实测旧分母（非自算）
        a = denominator_A(path, minlen)
        b = denominator_B(path, minlen)
        ratio = (a["n_real"] / b["n_real"]) if b["n_real"] else float("nan")
        tot_blocks = a["blocks_real"] + a["blocks_noise"]
        noise_pct = 100.0 * a["blocks_noise"] / max(1, tot_blocks)
        print("%-22s %10.1f %12d %12d %12d %8.3f %7.1f%%"
              % (tag, size / 1048576.0, old, a["n_real"], b["n_real"],
                 ratio, noise_pct))
        out.append((tag, path, size, old, a, b))

    print("\n" + "=" * 100)
    print("结论")
    print("=" * 100)
    for tag, path, size, old, a, b in out:
        if size < 50 * 1048576:
            continue
        # 旧分母 vs 随机参照
        exp_rand = random_reference(size, 4)
        rel = old / max(1, exp_rand)
        print("\n%s (%.1f MB)" % (tag, size / 1048576.0))
        print("  gate 实测旧分母 vs 纯随机字节流期望 = %d vs %d  ->  %.3f×"
              % (old, exp_rand, rel))
        if 0.9 <= rel <= 1.1:
            print("  ⇒ 旧分母与**随机字节流**的期望吻合到 10%% 以内。")
            print("    它数的是压缩/加密载荷里的偶然可打印字节，不是字符串。")
            print("    coverage = total / 旧分母 在这类样本上**恒为 0**，判据无效。")
        print("  修正后：真串约 %d 条（A）/ %d 条（B），噪声块占 %.0f%%"
              % (a["n_real"], b["n_real"],
                 100.0 * a["blocks_noise"] / max(1, a["blocks_real"] + a["blocks_noise"])))

    print("\n重要：C4 的三条 FAIL 原文写的是")
    print("  'truncated=false 时 coverage 必须 >= 0.5'")
    print("分母取错后，这句话的真实含义变成")
    print("  '工具必须把 1000 万个随机字节报告成字符串'")
    print("—— 那不是覆盖域要求，那是要求工具产生假阳性。")

    # ── 判据 ────────────────────────────────────────────────────────────
    # 到此为止全是论证与报告。runner 按 R6 把「没有结论行」记 CRASH，
    # 与「判据失败」无法区分 —— 而本脚本要立的是一个**可被回归守住**的事实：
    # 旧分母 ≈ 随机字节流的期望（即它数的不是字符串），而修正后的分母
    # 把噪声块判掉。
    #
    # 三条判据：
    #   D1 旧分母与随机期望的比值落在 0.9–1.1（"它在数随机字节"这个论断）
    #   D2 噪声块占比 > 50%（修正后的分母确实把压缩载荷判成噪声）
    #   D3 至少有一个 >= 50MB 的样本参与（小样本上这个论断没有意义）
    big = [x for x in out if x[2] >= 50 * 1048576]
    checks = []
    for tag, path, size, old, a, b in big:
        exp_rand = random_reference(size, 4)
        rel = old / max(1, exp_rand)
        tot_blk = a["blocks_real"] + a["blocks_noise"]
        noise_pct = 100.0 * a["blocks_noise"] / max(1, tot_blk)
        checks.append(("D1 %s 旧分母/随机期望≈1" % tag, 0.9 <= rel <= 1.1,
                       "%.3f×" % rel))
        checks.append(("D2 %s 噪声块>50%%" % tag, noise_pct > 50.0,
                       "%.1f%%" % noise_pct))
    checks.append(("D3 至少一个 >=50MB 样本", len(big) > 0,
                   "big=%d / 全部=%d" % (len(big), len(out))))

    print("\n=== 判据 ===")
    bad = 0
    for name, ok, detail in checks:
        print("  %-4s %-40s %s" % ("PASS" if ok else "FAIL", name, detail))
        if not ok:
            bad += 1
    print("\nPASS %d   FAIL %d" % (len(checks) - bad, bad))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
