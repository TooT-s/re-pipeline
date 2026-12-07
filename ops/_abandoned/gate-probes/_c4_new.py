# ══════════════════════════════════════════════════════════════════════════
# C4. 覆盖域：truncated=false 是否可能掩盖「大部分字节没被解析」
#
# 分母的口径（2026-12-08 修正，旧口径已证伪）
# ------------------------------------------------------------------------
# 旧口径：整份文件上数「>=4 连续可打印 ASCII 的极大串」，当时得
#   MuMu  844MB  N_true = 10,536,416
#   doubao 815MB N_true = 10,253,082
# 证伪：同样长度、纯随机的字节流，在同一文件上的期望条数是
#   MuMu   10,556,399   -> 实测/期望 = 0.998×
#   doubao 10,197,095   -> 实测/期望 = 1.005×
# 两个都落在随机波动内（<1%）。也就是说那 1000 万条「串」是压缩载荷里
# 偶然连续落在 0x20-0x7E 的随机字节，不是字符串。
# 用它做分母，coverage 在压缩样本上恒为 ~0.0001，判据失去分辨力 ——
# 剩下的不是「工具漏了 99.99%」，而是「分母错了三个数量级」。
#
# 新口径：取长度阈值 L = 20，分母只计**超出该块随机基准**的部分。
# 阈值是怎么定的（实测 obs / 随机期望）：
#   ops/jadx-batch.py     L=8: 0.7×   L=20:  9.5×     （源码，有真串）
#   ops/cli_backends.py   L=8: 0.7×   L=20: 10.2×
#   MuMu 844MB            L=8: 1.0×   L=20: 93×       （安装包，仍有真串）
# L=8 时噪声完全淹没信号（1.0× / 0.7×）；L=20 是唯一让真串比随机高一个
# 数量级以上的阈值。分母是**保守下界**（只数可打印串，不计 UTF-16、
# 不计压缩载荷），只会低估真串数 ⇒ coverage 偏大 ⇒ 偏向不冤枉工具。
#
# 为什么这个轴不能省：caps.truncated 只回答「返回的列表是否被 limit 砍过」，
# 它对「文件有多少字节根本没被 drive 解析」完全沉默。一个只认了 .text 段
# 48 KB 的 PE，可以诚实地报 truncated=false —— 因为它的 total 确实全给了，
# 而那句 truncated=false 在下游会被读成「这个文件只有 195 条东西」。
# 所以 truncated=false 的语义必须被 coverage 约束。
# ══════════════════════════════════════════════════════════════════════════

COV_MINLEN = 20
COV_MIN_RATIO = 0.5


def denominator_noise_corrected(path, minlen=COV_MINLEN, block=1 << 22):
    """长度 >= minlen 的极大可打印串，扣除每块自身随机基准后的条数。

    随机基准：一块 n 字节、可打印占比 p 的数据里，长度 >= L 的极大可打印
    串的期望条数 = n * (1-p) * p^L（起点左侧非可打印、接下来 L 字节可打印）。
    实测减去期望的富余才计入分母。
    """
    pat = re.compile(rb"[\x20-\x7e]{%d,}" % minlen)
    n_real = 0
    n_raw = 0
    n_expect = 0.0
    blocks = 0
    with open(path, "rb") as fh:
        while True:
            blob = fh.read(block)
            if not blob:
                break
            n = len(blob)
            h = [0] * 256
            for b in blob:
                h[b] += 1
            p = sum(h[0x20:0x7F]) / n if n else 0.0
            obs = len(pat.findall(blob))
            exp = n * (1.0 - p) * (p ** minlen) if 0.0 < p < 1.0 else 0.0
            n_raw += obs
            n_expect += exp
            n_real += max(0, int(round(obs - exp)))
            blocks += 1
    return {"n_real": n_real, "n_raw": n_raw, "n_expect": round(n_expect, 1),
            "minlen": minlen, "blocks": blocks}


def pe_exec_sections(path):
    """PE 里所有可执行节（Characteristics & IMAGE_SCN_MEM_EXECUTE）。"""
    import pefile
    pe = pefile.PE(path, fast_load=True)
    out = []
    for s in pe.sections:
        if not (s.Characteristics & 0x20000000):
            continue
        out.append({
            "name": s.Name.rstrip(b"\x00").decode("latin-1", "replace"),
            "vsize": s.Misc_VirtualSize,
            "rsize": s.SizeOfRawData,
        })
    return out


def section_C4(full=False):
    print("\n=== C4. 覆盖域：caps 只衡量列表截断，不衡量字节覆盖 ===")
    print("  分母 = 长度>=%d 的极大可打印串减去随机基准（L=%d 时真串/随机 ≈ 10×，"
          "L=8 时 ≈ 1.0×）" % (COV_MINLEN, COV_MINLEN))

    # ── (a) strings 类：分母换成噪声校正后的真串数 ────────────────────────
    print("\n  -- (a) strings：total vs 噪声校正分母 --")
    for drv, verb, path in [("bn-batch.py", "strings", MU_MU),
                            ("ida-batch.py", "strings", DOUBAO)]:
        tag = "%s.%s.%s" % (drv.replace("-batch.py", ""), verb, short(path))
        if not os.path.isfile(path):
            check("C4a", "%s 样本存在" % tag, False, "缺失")
            continue
        den = denominator_noise_corrected(path)
        r = drive(drv, verb, path, ["--limit", "100000000"], wall=600,
                  mem_cap_mb=5500)
        env = r["envelope"] or {}
        caps = env.get("caps") or {}
        total = caps.get("total")
        trunc = caps.get("truncated")
        cov = (total or 0) / max(1, den["n_real"])
        r["coverage"] = round(cov, 4)
        r["n_true"] = den["n_real"]
        record_measurement(r)
        detail = ("total=%s / 分母 %d (L>=%d, 原始 %d 条, 随机基准 %.0f) "
                  "= coverage %.2f  truncated=%r verdict=%s RSS=%.0fMB 耗时%.1fs"
                  % (total, den["n_real"], COV_MINLEN, den["n_raw"],
                     den["n_expect"], cov, trunc, env.get("verdict"),
                     r["peak_rss_mb"], r["wall_s"]))
        ok = not (trunc is False and cov < COV_MIN_RATIO)
        check("C4a", "%s: truncated=false 且 coverage >= %.1f" % (tag, COV_MIN_RATIO),
              ok, detail)

    # ── (b) funcs 类：轴换成「可执行节是否都被报出」，不比串条数 ─────────
    print("\n  -- (b) funcs：可执行节覆盖（不是拿函数数比串条数）--")
    path = MU_MU
    tag = "bn.funcs.%s" % short(path)
    if not os.path.isfile(path):
        check("C4b", "%s 样本存在" % tag, False, "缺失")
    else:
        execs = pe_exec_sections(path)
        with_bytes = [s for s in execs if s["rsize"] > 0]
        r = drive("bn-batch.py", "funcs", path, ["--limit", "100000000"],
                  wall=600, mem_cap_mb=5500)
        env = r["envelope"] or {}
        by_sec = (env.get("by_section") or {})
        # by_section 可能在 data 层而非 envelope 顶层，做两种取法
        if not by_sec:
            by_sec = (((env.get("data") or {}).get("by_section")) or {})
        missing = [s["name"] for s in with_bytes if s["name"] not in by_sec]
        zero_val = {k: v for k, v in by_sec.items() if v == 0}
        detail = ("可执行节(rsize>0)=%s ; by_section=%s ; 缺失=%s ; 值为0的键=%s ; "
                  "total=%s truncated=%r verdict=%s"
                  % ([s["name"] for s in with_bytes], by_sec, missing,
                     zero_val, (env.get("caps") or {}).get("total"),
                     (env.get("caps") or {}).get("truncated"),
                     env.get("verdict")))
        # 缺陷形状：有字节的可执行节被静默省略 => 消费者无从得知它存在
        check("C4b", "%s: 所有 rsize>0 的可执行节都出现在 by_section" % tag,
              not missing, detail)

    # ── (c) 分母自身的阳性对照：源码必须被数出真串 ───────────────────────
    print("\n  -- (c) 分母阳性对照：源码文件必须有真串 --")
    for rel in ["ops/jadx-batch.py", "ops/cli_backends.py"]:
        p = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), rel)
        if not os.path.isfile(p):
            check("C4c", "%s 存在" % rel, False, "缺失")
            continue
        den = denominator_noise_corrected(p)
        # 源码里真串远多于随机：要求 >= 50 条
        check("C4c", "%s 分母 >= 50 条真串" % rel,
              den["n_real"] >= 50,
              "n_real=%d (原始 %d 条, 随机基准 %.0f)"
              % (den["n_real"], den["n_raw"], den["n_expect"]))
