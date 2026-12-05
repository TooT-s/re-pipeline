# -*- coding: utf-8 -*-
"""BN 大 .so 分析成本的第二条路: 只加载不分析, 靠 section 手工抽 strings。

背景(实测 2026-12-05):
  * `bn.load(update_analysis=False)` + 立即 `bv.strings` -> **0 条**。
    BN 的 strings 是分析产物, 不是文件内容。
  * `bv.update_analysis_and_wait()` 在 1.4 MB 的
    `samples/_libs/mcp_unlocked__libcore.so` 上要 **360.29 s**,
    然后给出 7580 条 strings / 3367 个函数。
  * 同一份文件, 用普通字节扫描(不建索引)拿到字符串只要**毫秒级**。

所以 BN 的价值不在"列出字符串" —— 那件事任何字节扫描器都能做, 而且快几千倍。
BN 的价值是**把字符串挂到函数/基本块上**(xrefs, callers, defuse)。
这条脚本就是把这层区分量化出来, 作为 CLI 的选型依据。
"""
import os
import re
import sys
import time

try:
    sys.stdin.close()
except Exception:
    pass

sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\bn_personal\python")
import binaryninja as bn  # noqa: E402

SAMPLE = r"samples\_libs\mcp_unlocked__libcore.so"
MIN_LEN = 6
PRINTABLE = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_LEN)


def raw_strings(path):
    t0 = time.time()
    with open(path, "rb") as fh:
        data = fh.read()
    found = [m.group().decode("ascii") for m in PRINTABLE.finditer(data)]
    return found, time.time() - t0


def main():
    print("sample: %s (%.1f MB)"
          % (SAMPLE, os.path.getsize(SAMPLE) / 1048576.0))

    raw, t_raw = raw_strings(SAMPLE)
    print("raw byte scan      : %5d strings in %.3fs" % (len(raw), t_raw))

    t0 = time.time()
    bv = bn.load(SAMPLE, update_analysis=False)
    t_load = time.time() - t0
    lazy = len(list(bv.strings))
    print("bn load (no analysis): %5d strings in %.2fs" % (lazy, t_load))

    t0 = time.time()
    bv.update_analysis_and_wait()
    t_an = time.time() - t0
    full = list(bv.strings)
    print("bn full analysis   : %5d strings in %.2fs" % (len(full), t_an))

    print("\ncost ratio (analysis / raw): %.0fx" % (t_an / max(t_raw, 1e-6)))
    print("strings gained by analysis : %d" % (len(full) - lazy))

    # 关键问题: BN 多出来的能力是什么?
    # 取一条 string, 看能不能拿到它的 xref(这是 raw 扫描给不了的)
    sample_str = None
    for s in full:
        if len(s.value) >= 8 and "__cxa" not in s.value:
            sample_str = s
            break
    if sample_str is not None:
        try:
            refs = list(bv.get_code_refs(sample_str.start))
            fns = {r.function.name if r.function else "?" for r in refs}
            print("\nsample string %r @0x%x -> %d code refs, functions=%s"
                  % (sample_str.value[:40], sample_str.start, len(refs),
                     list(fns)[:4]))
            print("VERDICT: BN adds xref/function attribution on top of the "
                  "%d raw strings; that -- not the string list -- is what the "
                  "360 s buys." % len(raw))
        except Exception as exc:
            print("xref probe failed:", exc)

    bv.file.close()


if __name__ == "__main__":
    main()
