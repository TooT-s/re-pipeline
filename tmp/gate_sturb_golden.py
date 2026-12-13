# -*- coding: utf-8 -*-
"""端到端阳性对照：libsaasCorePlayer.so 上人工确认的 7 条明文。

reports/saascoreplayer-crypto-sls.md 第 10 节用 tmp/sturb_deobf.py 人工确认过
7 条 sturb 混淆串，并逐条与 IDA 反编译的 `src[i] -= K` 交叉验证了 delta。
这 7 条是**唯一一组外部独立确认过的阳性**，比我自己造的 25 条更有说服力。

本脚本比对四件事：
  1. 新判据能否把这 7 条全部检出（召回）
  2. 新判据在该样本上多报了什么（精度）
  3. 旧判据（git show master:ops/uc_batch_lib.py 的 _sturb_score）能检出几条
  4. 输出与报告逐条对齐（delta / 长度 / 明文前缀）

用法: D:/python.exe tmp/gate_sturb_golden.py
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "ops"))
sys.stdout.reconfigure(encoding="utf-8")

import uc_batch_lib as L  # noqa: E402

SO = os.path.join(ROOT, "frax", "phase3", "decoded", "lib", "arm64-v8a",
                  "libsaasCorePlayer.so")

# 报告第 10 节表格，原样抄录
GOLDEN = [
    # (函数地址, delta, 长度, 明文前缀)
    ("0x14fa9c", 5, 142,
     "Please provide correct license key before play, you can visit "
     "'https://help.aliyun.com/zh/apsara-video-sdk/user-guide/license/' "
     "for more info."),
    ("0x11a524", 7, 112,
     "license authorization failed, you can visit "
     "'https://help.aliyun.com/document_detail/434250.html' for more info."),
    ("0x11c388", 3, 112,
     "license authorization failed, you can visit "
     "'https://help.aliyun.com/document_detail/434250.html' for more info."),
    ("0x1f6b78", 2, 83,
     "https://videocloud.cn-hangzhou.dualstack.log.aliyuncs.com/"
     "logstores/newplayer/track"),
    ("0x1e0360", 4, 44, "https://vod.cn-shanghai.aliyuncs.com/pooooo+"),
    ("0x2f2764", 13, 30, "https://dns.alidns.com/resolve"),
    ("0x2f927c", 2, 61,
     "https://alivc-player.oss-cn-shanghai.aliyuncs.com/playerTest/"),
]


def old_score(s):
    """master 版 _sturb_score（旧判据），用于对比。"""
    low = " " + s.lower() + " "
    n = sum(low.count(w) for w in L._STURB_WORDS)
    if "https://" in low:
        n += 4
    return n


def main():
    if not os.path.exists(SO):
        print("SKIP: 缺样本 %s" % SO)
        return 2
    e = L.Elf(SO)
    print("样本 %s  syms=%d eh=%d"
          % (os.path.basename(SO), len(e.syms), len(e.recover_eh())))

    found = L.sturb_scan(e, minlen=8, min_score=3)["found"]
    print("新判据 minlen=8/min_score=3 共 %d 条\n" % len(found))

    print("=== 对照报告里人工确认的 7 条 ===")
    hit = 0
    for (ea, delta, nlen, want) in GOLDEN:
        match = None
        for f in found:
            if f["ea"].lower() == ea.lower():
                match = f
                break
        if match is None:
            print("  MISS  %s delta=%-2d n=%d  %r" % (ea, delta, nlen, want[:52]))
            continue
        hit += 1
        ok_d = match["delta"] == delta
        ok_n = match["n"] == nlen
        ok_t = match["text"].startswith(want[:40])
        print("  HIT   %s delta=%-2d(报告 %-2d %s) n=%d(报告 %d %s) 前缀%s"
              % (ea, match["delta"], delta, "OK" if ok_d else "MISMATCH",
                 match["n"], nlen, "OK" if ok_n else "MISMATCH",
                 "OK" if ok_t else "MISMATCH"))
        if not ok_t:
            print("        实际 %r" % match["text"][:70])
    print("\n  召回 %d/%d" % (hit, len(GOLDEN)))

    print("\n=== 新判据该样本上多报的（git master 版旧判据能否过滤）===")
    extra = [f for f in found
             if f["ea"].lower() not in {g[0].lower() for g in GOLDEN}]
    if not extra:
        print("  无多报")
    for f in extra:
        print("  score=%-3d delta=%-3d n=%-3d 旧score=%d %r"
              % (f["score"], f["delta"], f["n"], old_score(f["text"]),
                 f["text"][:60]))

    print("\n=== 旧判据在同一次扫描上的结果（min_score=3）===")
    old_found = [f for f in found if old_score(f["text"]) >= 3]
    old_hit = sum(1 for (ea, _d, _n, _w) in GOLDEN
                  if any(f["ea"].lower() == ea.lower() for f in old_found))
    print("  命中 %d 条（其中属于 7 条金标准的有 %d 条）"
          % (len(old_found), old_hit))
    for f in old_found:
        print("     score=%d %r" % (old_score(f["text"]), f["text"][:60]))

    print("\n=== 结论 ===")
    print("  新判据：金标准 %d/%d，多报 %d 条"
          % (hit, len(GOLDEN), len(extra)))
    print("  旧判据：金标准 %d/%d" % (old_hit, len(GOLDEN)))

    # 机器可读结论行：runner 按 R2（``PASS n ... FAIL m``）分类。
    # 只印人读的报告而不印判据，等于让 runner 去猜 —— 它会按 R6 记 CRASH，
    # 与「判据通过」在回归里长得一模一样，谁也看不出区别。
    #
    # 判据只有一条：**召回必须满**（7 条外部独立确认过的阳性全部检出）。
    # 旧判据的命中数是**对照记录，不是判据** —— 实测旧判据在这 7 条上也全命中
    # （old_hit=7），那说明这组金标准区分不出新旧判据，说的是样本的性质，
    # 不是新判据的缺陷。第一版把 `old_hit >= hit` 写成 FAIL 是我加判据时
    # 凭空造出来的要求，已删。新旧判据真正的差别在**误报侧**（旧判据丢掉
    # `SELECT password FROM ...`、全库误报更多，见 AGENTS.md §0.5）。
    n_fail = len(GOLDEN) - hit
    print("\nPASS %d   FAIL %d   （召回 hit=%d/%d；旧判据 old_hit=%d 仅作对照）"
          % (hit + (1 if n_fail == 0 else 0), n_fail,
             hit, len(GOLDEN), old_hit))
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
