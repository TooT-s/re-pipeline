# -*- coding: utf-8 -*-
"""hunt 命中判据的全库复测: 138 个真实 .so 上, 修复前后的误报率。

reports/sample-stress-findings.md 第 4 节: 修前 138 个样本 / 约 1.9 万函数
只有 1 个 hit, 而那 1 个是伪随机数发生器 -> 误报率 100%。

这个脚本回答两个问题:
  1. 修后还有多少个 hit? (期望: 更少或 0, 且都不来自随机数)
  2. 修后有没有把真串一起杀掉? (全库没有真串金标准, 所以改问「被拒的串
     在 _sturb_score 上得分如何」—— 如果被拒的都是 0-2 分, 说明拒的是噪声)

用法: D:/python.exe tmp/sweep_hunt_corpus.py [--limit N]
"""
import json
import os
import subprocess
import sys
import time

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

sys.path.insert(0, "ops")
from uc_batch_lib import _sturb_score  # noqa: E402

PY = sys.executable
UC = "ops/uc-batch.py"
CORPUS = "corpus/native/arm64-v8a"


def run_hunt(so, top=4):
    cmd = [PY, UC, "hunt", so, "--top", str(top)]
    try:
        p = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL,
                           timeout=180)
    except subprocess.TimeoutExpired:
        return None
    raw = (p.stdout or b"").decode("utf-8", "backslashreplace")
    i = raw.find("{")
    if i < 0:
        return None
    try:
        d = json.loads(raw[i:])
    except Exception:
        return None
    return d


def main():
    cap = None
    if "--limit" in sys.argv:
        cap = int(sys.argv[sys.argv.index("--limit") + 1])

    sos = sorted(f for f in os.listdir(CORPUS) if f.endswith(".so"))
    if cap:
        sos = sos[:cap]

    t0 = time.time()
    n_hit_files = 0
    n_accepted = 0          # 修后仍被判为命中
    n_rejected = 0          # 被新判据拒掉
    rejected_scores = {}    # 被拒串 -> 最高分
    accepted = []
    errs = []
    total_scanned = 0

    for i, f in enumerate(sos, 1):
        d = run_hunt(os.path.join(CORPUS, f))
        if d is None:
            errs.append(f)
            continue
        total_scanned += d.get("scanned") or 0
        hc = d.get("hit_count") or 0
        if hc:
            n_hit_files += 1
            n_accepted += hc
            for h in (d.get("hits") or [])[:3]:
                accepted.append({"file": f, "name": (h.get("name") or "")[:48],
                                 "strs": h.get("strs"), "score": h.get("score")})
        # 被拒的: 在 results 里但不在 hits 里
        hit_addrs = set(h.get("a") for h in (d.get("hits") or []))
        for r in (d.get("results") or []):
            if r.get("strs") and r.get("a") not in hit_addrs:
                n_rejected += 1
                for s in (r.get("strs") or []):
                    rejected_scores[s] = max(rejected_scores.get(s, 0),
                                             _sturb_score(s))
        if i % 20 == 0:
            print("  ... %d/%d  %.0fs" % (i, len(sos), time.time() - t0))

    dt = time.time() - t0
    print("\n" + "=" * 74)
    print("样本 %d 个 / %.1fs / scanned 合计 %d" % (len(sos), dt, total_scanned))
    print("修后 hit 文件数: %d, 命中函数数: %d" % (n_hit_files, n_accepted))
    print("被新判据拒绝的函数: %d, 涉及 %d 个唯一串"
          % (n_rejected, len(rejected_scores)))

    if accepted:
        print("\n仍被判为命中的:")
        for a in accepted[:12]:
            print("  %-46s %-40s score=%s strs=%r"
                  % (a["file"][:46], a["name"][:40], a.get("score"), a["strs"]))

    if rejected_scores:
        hi = {s: v for s, v in rejected_scores.items() if v >= 3}
        print("\n被拒但判据上 >=3 分的串(说明拒错了): %d 个" % len(hi))
        for s, v in list(hi.items())[:10]:
            print("   score=%d %r" % (v, s))
        dist = {}
        for s, v in rejected_scores.items():
            dist[v] = dist.get(v, 0) + 1
        print("被拒串的分数分布: %s" % json.dumps(dict(sorted(dist.items()))))

    if errs:
        print("\n无法解析: %d 个 %s" % (len(errs), errs[:4]))

    # 判定口径: 全库 0 命中不是目标（那可能意味着判据把真串也杀了）。
    # 真正要保证的是两件事:
    #   1. 被拒的串在判据上全是 <3 分（拒的是噪声，不是真串）
    #   2. 仍命中的串逐条可解释（人工过一遍，见 sample-stress-findings.md）
    misrejected = [v for v in rejected_scores.values() if v >= 3]
    if misrejected:
        verdict = "FAIL — 有 %d 个 >=3 分的串被拒掉了（判据误杀）" % len(misrejected)
    elif n_accepted == 0:
        verdict = ("OK(弱) — 全库 0 命中。这只证明没有误报；"
                   "能抓真串由 tmp/hunt_positive.so 阳性对照证明")
    else:
        verdict = ("OK — 命中 %d 个，全部需人工确认为真串；"
                   "被拒的 %d 个串全部 <3 分（拒的是噪声）"
                   % (n_accepted, len(rejected_scores)))
    print("\n判定: %s" % verdict)


if __name__ == "__main__":
    main()
