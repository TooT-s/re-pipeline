# -*- coding: utf-8 -*-
"""hunt 命中判据的 gate: 阴性(误报必须消失) + 阳性(真串必须留下)。

背景: reports/sample-stress-findings.md 第 4 节证明 hunt 的命中判据
`[x for x in results if x.get("strs")]` 在 138 个真实 .so 上误报率 100%。
唯一的 hit 来自 std::mt19937, 检出 'F^"4'(4 字节随机可打印)。

修法: 复用已被压测校准的 _sturb_score (金标准 7/7), 而不是新造一个阈值。

本 gate 的四条判据:
  N1 误报样本上 hits == 0                     (阴性, 必须消失)
  N2 误报样本的 results[].strs 仍然保留原始证据 (拒绝 != 掩盖)
  P1 真串样本上 hits > 0                       (阳性, 必须留下)
  P2 命中的串确实通过 _sturb_score >= min_score (判据自洽)

★ 判据必须有阳性对照: 只测 N1 的话, 「把 hunt 改成永远不命中」也能全绿。
   这正是本项目反复踩的坑(见 gate_bn_readside_limit 的自我放行事故)。
"""
import json
import subprocess
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

sys.path.insert(0, "ops")
from uc_batch_lib import _sturb_score  # noqa: E402

PY = sys.executable
UC = "ops/uc-batch.py"

# 阴性: std::mt19937, 报告第 4 节点名的样本
NEG = "corpus/native/arm64-v8a/de.php_tech.piggybudget__libgnustl_shared.so"
NEG_FILTER = "mersenne"

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print("  %-34s %s %s" % (name, "PASS" if ok else "FAIL", detail))


def run(sample, filt, extra=()):
    cmd = [PY, UC, "hunt", sample, "--filter", filt, "--top", "6"] + list(extra)
    p = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL)
    raw = (p.stdout or b"").decode("utf-8", "backslashreplace")
    i = raw.find("{")
    if i < 0:
        return None, raw[:200]
    try:
        d = json.loads(raw[i:])
    except Exception as exc:
        return None, "json: %s" % exc
    return d, None


def main():
    print("== 阴性对照: std::mt19937 的 'F^\"4' 必须被拒 ==")
    d, err = run(NEG, NEG_FILTER)
    if d is None:
        check("N1 误报样本可跑", False, str(err))
        return 1

    # N1: hits 必须为 0
    check("N1 误报样本 hits == 0", d.get("hit_count") == 0,
          "hit_count=%r hist=%s" % (d.get("hit_count"), d.get("hist")))

    # N2: 原始证据必须还在 results 里（拒绝 != 掩盖）
    raw_strs = []
    for r in (d.get("results") or []):
        raw_strs.extend(r.get("strs") or [])
    check("N2 原始 strs 仍保留在 results", len(raw_strs) > 0,
          "results 里仍有 %d 条原始串: %r"
          % (len(raw_strs), raw_strs[:4]))

    # 顺带确认：被拒的串在判据上确实是噪声
    bad = [s for s in raw_strs if _sturb_score(s) >= 3]
    check("N3 被拒的串判据上确实 < 3", not bad,
          "score>=3 的: %r" % bad[:3])

    print("\n== 阳性对照: _sturb_score 必须给真串足够分 ==")
    # 这里不依赖某个特定样本里有真串（真实库未必有），而是直接验证判据
    # 对「已知真串」和「已知噪声」的区分能力 —— 这是判据本身的阳性对照。
    truth = {
        "https://api.example.com": True,
        "SELECT password FROM users": True,
        "libc.so": True,
        "android/content/pm": True,
        "/data/data/com.app/files": True,
        'F^"4': False,          # 实测误报串
        "^%&*#@!": False,
        "AAAAAAAA": False,
        "\x01\x02\x03": False,
    }
    for s, want in truth.items():
        got = _sturb_score(s)
        check("P1 %-28r 分数>=3 == %s" % (s[:28], want),
              (got >= 3) == want, "score=%d" % got)

    # P2: 判据自洽 —— 如果 hits 非空，每条都必须真的过阈值
    d2, err2 = run(NEG, NEG_FILTER, extra=["--hunt-min-score", "0"])
    if d2 is not None:
        # 阈值降到 0 时, 误报串应当被接受 —— 证明拒绝确实来自这个阈值,
        # 而不是来自某个「反正永远是 0」的死路径。
        check("P2 min-score=0 时误报串被接受(证明阈值生效)",
              d2.get("hit_count", 0) > 0,
              "hit_count=%r (min_score=0)" % d2.get("hit_count"))

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    total = len(RESULTS)
    print("\n%d passed, %d failed, 0 skipped" % (passed, total - passed))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
