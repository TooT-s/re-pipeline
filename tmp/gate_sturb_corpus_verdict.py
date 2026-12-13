# -*- coding: utf-8 -*-
"""全库 verdict 分布回归：修复前后各库 sturb 的 verdict 应该怎么变？

修复前：137/138 是 fail/exit 1（阴性被当失败）
修复后：无混淆的库应为 pass/exit 0，且不同情形落到不同断言

输出只打分布 + 非 pass 的样本，不逐库刷屏。
"""
import json
import os
import subprocess
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.stdout.reconfigure(encoding="utf-8")

PY = "D:/python.exe"
UC = os.path.join(ROOT, "ops", "uc-batch.py")
NATIVE = os.path.join(ROOT, "corpus", "native", "arm64-v8a")


def one(path):
    p = subprocess.run([PY, UC, "--envelope", "sturb", path],
                       capture_output=True, cwd=ROOT)
    out = p.stdout.decode("utf-8", "replace")
    dec, objs, i = json.JSONDecoder(), [], 0
    while i < len(out):
        while i < len(out) and out[i] not in "{[":
            i += 1
        if i >= len(out):
            break
        try:
            o, j = dec.raw_decode(out, i)
            objs.append(o)
            i = j
        except Exception:
            i += 1
    env = [o for o in objs if isinstance(o, dict) and "assertions" in o]
    claims = [a["claim"] for a in env[-1]["assertions"]] if env else []
    return p.returncode, (env[-1].get("verdict") if env else "?"), claims


def main():
    files = sorted(f for f in os.listdir(NATIVE) if f.endswith(".so"))
    dist = Counter()
    claims = Counter()
    notpass = []
    for idx, fn in enumerate(files):
        rc, v, cl = one(os.path.join(NATIVE, fn))
        dist["%s/rc%d" % (v, rc)] += 1
        for c in cl:
            if c != "函数数 >= 1":
                claims[c] += 1
        if v != "pass":
            notpass.append((fn, v, rc))
        if (idx + 1) % 30 == 0:
            print("  ... %d/%d" % (idx + 1, len(files)))
    print("\n=== verdict 分布（138 个真实 .so）===")
    for k, c in dist.most_common():
        print("  %-14s %d" % (k, c))
    print("\n=== 断言分布 ===")
    for k, c in claims.most_common():
        print("  %-30s %d" % (k, c))
    print("\n=== 非 pass 样本 ===")
    for fn, v, rc in notpass:
        print("  %-56s %s/rc%d" % (fn[:56], v, rc))

    # ── 判据 ────────────────────────────────────────────────────────────
    # 到这里为止都只是「分布报告」。没有判据的报告在 runner 里按 R6 记
    # CRASH，与「判据失败」无法区分 —— 而分布本身正是要守住的东西：
    #
    #   修前 137/138 是 fail/rc1（阴性被当失败），修后应为 pass/rc0 与
    #   partial/rc2 两种，且 **不能有任何 fail**。partial 不是缺陷，它是
    #   「有解密环、默认 delta 未命中」的诚实不确定（穷举 256 个 delta 后
    #   真漏判 0 个，见 AGENTS.md §0.5）。
    #
    # 判据三条：
    #   V1 零个 fail            —— 阴性不得再被当失败（这是修复的全部意义）
    #   V2 pass 必须占多数     —— 否则说明 exhaustive 全没跑通
    #   V3 总数为 138          —— 样本库被换掉时不许静默通过
    n_fail = dist.get("fail/rc1", 0) + sum(c for k, c in dist.items()
                                           if k.startswith("fail/"))
    n_pass = dist.get("pass/rc0", 0)
    n_tot = sum(dist.values())
    checks = [
        ("V1 零个 fail", n_fail == 0, "fail=%d" % n_fail),
        ("V2 pass 占多数", n_pass > n_tot / 2,
         "pass=%d/%d" % (n_pass, n_tot)),
        ("V3 样本数 138", n_tot == 138, "total=%d" % n_tot),
    ]
    print("\n=== 判据 ===")
    bad = 0
    for name, ok, detail in checks:
        print("  %-4s %-16s %s" % ("PASS" if ok else "FAIL", name, detail))
        if not ok:
            bad += 1
    print("\nPASS %d   FAIL %d" % (len(checks) - bad, bad))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
