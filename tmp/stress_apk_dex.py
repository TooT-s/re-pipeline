#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""60 个 APK 的 dex/Java 侧压测 —— 验证驱动自报的三档判据是否成立。

## 我在这份脚本上连错两次，都记在这里
1. 用了 `cli-jadx classes` —— 没有这个动词，真名是 `app-classes`。
   错误返回其实很清楚（`stage:"usage"` / `"cli-jadx.classes"`），
   我却读成「jadx 坏了」。
2. 第一版可疑判据是 `caps.total < dex_integrity.worst.class_defs`。
   **设计如此**：`app-classes` 按 manifest 包名过滤，`class_defs` 是整个 dex
   （含 androidx/kotlin 库类）。876 < 3189 不是缺陷。

所以本版只验**驱动自己声明的三档**（`ops/jadx-batch.py:397-420`）：

    biz > 0                       → 业务类确实解出来了
    biz = 0 且 dex 完整性干净     → not_applicable（0 的成因不是壳）
    biz = 0 且 dex 完整性坏/未知  → unknown（求不出答案）

判据是「三档的分布」而不是「有没有 0」：一个 0 本身不说明任何事，
说明事情的是**它落在哪一档**。

用法: python tmp/stress_apk_dex.py [--limit N]
"""
import glob
import json
import os
import subprocess
import sys
import time

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable


def call(verb, args, timeout=1200):
    t0 = time.time()
    try:
        r = subprocess.run(
            [PY, os.path.join(ROOT, "ops", "cli_backends.py"), "call",
             "cli-jadx", verb, json.dumps(args, ensure_ascii=False)],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"_timeout": True, "_sec": time.time() - t0}
    try:
        d = json.loads(r.stdout)
    except json.JSONDecodeError:
        return {"_unparsable": (r.stdout[:200] + r.stderr[:200]),
                "_sec": time.time() - t0}
    d["_sec"] = time.time() - t0
    return d


def probe(path):
    row = {"apk": os.path.basename(path), "bytes": os.path.getsize(path)}
    d = call("app-classes", {"binary": path, "limit": 3})
    row["sec"] = round(d.get("_sec", 0), 1)
    if d.get("_timeout"):
        row["state"] = "TIMEOUT"
        return row
    if d.get("_unparsable"):
        row["state"] = "UNPARSABLE"
        return row
    j = d.get("json") or {}
    p = j.get("payload") or {}
    row["verdict"] = d.get("verdict")
    row["matched"] = p.get("matched")
    row["biz"] = p.get("business_classes")
    di = p.get("dex_integrity") or {}
    row["dex_count"] = di.get("dex_count")
    w = di.get("worst") or {}
    row["defs"] = w.get("class_defs")
    row["ratio"] = w.get("ratio_legal")
    row["bpm"] = w.get("bytes_per_method")
    # 驱动给的那条三档断言（claim 里带「业务类」）
    row["biz_assert"] = None
    row["biz_claim"] = None
    for a in (j.get("assertions") or []):
        if "业务类" in str(a.get("claim") or ""):
            row["biz_assert"] = a.get("mode")
            row["biz_claim"] = a.get("observed")
    return row


def main():
    limit = None
    if "--limit" in sys.argv:
        limit = int(sys.argv[sys.argv.index("--limit") + 1])
    apks = sorted(glob.glob(os.path.join(ROOT, "corpus", "android", "*.apk")))
    if limit:
        apks = apks[:limit]
    print("样本 %d 个 APK（dex/Java 侧首次压测）\n" % len(apks))

    rows = []
    t0 = time.time()
    for i, p in enumerate(apks, 1):
        r = probe(p)
        rows.append(r)
        print("[%2d/%2d] %-42s v=%-8s biz=%-4s dex=%s defs=%-6s rA=%-6s %ss" % (
            i, len(apks), r["apk"][:42], r.get("verdict"), r.get("biz"),
            r.get("dex_count"), r.get("defs"),
            ("%.3f" % r["ratio"]) if r.get("ratio") else "-", r.get("sec")))

    out = os.path.join(ROOT, "tmp", "apk_dex_stress.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False, indent=1)
    print("\n总耗时 %.0fs → %s" % (time.time() - t0, out))

    ok = [r for r in rows if r.get("state") is None]
    print("\n=== 三档分布（驱动自报的判据）===")
    terc = {"biz>0 (pass)": 0, "biz=0 + dex 干净 (not-applicable)": 0,
            "biz=0 + dex 坏 (unknown)": 0, "未给出": 0}
    for r in ok:
        m = r.get("biz_assert")
        if m is None:
            terc["未给出"] += 1
        elif m == "not-applicable":
            terc["biz=0 + dex 干净 (not-applicable)"] += 1
        elif (r.get("biz") or 0) > 0:
            terc["biz>0 (pass)"] += 1
        else:
            terc["biz=0 + dex 坏 (unknown)"] += 1
    for k, v in terc.items():
        print("  %-34s %d" % (k, v))

    print("\n=== 真可疑：驱动说 pass 但三档自相矛盾 ===")
    bad = []
    for r in ok:
        s = []
        if r["verdict"] == "pass" and (r.get("biz") or 0) == 0 \
                and r.get("biz_assert") == "not-applicable" and \
                r.get("ratio") is not None and r["ratio"] < 0.5:
            s.append("dex 坏(rA=%.2f)却判 not-applicable" % r["ratio"])
        if (r.get("biz") or 0) > 0 and r["biz_assert"] == "not-applicable":
            s.append("biz=%s>0 却给 not-applicable" % r["biz"])
        if r.get("matched") is None:
            s.append("无 matched")
        if r.get("dex_count") is None:
            s.append("无 dex_integrity")
        if s:
            bad.append((r["apk"], s))
    if not bad:
        print("  无：%d 个样本的三档判据全部自洽" % len(ok))
    else:
        for a, s in bad[:25]:
            print("  %-42s %s" % (a, "; ".join(s)))
    print("\n自相矛盾 %d/%d" % (len(bad), len(ok)))

    print("\n=== 异常态 ===")
    for r in rows:
        if r.get("state"):
            print("  %-42s %s" % (r["apk"], r["state"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
