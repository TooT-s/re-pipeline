# -*- coding: utf-8 -*-
"""检验：`sim_total==0 and discovered<10 -> unknown` 是否漏了 enabled 前提。

假设（来自一次真实输出）：.NET 样本上 floss 把
    enable_stack_strings / enable_decoded_strings / enable_tight_strings 全设 False
因为它是托管代码，那三个分支**根本不该跑**。此时
    functions_analyzed = 0   → discovered < 10 ✓
    stack/decoded/tight 全 0 → sim_total == 0 ✓
→ 新判据判 unknown。但它真正的形态是 not_applicable：
  分支没被尝试，不是尝试后没有内容。

这正是 triage-hard 自己在修的那类缺陷的**又一次同形**：
判据没先检查前提是否成立（enabled=false），就直接把
「分支未运行」读成「分支运行后为空」。

判据应该是三段：
  enabled 全 false              → not_applicable（floss 选了别的路径）
  enabled true + sim 全 0
      + functions 少 + 代码巨大   → unknown（跑了但没跑起来）
  enabled true + sim 全 0
      + functions 少 + 代码也小   → pass（真的没内容）
"""
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8")

PY = r"D:\python.exe"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OPS = os.path.join(ROOT, "ops")

SAMPLES = [
    ("dotnet-Hello",    r"corpus\packers\dotnet-samples\Hello.exe"),
    ("dotnet-Confuser", r"corpus\packers\tools\Confuser.CLI.exe"),
    ("PE-TELock",       r"corpus\packers\dataset-pe\TELock__telock_AltStreamDump.exe"),
    ("PE-Exe32pack",    r"corpus\packers\dataset-pe\Exe32pack__exe32pack_AddInUtil.exe"),
    ("7z",              r"corpus\windows\7z2408-x64.exe"),
]


def run_floss(binary, timeout=900):
    r = subprocess.run(
        [PY, os.path.join(OPS, "triage-batch.py"), "floss", binary, "--envelope"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout)
    try:
        return json.loads(r.stdout)
    except Exception:
        return {"_parse_fail": True, "_out": r.stdout[-400:], "_err": r.stderr[-400:]}


def main():
    print("%-18s %-8s %-6s %s" % ("样本", "language", "funcs", "enabled(static/stack/decode/tight)"))
    print("-" * 96)
    rows = []
    for name, p in SAMPLES:
        if not os.path.exists(p):
            print("%-18s (缺失)" % name)
            continue
        env = run_floss(p)
        pay = env.get("payload") or {}
        cnt = pay.get("counts") or {}
        en = pay.get("enabled") or {}
        lang = pay.get("language")
        funcs = pay.get("functions_analyzed")
        sim = sum(int(cnt.get(k) or 0) for k in
                  ("stack_strings", "decoded_strings", "tight_strings"))
        flag = "%s/%s/%s/%s" % (
            int(bool(en.get("enable_static_strings"))),
            int(bool(en.get("enable_stack_strings"))),
            int(bool(en.get("enable_decoded_strings"))),
            int(bool(en.get("enable_tight_strings"))))
        rows.append(dict(name=name, lang=lang, funcs=funcs, sim=sim, en=en,
                         cnt=cnt, verdict=env.get("verdict"), code=os.path.getsize(p)))
        print("%-18s %-8s %-6s %s   verdict=%s" % (name, lang, funcs, flag,
                                                   env.get("verdict")))

    print("\n=== 旧判据 (sim==0 and funcs<10) 会判什么 vs 实际形态 ===")
    print("%-18s %-10s %-14s %s" % ("样本", "新判据", "enabled 前提", "正确形态"))
    print("-" * 82)
    bad = 0
    for r in rows:
        en = r["en"]
        stack_on = bool(en.get("enable_stack_strings"))
        sim0 = (r["sim"] or 0) == 0
        few = (r["funcs"] or 0) < 10
        new_judge = "unknown" if (sim0 and few) else "pass"
        if not stack_on:
            right = "not_applicable"
        elif sim0 and few:
            right = "unknown(需结合代码量)"
        else:
            right = "pass"
        mark = ""
        if new_judge != "pass" and right == "not_applicable":
            mark = "  ★ 误判"
            bad += 1
        print("%-18s %-10s %-14s %s%s" % (r["name"], new_judge,
                                          "stack=%s decode=%s" % (
                                              int(stack_on),
                                              int(bool(en.get("enable_decoded_strings")))),
                                          right, mark))

    print("\n★ 误判样本：%d / %d" % (bad, len(rows)))
    if bad:
        print("""
病因：判据读了 functions_analyzed 与 counts，**没读 enabled**。
enabled=false 的含义是「这个分支不适用于本样本」（.NET 走语言专用路径），
不是「分支跑了但没产出」。两者在 functions_analyzed==0 上完全同形。""")
    return 0


if __name__ == "__main__":
    sys.exit(main())
