# -*- coding: utf-8 -*-
"""filter 下的 total 语义 —— 第三例「报的量不是要报的量」。

形态与 by_section 盲区、rA/bpm 比值同一类：
  · by_section 只列有函数的段  → 「空」被表达成「不存在」
  · rA/bpm 在极小分母上不稳定 → 比值不是分辨力
  · total 在 filter 后重算      → 「没匹配」被表达成「没有函数」

判据三条，全部要阳性对照：
  F1 无 filter 时 total == 真实函数数（基线，必须先成立）
  F2 filter 不匹配时 total 不得塌成 0；必须报告扫描面（总函数数）
  F3 filter 不匹配不得判 fail —— 「过滤没匹配」是合法结论，不是工具失败

F3 的阳性对照：filter 匹配到东西时必须 pass，否则「不判 fail」可以靠
「什么都不判」作弊。
"""
import json, os, subprocess, sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = r"C:\Users\20484\Documents\Default Project"
PY = r"D:/python.exe"
ACE = r"D:/Wuthering Waves/Wuthering Waves Game/Client/Binaries/Win64/AntiCheatExpert/ACE-BASE.sys"
HRK = r"C:/Users/20484/Downloads/hrkill-1.0.0.201.exe"

P = F = 0


def check(name, cond, detail, fail_detail=""):
    global P, F
    if cond:
        P += 1
        print("  [PASS] %s" % name)
        if detail:
            print("         %s" % detail)
    else:
        F += 1
        print("  [FAIL] %s" % name)
        if fail_detail or detail:
            print("         %s" % (fail_detail or detail))


def call(be, mode, args):
    """直接调 driver，绕开 cli_backends 的 schema 校验。"""
    # 动词名由 CLI 的第二个位置参数给出，**不能**再塞进 args —— 塞了会被
    # driver 当成未知键，输出退化成空 payload（第一版就是这么自伤的：
    # 13 条全红，而同一调用在 CLI 上手工跑是 3348）。
    a = dict(args)
    a["envelope"] = True
    pr = subprocess.run([PY, os.path.join(ROOT, "ops", "cli_backends.py"),
                         "call", be, mode, json.dumps(a, ensure_ascii=False)],
                        capture_output=True, text=True, encoding="utf-8",
                        errors="replace", timeout=3600, cwd=ROOT)
    try:
        d = json.loads(pr.stdout)
    except Exception:
        return None
    return d.get("json") or {}


def env(j):
    p = j.get("payload") or {}
    c = j.get("caps") or {}
    return p, c


print("=" * 78)
print("filter 下的 total 语义（第三例同形缺陷）")
print("=" * 78)

print("\n## F1 基线：无 filter 时 total == 真实函数数")
for be in ("cli-ghidra", "cli-bn", "cli-ida"):
    try:
        j = call(be, "funcs", {"binary": ACE, "limit": 3})
    except Exception as e:
        check("F1 %s 无 filter 基线" % be, False, "", str(e)[:120])
        continue
    if j is None:
        check("F1 %s 无 filter 基线" % be, False, "", "输出非 JSON")
        continue
    p, c = env(j)
    tot = p.get("total")
    check("F1 %s 无 filter 时 total > 1000" % be,
          isinstance(tot, int) and tot > 1000,
          "total=%s returned=%s truncated=%s"
          % (tot, c.get("returned"), c.get("truncated")))

print("\n## F2 filter 不匹配时 total 不得塌成 0")
for be in ("cli-ghidra", "cli-bn", "cli-ida"):
    try:
        j = call(be, "funcs", {"binary": ACE, "filter": "ZZZ_NO_SUCH_FN_ZZZ",
                               "limit": 3})
    except Exception as e:
        check("F2 %s filter 不匹配" % be, False, "", str(e)[:120])
        continue
    if j is None:
        check("F2 %s filter 不匹配" % be, False, "", "输出非 JSON")
        continue
    p, c = env(j)
    tot = p.get("total")
    matched = p.get("count")
    # 关键：total 必须仍是全量扫描面（3348），不是匹配数（0）
    check("F2 %s total 仍报告扫描面（不是匹配数）" % be,
          isinstance(tot, int) and tot > 1000,
          "total=%s count=%s caps.returned=%s"
          % (tot, matched, c.get("returned")),
          "total=%s 塌成匹配数 ⇒ 消费者会读成「这个二进制没有函数」" % tot)

print("\n## F3 filter 不匹配不得判 fail（合法结论）")
for be in ("cli-ghidra", "cli-bn", "cli-ida"):
    try:
        j = call(be, "funcs", {"binary": ACE, "filter": "ZZZ_NO_SUCH_FN_ZZZ",
                               "limit": 3})
    except Exception:
        j = None
    v = (j or {}).get("verdict")
    check("F3 %s filter 不匹配时 verdict 不是 fail" % be,
          v in ("pass", "partial", "not_applicable", "unknown"),
          "verdict=%s" % v,
          "verdict=fail ⇒ 「没匹配到」被报成「工具失败」")

print("\n## F3b 阳性对照：filter 匹配到东西时必须 pass（防「什么都不判」作弊）")
for be in ("cli-ghidra", "cli-bn", "cli-ida"):
    try:
        j = call(be, "funcs", {"binary": ACE, "filter": "", "limit": 3})
    except Exception:
        j = None
    v = (j or {}).get("verdict")
    check("F3b %s 无 filter（等价全匹配）时 verdict=pass" % be,
          v == "pass", "verdict=%s" % v)

print("\n## F4 第二样本：hrkill（只有 1 个函数）")
try:
    j = call("cli-ghidra", "funcs", {"binary": HRK, "filter": "ZZZ", "limit": 5})
    p, c = env(j or {})
    check("F4 hrkill filter 不匹配时 total > 0",
          isinstance(p.get("total"), int) and p.get("total") > 0,
          "total=%s count=%s" % (p.get("total"), p.get("count")),
          "total=0 ⇒ 与「二进制里没有函数」不可区分")
except Exception as e:
    check("F4 hrkill filter 不匹配", False, "", str(e)[:120])

print("\n" + "=" * 78)
print("PASS %d   FAIL %d" % (P, F))
print("=" * 78)
