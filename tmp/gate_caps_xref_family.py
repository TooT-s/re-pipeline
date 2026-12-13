"""gate-bench: caps.total 不许把 min(limit, real) 当成「上游一共这么多」。

2026-12-12 重构：原实现每个候选函数单独调一次 `xrefs`（BN 每次调用都要重载
整个二进制），最多 60 次 × 27 s ≈ 27 分钟，被 runner 的 2400 s 上限打断并报
TIMEOUT —— 那条 TIMEOUT 是**结构性的**，不是偶发抖动。

实测同一二进制（libnative-lib.so，227 KB / 570 函数）：
  cli-bn xrefs 单次          26.9 s
  cli-bn script 一次算全部 570 个函数的
      caller_count / callee_count / code_refs_to_total / code_refs_from_total
                             28.8 s   （n_err=0）
即：一次加载的成本是固定的，**要 N 个函数的真值就该在一次加载里算完**。
所以真值改由 `script` 一次取回，之后只对**挑中的那一个**函数做定点 caps 校验
（2 次 callers + 2 次 callees + 2 次 xrefs，恰好是判据本身需要的最小调用数）。

判据（不变）：
  C1 callers --limit 2 的 caps.total 必须等于真实调用者数 (不是 2)
  C2 caps.truncated 是 True        C3 caps.returned 是实际返回条数
  C4 不限量时 truncated=False 且 total==returned
  K1 callees --limit 1 的 caps.total 必须等于真实被调用者数 (不是 1)
  X0/X0b xrefs 分支登记了确定的 caps
  X2      xrefs --limit 1 时 caps.truncated 为 True、caps.total 不是 1
"""
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
CLIB = os.path.join(ROOT, "ops", "cli_backends.py")
SO = os.path.join(ROOT, "corpus", "native", "arm64-v8a",
                  "com.github.gschwind.fiddle_assistant__libnative-lib.so")
# 一次加载就把真值算完（脚本注入 bv/bn，见 ops/bn-batch.py:_run_user_script）
PROBE = os.path.join(ROOT, "tmp", "probe_xrefs_oneload.py")

PASS = FAIL = 0
DETAIL = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        DETAIL.append("  PASS  %s" % name)
    else:
        FAIL += 1
        DETAIL.append("  FAIL  %s  %s" % (name, detail))


def call(verb, args, timeout=900):
    p = subprocess.run([PY, CLIB, "call", "cli-bn", verb, json.dumps(args)],
                       capture_output=True, timeout=timeout, cwd=ROOT,
                       stdin=subprocess.DEVNULL)
    raw = (p.stdout or b"").decode("utf-8", "backslashreplace")
    i = raw.find("{")
    return json.loads(raw[i:]) if i >= 0 else {"_raw": raw[:400]}


# ── 一次加载取全量真值 ────────────────────────────────────────────────
d = call("script", {"binary": SO, "target": PROBE})
pl = (d.get("json") or {}).get("payload") or {}
check("夹具: script 一次加载返回真值表", pl.get("n_measured", 0) > 0,
      "n_measured=%r fatal=%r" % (pl.get("n_measured"), pl.get("fatal")))
check("夹具: 真值表无异常行", pl.get("n_err") == 0, "n_err=%r" % (pl.get("n_err"),))

rows = (pl.get("top_callers") or []) + (pl.get("top_callees") or [])
caller_hot = next((r for r in (pl.get("top_callers") or [])
                   if (r.get("caller_count") or 0) > 2), None)
callee_hot = next((r for r in (pl.get("top_callees") or [])
                   if (r.get("callee_count") or 0) > 1), None)

if caller_hot is None:
    DETAIL.append("  SKIP  C1-C4 没找到 callers>2 的函数")
else:
    real_c = caller_hot["caller_count"]
    ea_c = caller_hot["ea"]

    r = call("callers", {"binary": SO, "target": "0x%x" % ea_c, "limit": 2})
    j = r.get("json") or {}
    caps = j.get("caps") or {}
    got = len((j.get("payload") or {}).get("callers") or [])
    check("C1 callers --limit 2 的 caps.total 是真实值 %d 而非 2" % real_c,
          caps.get("total") == real_c,
          "total=%r real=%d （%s）" % (caps.get("total"), real_c,
                                      caller_hot.get("name")))
    check("C2 caps.truncated 是 True", caps.get("truncated") is True,
          "truncated=%r" % (caps.get("truncated"),))
    check("C3 caps.returned 是实际返回条数 %d" % got,
          caps.get("returned") == got,
          "returned=%r got=%d" % (caps.get("returned"), got))

    r0 = call("callers", {"binary": SO, "target": "0x%x" % ea_c})
    c0 = ((r0.get("json") or {}).get("caps")) or {}
    check("C4 不限量时 truncated=False 且 total==returned",
          c0.get("truncated") is False and c0.get("total") == c0.get("returned"),
          "caps=%r" % (c0,))

if callee_hot is None:
    DETAIL.append("  SKIP  K1 没找到 callees>1 的函数")
else:
    real_e = callee_hot["callee_count"]
    ea_e = callee_hot["ea"]
    r = call("callees", {"binary": SO, "target": "0x%x" % ea_e, "limit": 1})
    j = r.get("json") or {}
    caps = j.get("caps") or {}
    got = len((j.get("payload") or {}).get("callees") or [])
    check("K1 callees --limit 1 的 caps.total 是真实值 %d 而非 1" % real_e,
          caps.get("total") == real_e,
          "total=%r real=%d （%s）" % (caps.get("total"), real_e,
                                      callee_hot.get("name")))
    check("K2 callees --limit 1 时 caps.truncated 为 True",
          caps.get("truncated") is True,
          "caps=%r" % (caps,))

# ── X: xrefs ─────────────────────────────────────────────────────────
ea = (callee_hot or caller_hot or {}).get("ea")
if ea is None:
    DETAIL.append("  SKIP  X1-X2 没有可用地址")
else:
    r = call("xrefs", {"binary": SO, "target": "0x%x" % ea})
    j = r.get("json") or {}
    p2 = j.get("payload") or {}
    c2 = j.get("caps") or {}
    real_to = p2.get("code_refs_to_total")
    # X1：真值表与 xrefs 分支必须说同一个数（两条独立路径的交叉校验）
    if real_to is not None and (callee_hot or caller_hot).get("code_refs_to_total") is not None:
        check("X1 xrefs 的 code_refs_to_total == script 真值表",
              real_to == (callee_hot or caller_hot).get("code_refs_to_total"),
              "xrefs=%r script=%r" % (real_to, (callee_hot or caller_hot)
                                      .get("code_refs_to_total")))
    check("X0 xrefs 分支登记了 caps.total", c2.get("total") is not None,
          "caps=%r" % (c2,))
    check("X0b xrefs caps.truncated 是确定的布尔",
          c2.get("truncated") in (True, False),
          "truncated=%r" % (c2.get("truncated"),))

    r2 = call("xrefs", {"binary": SO, "target": "0x%x" % ea, "limit": 1})
    j2 = r2.get("json") or {}
    p3 = j2.get("payload") or {}
    c3 = j2.get("caps") or {}
    real_to = p3.get("code_refs_to_total")
    if real_to is not None and real_to > 1:
        check("X2 xrefs --limit 1 时 caps.truncated 为 True",
              c3.get("truncated") is True,
              "caps=%r code_refs_to_total=%r" % (c3, real_to))
        check("X2b xrefs --limit 1 时 caps.total 不是 1",
              c3.get("total") != 1, "caps=%r" % (c3,))
    else:
        DETAIL.append("  SKIP  X2 该函数 code_refs_to <= 1, 不构成截断 (real=%r)"
                      % (real_to,))

print("\n".join(DETAIL))
print("\n%d/%d passed, %d failed" % (PASS, PASS + FAIL, FAIL))
sys.exit(0 if FAIL == 0 else 1)
