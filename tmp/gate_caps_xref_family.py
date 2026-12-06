"""gate: caps.total 不许把 min(limit, real) 当成「上游一共这么多」。

这是 b109 修过的同一族缺陷的另一半。b109 修了 funcs / strings / data / types
(双参), 但 callers / callees / xrefs 三个分支仍是单参
`ev.cap(payload.get("count"))`, 而 count 是 **limit 之后**的 len(rows)。

实测(222 KB 的 libnative-lib.so):
    __cxa_get_globals_fast 真实 7 个调用者
    callers --limit 2  ->  caps={returned:None, total:2, truncated:None}
消费者读到「这个函数有 2 个调用者」—— 一句**确定的假话**。
这比 unknown 更坏: unknown 会让人去查, 假信息不会。

判据:
  C1 callers --limit N 的 caps.total 必须等于真实调用者数 (不是 N)
  C2 同一调用 caps.truncated 必须是 True (N < real)
  C3 caps.returned 必须是实际返回条数
  C4 不限量时 caps.truncated 必须是 False, total 必须等于 returned
  K1 callees 同形状 (用非叶子函数, 否则 0/0 不构成截断)
  X1 xrefs 的 code_refs_to_total 必须存在, 且 >= code_refs_to_count
  X2 xrefs --limit 2 时 caps 不能声称 total=2 (除非真实就是 2)

真值一律**实测得出**(先不限量跑一遍数 len), 不硬编码常数 —— 硬编码会让
gate 在换个样本时静默通过。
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


# ── 找真值: 一个 callers > 2 的函数 + 一个 callees > 1 的函数 ─────────
# 用 xrefs 一次拿到 caller_count 与 callee_count —— 每个函数一次 BN 调用,
# 而不是 callers+callees 各一次（BN 每次调用都要重新加载二进制约 7 s）。
d = call("funcs", {"binary": SO, "limit": 60})
pl = (d.get("json") or {}).get("payload") or {}
funcs = [f for f in (pl.get("functions") or []) if f.get("ea") is not None]
check("夹具: 拿到函数表", len(funcs) > 0, "n=%d" % len(funcs))

caller_hot = None       # (real, ea, name)
callee_hot = None       # (real, ea, name)
for f in funcs:
    ea, nm = f["ea"], f.get("name")
    if caller_hot and callee_hot:
        break
    r = call("xrefs", {"binary": SO, "target": "0x%x" % ea})
    p2 = (r.get("json") or {}).get("payload") or {}
    cc = p2.get("caller_count")
    ce = p2.get("callee_count")
    if caller_hot is None and cc and cc > 2:
        caller_hot = (cc, ea, nm)
    if callee_hot is None and ce and ce > 1:
        callee_hot = (ce, ea, nm)

# ── C1-C4: callers ────────────────────────────────────────────────────
if caller_hot is None:
    DETAIL.append("  SKIP  C1-C4 没找到 callers>2 的函数")
else:
    real, ea, nm = caller_hot
    r = call("callers", {"binary": SO, "target": "0x%x" % ea, "limit": 2})
    j = r.get("json") or {}
    caps = j.get("caps") or {}
    got = len((j.get("payload") or {}).get("callers") or [])
    check("C1 callers --limit 2 的 caps.total 是真实值 %d 而非 2" % real,
          caps.get("total") == real,
          "total=%r real=%d （真实调用者 %s）" % (caps.get("total"), real, nm))
    check("C2 caps.truncated 是 True", caps.get("truncated") is True,
          "truncated=%r" % (caps.get("truncated"),))
    check("C3 caps.returned 是实际返回条数 %d" % got,
          caps.get("returned") == got,
          "returned=%r got=%d" % (caps.get("returned"), got))

    # C4: 不限量
    r0 = call("callers", {"binary": SO, "target": "0x%x" % ea})
    c0 = ((r0.get("json") or {}).get("caps")) or {}
    check("C4 不限量时 truncated=False 且 total==returned",
          c0.get("truncated") is False and c0.get("total") == c0.get("returned"),
          "caps=%r" % (c0,))

# ── K1: callees ───────────────────────────────────────────────────────
if callee_hot is None:
    DETAIL.append("  SKIP  K1 没找到 callees>1 的函数")
else:
    real, ea, nm = callee_hot
    r = call("callees", {"binary": SO, "target": "0x%x" % ea, "limit": 1})
    j = r.get("json") or {}
    caps = j.get("caps") or {}
    check("K1 callees --limit 1 的 caps.total 是真实值 %d 而非 1" % real,
          caps.get("total") == real,
          "total=%r real=%d （%s）" % (caps.get("total"), real, nm))

# ── X1-X2: xrefs ──────────────────────────────────────────────────────
ea = (caller_hot or callee_hot)[1] if (caller_hot or callee_hot) else None
if ea is None:
    DETAIL.append("  SKIP  X1-X2 没有可用地址")
else:
    r = call("xrefs", {"binary": SO, "target": "0x%x" % ea})
    j = r.get("json") or {}
    p2 = j.get("payload") or {}
    c2 = j.get("caps") or {}
    has_total = "code_refs_to_total" in p2
    check("X1 xrefs payload 带 code_refs_to_total", has_total,
          "keys=%s" % ",".join(k for k in p2 if "code_refs" in k))
    if has_total:
        check("X1b code_refs_to_total >= code_refs_to_count",
              (p2.get("code_refs_to_total") or 0) >=
              (p2.get("code_refs_to_count") or 0),
              "total=%r count=%r" % (p2.get("code_refs_to_total"),
                                     p2.get("code_refs_to_count")))
    # X0: xrefs 必须报 caps —— 此前该分支完全没有 ev.cap, 四个字段全 None,
    #     调用方无法判断引用是全量还是被截过。
    check("X0 xrefs 分支登记了 caps.total", c2.get("total") is not None,
          "caps=%r" % (c2,))
    check("X0b xrefs caps.truncated 是确定的布尔", c2.get("truncated") in (True, False),
          "truncated=%r" % (c2.get("truncated"),))

    # X2: --limit 1 时 caps 不能声称 total 就是 1(除非真实就是 1)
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
              c3.get("total") != 1,
              "caps=%r" % (c3,))
    else:
        DETAIL.append("  SKIP  X2 该函数 code_refs_to <= 1, 不构成截断 (real=%r)"
                      % (real_to,))

print("\n".join(DETAIL))
print("\n%d/%d passed, %d failed" % (PASS, PASS + FAIL, FAIL))
sys.exit(0 if FAIL == 0 else 1)
