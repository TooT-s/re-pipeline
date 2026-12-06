"""gate: kuna/angr/ida 的 cap 也要能表达截断。

前一轮 (b1abd42) 修的是 jadx 那三个"数到 limit 就停"的动词,
这一轮修的是**另一个形态**: total 一直是对的(全量),
但 ev.cap() 只传了一个参数, 于是 returned 缺失 → truncated 恒 None。

这类缺陷更隐蔽: caps.total 看起来完全正常, 只有 truncated 是
None —— 而 None 在这套信封里表示"不知道", 不是"没截断"。
消费方看到 total=658 和 returned=None, 无从判断拿到的是不是全部。

真值一律由"不加 limit 跑一遍"给出。
"""
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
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


def call(backend, tool, args, timeout=1800):
    try:
        p = subprocess.run([PY, os.path.join(ROOT, "ops", "cli_backends.py"),
                            "call", backend, tool, json.dumps(args)],
                           capture_output=True, cwd=ROOT, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "timeout": True}
    try:
        return json.loads(p.stdout.decode("utf-8", "replace"))
    except ValueError:
        return {"ok": False, "raw": p.stdout.decode("utf-8", "replace")[:300]}


def caps_of(r):
    return ((r.get("json") or {}).get("caps") or {})


def payload_of(r):
    return (r.get("json") or {}).get("payload") or {}


if not os.path.isfile(SO):
    print("缺样本: %s" % SO)
    sys.exit(2)

# ---------------- kuna strings ----------------
full = call("cli-kuna", "strings", {"binary": SO})
full_n = payload_of(full).get("string_total")
check("前置: kuna strings 不限量有结果", bool(full_n and full_n > 10),
      "string_total=%r" % full_n)

lim = call("cli-kuna", "strings", {"binary": SO, "limit": 5})
lc, lp = caps_of(lim), payload_of(lim)
check("K1 kuna strings total 是真值",
      lc.get("total") is not None and lc.get("total") == full_n,
      "total=%r 真值=%r" % (lc.get("total"), full_n))
check("K2 kuna strings 截断时 returned 有值", lc.get("returned") is not None,
      "returned=%r" % (lc.get("returned"),))
check("K3 kuna strings truncated 为 True", lc.get("truncated") is True,
      "truncated=%r" % (lc.get("truncated"),))
check("K4 kuna strings returned 等于实际返回条数",
      lc.get("returned") == len(lp.get("strings") or []),
      "returned=%r len=%r" % (lc.get("returned"), len(lp.get("strings") or [])))
check("K5 kuna strings 不截断时 truncated 为 False",
      caps_of(full).get("truncated") is False,
      "truncated=%r" % (caps_of(full).get("truncated"),))

# ---------------- angr funcs ----------------
afull = call("cli-angr", "funcs", {"binary": SO})
afull_n = payload_of(afull).get("total")
check("前置: angr funcs 不限量有结果", bool(afull_n and afull_n > 10),
      "total=%r" % afull_n)

alim = call("cli-angr", "funcs", {"binary": SO, "limit": 3})
ac, ap = caps_of(alim), payload_of(alim)
check("A1 angr funcs total 是真值",
      ac.get("total") is not None and ac.get("total") == afull_n,
      "total=%r 真值=%r" % (ac.get("total"), afull_n))
check("A2 angr funcs 截断时 returned 有值", ac.get("returned") is not None,
      "returned=%r" % (ac.get("returned"),))
check("A3 angr funcs truncated 为 True", ac.get("truncated") is True,
      "truncated=%r" % (ac.get("truncated"),))
check("A4 angr funcs returned 等于实际返回条数",
      ac.get("returned") == len(ap.get("functions") or []),
      "returned=%r len=%r" % (ac.get("returned"), len(ap.get("functions") or [])))

print("\n".join(DETAIL))
print("\n%d/%d passed, %d failed" % (PASS, PASS + FAIL, FAIL))
sys.exit(0 if FAIL == 0 else 1)
