"""gate: B 类 6 处 caps 的 returned/维度必须正确。

本 gate 与 gate_caps_contract 的区别: 那一个测 funcs/strings/data/types
(limit 会改变返回条数), 这一个测 **不分页 / 维度混用** 的那批 —— 它们的
失效形态完全不同:

  不分页(info/lvars/semantics): total 一直是对的, 只是缺 returned,
      于是 truncated 恒 None(不知道)。修法是 returned 写自己。
  维度混用(jadx resources): caps 描述的口径(资源包数)和返回的列表口径
      (文件名, 含 arsc 子项)不是一回事, 两个数放在一起两边都不成立。

判据:
  N1 不分页动词: caps.truncated is False (不是 None)
  N2 不分页动词: caps.returned == caps.total
  N3 不分页动词: caps.total 是上游真值(与不限量调用一致)
  J1 jadx resources: caps.total == payload.name_total
  J2 jadx resources: caps.returned == payload.count == len(files)
  J3 jadx resources --limit 3: truncated is True 且 returned == 3
  J4 jadx resources 不限量: truncated is False
"""
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
CLIB = os.path.join(ROOT, "ops", "cli_backends.py")
SO = "corpus/native/arm64-v8a/com.github.gschwind.fiddle_assistant__libnative-lib.so"
APK = "corpus/android/si.jakobkreft.aftergleam_14.apk"

PASS = FAIL = SKIP = 0
DETAIL = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        DETAIL.append("  PASS  %s" % name)
    else:
        FAIL += 1
        DETAIL.append("  FAIL  %s  %s" % (name, detail))


def skip(name, why):
    global SKIP
    SKIP += 1
    DETAIL.append("  SKIP  %s  %s" % (name, why))


def call(backend, verb, args, timeout=2400):
    p = subprocess.run([PY, CLIB, "call", backend, verb, json.dumps(args)],
                       capture_output=True, timeout=timeout, cwd=ROOT,
                       stdin=subprocess.DEVNULL)
    raw = (p.stdout or b"").decode("utf-8", "backslashreplace")
    i = raw.find("{")
    return json.loads(raw[i:]) if i >= 0 else {"_raw": raw[:300]}


def pl(d):
    return ((d.get("json") or {}).get("payload")) or {}


def cp(d):
    return ((d.get("json") or {}).get("caps")) or {}


def nonpaged(tag, backend, verb, args, total_key):
    d = call(backend, verb, args)
    p, c = pl(d), cp(d)
    if p.get("error"):
        skip(tag, "调用报错: %r" % (p.get("error"),))
        return
    check("N1 %s: caps.truncated is False" % tag, c.get("truncated") is False,
          "caps=%r" % (c,))
    check("N2 %s: caps.returned == caps.total" % tag,
          c.get("returned") == c.get("total"), "caps=%r" % (c,))
    check("N3 %s: caps.total == payload.%s" % (tag, total_key),
          c.get("total") == p.get(total_key),
          "caps.total=%r payload=%r" % (c.get("total"), p.get(total_key)))


nonpaged("bn info", "cli-bn", "info", {"binary": SO}, "function_count")
nonpaged("jadx semantics", "cli-jadx", "semantics", {"binary": APK}, "class_count")

# ida lvars 需要一个有局部变量的函数
d = call("cli-ida", "funcs", {"binary": SO, "limit": 14})
fns = [f for f in (pl(d).get("functions") or []) if f.get("ea")]
done = False
for f in fns[:12]:
    t = "0x%x" % f["ea"]
    r = call("cli-ida", "lvars", {"binary": SO, "target": t})
    if (pl(r).get("lvar_count") or 0) >= 1 and not pl(r).get("error"):
        nonpaged("ida lvars(%s)" % f.get("name"), "cli-ida", "lvars",
                 {"binary": SO, "target": t}, "lvar_count")
        done = True
        break
if not done:
    skip("ida lvars", "前 12 个函数都没有局部变量")

# bn ssa: 用最大的函数
d = call("cli-bn", "funcs", {"binary": SO})
fs = [f for f in (pl(d).get("functions") or []) if f.get("ea")]
fs.sort(key=lambda f: (f.get("size") or 0), reverse=True)
if fs:
    t = "0x%x" % fs[0]["ea"]
    full = call("cli-bn", "ssa", {"binary": SO, "target": t})
    lim = call("cli-bn", "ssa", {"binary": SO, "target": t, "limit": 1})
    if pl(full).get("error"):
        skip("bn ssa", "调用报错: %r" % (pl(full).get("error"),))
    else:
        cf, cl = cp(full), cp(lim)
        check("P1 bn ssa 不限量: truncated is False", cf.get("truncated") is False,
              "caps=%r" % (cf,))
        check("P2 bn ssa 不限量: total == returned",
              cf.get("total") == cf.get("returned"), "caps=%r" % (cf,))
        check("P3 bn ssa --limit 1: truncated is True",
              cl.get("truncated") is True, "caps=%r" % (cl,))
        check("P4 bn ssa --limit 1: total 仍是 %r" % (pl(full).get("var_count"),),
              cl.get("total") == pl(full).get("var_count"), "caps=%r" % (cl,))
        check("P5 bn ssa --limit 1: returned == 1", cl.get("returned") == 1,
              "caps=%r" % (cl,))

# jadx resources: 维度一致性
r_full = call("cli-jadx", "resources", {"binary": APK})
p_f, c_f = pl(r_full), cp(r_full)
if p_f.get("error"):
    skip("jadx resources", "调用报错: %r" % (p_f.get("error"),))
else:
    check("J1 resources: caps.total == name_total",
          c_f.get("total") == p_f.get("name_total"),
          "caps.total=%r name_total=%r" % (c_f.get("total"), p_f.get("name_total")))
    check("J2 resources: caps.returned == count == len(files)",
          c_f.get("returned") == p_f.get("count") == len(p_f.get("files") or []),
          "caps.returned=%r count=%r len=%d"
          % (c_f.get("returned"), p_f.get("count"), len(p_f.get("files") or [])))
    check("J4 resources 不限量: truncated is False",
          c_f.get("truncated") is False, "caps=%r" % (c_f,))

    r_lim = call("cli-jadx", "resources", {"binary": APK, "limit": 3})
    p_l, c_l = pl(r_lim), cp(r_lim)
    check("J3a resources --limit 3: returned == 3", c_l.get("returned") == 3,
          "caps=%r len=%d" % (c_l, len(p_l.get("files") or [])))
    check("J3b resources --limit 3: truncated is True",
          c_l.get("truncated") is True, "caps=%r" % (c_l,))
    check("J3c resources --limit 3: caps.total 不变 == name_total",
          c_l.get("total") == p_f.get("name_total"),
          "limit=%r full=%r" % (c_l.get("total"), p_f.get("name_total")))

print("\n".join(DETAIL))
print("\n%d passed, %d failed, %d skipped" % (PASS, FAIL, SKIP))
sys.exit(0 if FAIL == 0 else 1)
