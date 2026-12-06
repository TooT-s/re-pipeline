"""gate: cli-jadx 的截断必须可表达。

判据不是"输出对不对",而是 **截断这件事在信封里能不能被说清楚**。
改前三处都是 `return hits` / `break` + `ev.cap(len(hits))`,于是:
  strings --limit 5  -> caps.total=5   (真实 9213)
  search  --limit 5  -> caps.total=5
  app-classes --limit 5 -> caps.total=876 但 returned=None, truncated=None

真值由"不限量跑一遍"给出,不用手写常数 —— 常数会过期,真值不会。
"""
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
SRC = os.path.join(ROOT, "tmp", "jd_small")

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


def call(tool, args):
    p = subprocess.run([PY, os.path.join(ROOT, "ops", "cli_backends.py"),
                        "call", "cli-jadx", tool, json.dumps(args)],
                       capture_output=True, cwd=ROOT)
    try:
        return json.loads(p.stdout.decode("utf-8", "replace"))
    except ValueError:
        return {"ok": False, "raw": p.stdout.decode("utf-8", "replace")[:400]}


def caps_of(r):
    return ((r.get("json") or {}).get("caps") or {})


def payload_of(r):
    return (r.get("json") or {}).get("payload") or {}


if not os.path.isdir(SRC):
    print("缺前置产物: %s (先跑 cli-jadx decompile)" % SRC)
    sys.exit(2)

# ---- strings: 真值 ----
full = call("strings", {"binary": SRC})
full_n = payload_of(full).get("count")
check("前置: 不限量 strings 有结果", bool(full_n and full_n > 50), "count=%r" % full_n)

lim = call("strings", {"binary": SRC, "limit": 5})
lc = caps_of(lim)
lp = payload_of(lim)
check("S1 strings 截断时 total 是真值而非返回数",
      lc.get("total") == full_n and lc.get("total") != lp.get("count"),
      "total=%r 真值=%r count=%r" % (lc.get("total"), full_n, lp.get("count")))
check("S2 strings 截断时 truncated 为 True", lc.get("truncated") is True,
      "truncated=%r" % (lc.get("truncated"),))
check("S3 strings 截断时 returned 等于实际返回条数",
      lc.get("returned") == len(lp.get("strings") or []),
      "returned=%r len=%r" % (lc.get("returned"), len(lp.get("strings") or [])))
check("S4 strings 不截断时 truncated 为 False",
      caps_of(full).get("truncated") is False,
      "truncated=%r" % (caps_of(full).get("truncated"),))

# ---- search: 真值 ----
pat = "class "
fulls = call("search", {"binary": SRC, "target": pat})   # binary 被忽略, 用 input 目录
# search 用 binary 当 root
fulls = call("search", {"binary": SRC, "target": pat, "limit": 0})
fulls_n = payload_of(fulls).get("matched")
if not fulls_n:
    # 老调用形状: 目录走 target 不方便, 直接不限量拿 count
    fulls_n = payload_of(fulls).get("count")
check("前置: 不限量 search 有结果", bool(fulls_n and fulls_n > 50), "matched=%r" % fulls_n)

lims = call("search", {"binary": SRC, "target": pat, "limit": 5})
sc = caps_of(lims)
sp = payload_of(lims)
check("H1 search 截断时 total 是真值", sc.get("total") == fulls_n,
      "total=%r 真值=%r" % (sc.get("total"), fulls_n))
check("H2 search 截断时 truncated 为 True", sc.get("truncated") is True,
      "truncated=%r" % (sc.get("truncated"),))

# ---- app-classes: 真值 ----
fulla = call("app-classes", {"binary": os.path.join(ROOT, "corpus", "android",
                                                   "app.smallthingz.reverb_10.apk")})
apkg = payload_of(fulla).get("package")
check("前置: app-classes 解析出 package", bool(apkg), "package=%r" % apkg)

lima = call("app-classes", {"binary": os.path.join(ROOT, "corpus", "android",
                                                   "app.smallthingz.reverb_10.apk"),
                            "limit": 5})
ac = caps_of(lima)
ap = payload_of(lima)
check("A1 app-classes 截断时 returned 有值(不是 None)",
      ac.get("returned") is not None, "returned=%r" % (ac.get("returned"),))
check("A2 app-classes 截断时 truncated 为 True", ac.get("truncated") is True,
      "truncated=%r" % (ac.get("truncated"),))
check("A3 app-classes total 等于包下类数", ac.get("total") == ap.get("matched"),
      "total=%r matched=%r" % (ac.get("total"), ap.get("matched")))
check("A4 app-classes returned 等于实际返回条数",
      ac.get("returned") == len(ap.get("classes") or []),
      "returned=%r len=%r" % (ac.get("returned"), len(ap.get("classes") or [])))

# ---- components / packages: limit 必须真的生效 ----
APK2 = os.path.join(ROOT, "corpus", "android", "cat.pantsu.nyaapantsu_3.apk")
fullc = call("components", {"binary": APK2})
fullc_n = payload_of(fullc).get("component_total")
check("前置: components 有多个组件", bool(fullc_n and fullc_n > 2),
      "component_total=%r" % fullc_n)

limc = call("components", {"binary": APK2, "limit": 2})
cc, cp = caps_of(limc), payload_of(limc)
check("C1 components 截断时 returned 有值", cc.get("returned") is not None,
      "returned=%r" % (cc.get("returned"),))
check("C2 components truncated 为 True", cc.get("truncated") is True,
      "truncated=%r" % (cc.get("truncated"),))
check("C3 components total 是真值且不等于返回数",
      cc.get("total") == fullc_n and cc.get("total") != len(cp.get("components") or []),
      "total=%r 真值=%r len=%r" % (cc.get("total"), fullc_n,
                                   len(cp.get("components") or [])))

APK3 = os.path.join(ROOT, "corpus", "android", "app.tice.TICE.production_38.apk")
fullp = call("packages", {"binary": APK3})
fullp_n = payload_of(fullp).get("package_total")
check("前置: packages 有多个包", bool(fullp_n and fullp_n > 10),
      "package_total=%r" % fullp_n)

limp = call("packages", {"binary": APK3, "limit": 3})
pc, pp = caps_of(limp), payload_of(limp)
check("P1 packages 真的按 limit 截断（不是静默忽略）",
      len(pp.get("packages") or []) == 3,
      "len=%r" % len(pp.get("packages") or []))
check("P2 packages 截断时 total 是真值", pc.get("total") == fullp_n,
      "total=%r 真值=%r" % (pc.get("total"), fullp_n))
check("P3 packages truncated 为 True", pc.get("truncated") is True,
      "truncated=%r" % (pc.get("truncated"),))

print("\n".join(DETAIL))
print("\n%d/%d passed, %d failed" % (PASS, PASS + FAIL, FAIL))
sys.exit(0 if FAIL == 0 else 1)
