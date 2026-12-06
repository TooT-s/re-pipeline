# -*- coding: utf-8 -*-
"""bn 读侧三个动词的 limit 契约: relocs / segments / sections。

判据(每个动词两条 limit 值各跑一遍):
  L1 --limit N 时返回条数 <= N
  L2 payload.total 是**截断前**的真实总数
  L3 payload.truncated 方向正确
  L4 caps.total == payload.total, caps.returned == 返回条数, caps.truncated 同向
  L5 不传 limit 时: total == 真值; 若真值 > 该动词的默认上限, 必须诚实报
     truncated=True 且 returned == 默认上限 (relocs 的默认上限是 500)

核心是 L2: 修前 count/len(out) 在 break 之后取, 于是 `--limit 2` 报
count=2 而真实 1429 条重定位 —— 消费者读到一句确定的假话, caps 还 pass。

真值一律由「limit 给到足够大」跑一遍给出, 不硬编码常数(文件可能换)。

注: L5 的第一版写成「不传 limit => total == returned」, 在 relocs 上假红 3 条。
那不是代码错, 是判据错 —— relocs 有 `lim = _limit(args) or 500` 的默认上限,
不传 limit 时返回 500/1429 并诚实标 truncated=True 才是对的。
"""
import json
import subprocess
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

CLIB = "ops/cli_backends.py"
SO = "corpus/native/arm64-v8a/com.github.gschwind.fiddle_assistant__libnative-lib.so"
BIG = 100000          # 足够大, 用来量真值
RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    print("  %s %-52s %s" % ("PASS" if cond else "FAIL", name, detail))


def call(verb, **kw):
    args = {"binary": SO}
    args.update({k: v for k, v in kw.items() if v is not None})
    p = subprocess.run([sys.executable, CLIB, "call", "cli-bn", verb,
                        json.dumps(args)],
                       capture_output=True, stdin=subprocess.DEVNULL)
    raw = (p.stdout or b"").decode("utf-8", "backslashreplace")
    i = raw.find("{")
    if i < 0:
        return {}, {}
    d = json.loads(raw[i:])
    return (d.get("json") or {}).get("payload") or {}, (d.get("json") or {})


def rows_of(pl):
    return pl.get("relocations") or pl.get("segments") or pl.get("sections") or []


for verb in ("relocs", "segments", "sections"):
    print("\n=== %s ===" % verb)

    # 真值: 把 limit 给到足够大
    truth_pl, truth_j = call(verb, limit=BIG)
    truth = truth_pl.get("total")
    truth_n = len(rows_of(truth_pl))
    print("  真值(limit=%d): 返回 %d 条, payload.total=%r, caps=%s"
          % (BIG, truth_n, truth,
             json.dumps(truth_j.get("caps") or {}, separators=(",", ":"))))
    # total 必须是 int: 旧实现根本没有这个字段, None == None 会让判据自己放行。
    check("%s/T total 可比较且 == 返回数" % verb,
          isinstance(truth, int) and truth == truth_n,
          "total=%r returned=%r" % (truth, truth_n))

    # L5: 不传 limit
    full_pl, full_j = call(verb)
    full_n = len(rows_of(full_pl))
    full_total = full_pl.get("total")
    full_caps = full_j.get("caps") or {}
    default_cap = 500     # bn 读侧三个动词的默认上限
    print("  不传 limit: 返回 %d 条, payload.total=%r, caps=%s"
          % (full_n, full_total,
             json.dumps(full_caps, separators=(",", ":"))))

    check("%s/L5 不传 limit 时 total 仍是真值 %r" % (verb, truth),
          isinstance(full_total, int) and full_total == truth,
          "实际 total=%r" % (full_total,))
    # 判据崩溃 != 判据失败: 旧实现根本没有 total 字段, 拿 None 做比较会抛
    # TypeError, 整轮 gate 死在这里就看不到后面每条的真实判定。
    if not isinstance(truth, int):
        check("%s/L5b 有可比较的真值" % verb, False,
              "total=%r (旧实现无此字段)" % (truth,))
    elif truth > default_cap:
        # 有默认上限且被触发 -> 必须诚实报截断
        check("%s/L5b 触发默认上限 %d 时 truncated is True" % (verb, default_cap),
              full_pl.get("truncated") is True,
              "payload.truncated=%r (真值 %d > 上限 %d)"
              % (full_pl.get("truncated"), truth, default_cap))
        check("%s/L5c 触发上限时 caps.truncated is True" % verb,
              full_caps.get("truncated") is True,
              "caps.truncated=%r" % (full_caps.get("truncated"),))
        check("%s/L5d 触发上限时 returned == 上限" % verb,
              full_n == default_cap and full_caps.get("returned") == default_cap,
              "返回 %d / caps.returned=%r" % (full_n, full_caps.get("returned")))
    else:
        check("%s/L5b 未触发上限时 truncated is False" % verb,
              full_pl.get("truncated") is False and full_caps.get("truncated") is False,
              "payload=%r caps=%r" % (full_pl.get("truncated"),
                                      full_caps.get("truncated")))

    for lim in (2, 1):
        pl, j = call(verb, limit=lim)
        n = len(rows_of(pl))
        total = pl.get("total")
        caps = j.get("caps") or {}
        print("  --limit %d: 返回 %d 条, payload.total=%r, caps=%s"
              % (lim, n, total, json.dumps(caps, separators=(",", ":"))))

        check("%s/L1 --limit %d 返回 <= %d" % (verb, lim, lim), n <= lim,
              "返回 %d" % n)
        # L2 核心: total 不能跟着 limit 缩水
        check("%s/L2 --limit %d total 是真值 %r" % (verb, lim, truth),
              total == truth,
              "实际 total=%r (若等于 %r 说明计数在 break 之后取)" % (total, n))
        check("%s/L3 --limit %d payload.truncated is True" % (verb, lim),
              pl.get("truncated") is True,
              "payload.truncated=%r" % (pl.get("truncated"),))
        check("%s/L4 --limit %d caps 三数一致" % (verb, lim),
              caps.get("total") == total and caps.get("returned") == n
              and caps.get("truncated") is True,
              "caps=%s" % json.dumps(caps, separators=(",", ":")))

print("\n" + "=" * 70)
ok = sum(1 for _, c, _ in RESULTS if c)
bad = [(n, d) for n, c, d in RESULTS if not c]
print("%d passed, %d failed" % (ok, len(bad)))
for n, d in bad:
    print("  FAIL %s  %s" % (n, d))
sys.exit(0 if not bad else 1)
