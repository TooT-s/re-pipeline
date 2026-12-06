"""gate: ghidra/ida 的 xrefs 必须让 --limit 生效, 且 caps 双参。

这两个分支此前都是单参 `ev.cap(payload.get("count"))`, 而实现该分支
**根本不读 --limit**(属 73 个「不读 limit」的动词之一), 于是:
  - `--limit 3` 返回全部入边 (契约违背)
  - caps.truncated 恒 None (None = 不知道, 不是没截断)

判据(对每个后端):
  R1 --limit N 返回条数 <= N
  R2 caps.total == 真实入边数 (不是 min(N, real))
  R3 N < real 时 caps.truncated is True
  R4 caps.returned == 实际返回条数
  R5 不限量时 truncated is False

夹具: 先找一个真实入边数 > 2 的函数。用 ACE-IDS64.dll 上那些有多个调用者的
函数 —— 若找不到就换样本, 不硬编码地址(硬编码会在换样本时静默通过)。
"""
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
CLIB = os.path.join(ROOT, "ops", "cli_backends.py")
DLL = ("D:/Wuthering Waves/Wuthering Waves Game/Client/Binaries/Win64/"
       "AntiCheatExpert/ACE-IDS64.dll")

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


def call(backend, verb, args, timeout=1800):
    p = subprocess.run([PY, CLIB, "call", backend, verb, json.dumps(args)],
                       capture_output=True, timeout=timeout, cwd=ROOT,
                       stdin=subprocess.DEVNULL)
    raw = (p.stdout or b"").decode("utf-8", "backslashreplace")
    i = raw.find("{")
    return json.loads(raw[i:]) if i >= 0 else {"_raw": raw[:400]}


N = 2
for backend in ("cli-ghidra", "cli-ida"):
    tag = "%s xrefs" % backend

    # 夹具: 拿函数表, 逐个找入边 > N 的
    d = call(backend, "funcs", {"binary": DLL, "limit": 40})
    pl = (d.get("json") or {}).get("payload") or {}
    fns = [f for f in (pl.get("functions") or []) if f.get("ea") is not None]
    if not fns:
        skip(tag, "拿不到函数表: %r" % list(pl)[:8])
        continue

    hot = None
    for f in fns:
        ea = f["ea"]
        r = call(backend, "xrefs", {"binary": DLL, "target": "0x%x" % ea})
        p2 = (r.get("json") or {}).get("payload") or {}
        real = p2.get("total")
        if real is None:
            # 修前的实现没有 total, 用列表长度当近似真值(不限量调用即全量)
            real = len(p2.get("xrefs") or [])
        if real and real > N:
            hot = (real, ea, f.get("name"))
            break

    if hot is None:
        skip(tag, "前 40 个函数里没有入边 > %d 的" % N)
        continue

    real, ea, nm = hot
    r1 = call(backend, "xrefs", {"binary": DLL, "target": "0x%x" % ea,
                                 "limit": N})
    j1 = r1.get("json") or {}
    p3 = j1.get("payload") or {}
    caps = j1.get("caps") or {}
    got = len(p3.get("xrefs") or [])

    check("%s: R1 返回 %d 条 <= limit %d" % (tag, got, N),
          0 <= got <= N, "got=%r (%s)" % (got, nm))
    check("%s: R2 caps.total 是真实值 %d 而非 %d" % (tag, real, N),
          caps.get("total") == real,
          "total=%r real=%d" % (caps.get("total"), real))
    check("%s: R3 caps.truncated 为 True" % tag, caps.get("truncated") is True,
          "truncated=%r" % (caps.get("truncated"),))
    check("%s: R4 caps.returned 是实际返回数 %d" % (tag, got),
          caps.get("returned") == got,
          "returned=%r got=%d" % (caps.get("returned"), got))

    r0 = call(backend, "xrefs", {"binary": DLL, "target": "0x%x" % ea})
    c0 = ((r0.get("json") or {}).get("caps")) or {}
    check("%s: R5 不限量时 truncated is False" % tag,
          c0.get("truncated") is False, "caps=%r" % (c0,))

print("\n".join(DETAIL))
print("\n%d passed, %d failed, %d skipped" % (PASS, FAIL, SKIP))
sys.exit(0 if FAIL == 0 else 1)
