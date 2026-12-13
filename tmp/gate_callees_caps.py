"""K1 单独验证: callees 的 caps 在 limit 下是否撒谎。

前一个 gate 里 K1 一直 SKIP —— libnative-lib.so 的函数大多是叶子 (callees=0)。
换一个有真实调用图的样本: libtor.so (8.8 MB, Tor 的 C 代码, 函数互调密集)。

只测一条: `callees --limit 1` 的 caps.total 必须是真实被调用者数, 不是 1。
BN 每次调用重新加载二进制, 所以先在小 limit 下定位热点, 再定点测。

## 2026-12-12 修：为什么这条 gate 在 runner 里 rc=2「崩溃」

原实现取 `funcs --limit 40` 的**前 40 个**当候选，然后在循环里逐个调
`callees`，找到 callees>1 的就停。实测这 40 个全是 **PLT 桩**：

    callees(0x40a170) -> []      （`sub_40a170` 就是 .plt 里的一条跳板）

libsodium 的函数表按地址排序时，.plt（136 个桩）排在最前，而 .plt 桩的
callees 恒为 0。于是循环跑满 40 次 × 每次 8.0 s（BN 每次调用重载整个二进制）
= 320 s 之后落到 `sys.exit(2)` —— 那不是「caps 撒谎」，是**样本挑法错了**：
它把「这个函数是叶子」当成了「caps 判据不成立」。

现在：候选按 `section` 过滤掉 `.plt` / `extern`，优先挑 `.text` 里的
**非叶子**（名字里不带 `_ZN` 之类的薄封装也无所谓 —— 只要 callees>1）。
并把候选上限压到 12 个：找到即停，找不到再报 SKIP（而不是 exit 2）。
`exit 2` 留给「真的拿不到 caps」，不留给「这批样本没热点」。
"""
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
CLIB = os.path.join(ROOT, "ops", "cli_backends.py")
# 选样本的硬约束是**加载时间**，不是文件大小：BN 每次调用重载整个二进制。
#   libtor.so     9.0 MB -> funcs 约 10 分钟（limit 400 也照样超时，rc=124）
#   libsodium.so  175 KB -> funcs 7.9 s / 单次 callees 8.0 s，751 个函数、615 个真 .text
# 所以用 libsodium：候选池足够（615 个非桩），12 次调用 ≈ 96 s。
SO = os.path.join(ROOT, "corpus", "native", "arm64-v8a",
                  "app.tice.TICE.production__libsodium.so")


def call(verb, args, timeout=1800):
    p = subprocess.run([PY, CLIB, "call", "cli-bn", verb, json.dumps(args)],
                       capture_output=True, timeout=timeout, cwd=ROOT,
                       stdin=subprocess.DEVNULL)
    raw = (p.stdout or b"").decode("utf-8", "backslashreplace")
    i = raw.find("{")
    return json.loads(raw[i:]) if i >= 0 else {"_raw": raw[:400]}


# limit 0 = 要全部：加载成本与 limit 无关（都是重载整个二进制），
# 所以拿全集比拿前 400 更划算，过滤 .plt 之后候选池最大。
d = call("funcs", {"binary": SO, "limit": 0})
pl = (d.get("json") or {}).get("payload") or {}
allf = [f for f in (pl.get("functions") or []) if f.get("ea") is not None]
# 不能按 section 过滤 —— 这是本条 gate 的第二课：cli-bn 的 section 字段
# **只到 segment 粒度**，751 个函数全部报同一个
#   "<segment: 0x400000-0x429798, r-x>"
# 而 cli-ida 对同一二进制报 {".text":615, ".plt":136, "extern":43}。
# 所以 BN 侧根本无法用段名区分 PLT 桩（136 个，16 B、1 个基本块）。
# 改用形态判据：基本块数 > 1 或 size > 32 的才是真函数。
def _real(f):
    return (f.get("basic_blocks") or 0) > 1 or (f.get("size") or 0) > 32

funcs = sorted([f for f in allf if _real(f)],
               key=lambda f: (-(f.get("basic_blocks") or 0),
                              -(f.get("size") or 0)))
funcs = funcs[:8]                     # 8 × 8 s ≈ 64 s
print("候选函数 %d 个 (总数 %s，其中形态上非桩 %d)"
      % (len(funcs), pl.get("total"), len([f for f in allf if _real(f)])))
print("  挑最大的几个（基本块 ↓ / size ↓），它们的 callees 必然 > 0")

hot = None
for f in funcs:
    ea, nm = f["ea"], f.get("name")
    r = call("callees", {"binary": SO, "target": "0x%x" % ea})
    real = len(((r.get("json") or {}).get("payload") or {}).get("callees") or [])
    if real > 1:
        caps0 = ((r.get("json") or {}).get("caps")) or {}
        hot = (real, ea, nm, caps0)
        print("  找到: 0x%x %-30s callees=%d 不限量 caps=%r"
              % (ea, (nm or "")[:30], real, caps0))
        break
    print("  0x%x %-30s callees=%d" % (ea, (nm or "")[:30], real))

if hot is None:
    # SKIP 而不是 exit 2：这批样本里没有 callees>1 的函数，是**样本前提**
    # 没建立，不是「caps 判据被证伪」。
    print("\nSKIP  %d 个非桩函数里没有 callees>1 的（样本无调用图密度）"
          % len(funcs))
    sys.exit(0)

real, ea, nm, caps0 = hot
r = call("callees", {"binary": SO, "target": "0x%x" % ea, "limit": 1})
j = r.get("json") or {}
caps = j.get("caps") or {}
got = len((j.get("payload") or {}).get("callees") or [])
print("\n--- callees --limit 1 ---")
print("  真实 callees   = %d" % real)
print("  返回条数       = %d" % got)
print("  caps           = %r" % (caps,))

ok1 = caps.get("total") == real
ok2 = caps.get("truncated") is True
ok3 = caps.get("returned") == got
print("\nK1 caps.total == 真实 %d : %s (得 %r)" % (real, ok1, caps.get("total")))
print("K2 caps.truncated is True : %s (得 %r)" % (ok2, caps.get("truncated")))
print("K3 caps.returned == 返回数 : %s (得 %r)" % (ok3, caps.get("returned")))

# 2026-12-12 修：原实现只打三行 `K*: True/False`，**从不发机器可读的结论行**。
# `tmp/run_all_gates.py` 的 classify() 按 R1→R6 从强到弱判，R2/R3/R4 都要
# 「PASS n / FAIL m」「GATE n = X」「自检通过」这类令牌；三行 `K1: True` 一个都不命中，
# 于是落到 R6 `CRASH 没有可判定的结论行` —— 一条**通过的** gate 被报成崩溃。
# 那条 CRASH 是判据缺失，不是 caps 判据被证伪。所以必须显式给出汇总行。
_n = [ok1, ok2, ok3]
print("\nPASS %d  FAIL %d" % (sum(1 for x in _n if x), sum(1 for x in _n if not x)))
sys.exit(0 if all(_n) else 1)
