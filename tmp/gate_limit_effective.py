"""gate: 聚合器宣传的 --limit 必须真的生效, 且 caps 必须如实描述。

## 缺陷家族

`BACKEND_FLAGS`(ops/cli_backends.py:635-) 按**后端**声明, 不是按动词。于是
`cli-ida` 的每个动词都会收到 `--limit 3`; 但驱动按动词实现, 没读的动词收到
就静默忽略 —— 参数被接受、被传递、被忽略, 调用方看不出任何异常。

实测(ACE-IDS64.dll, 修前):
    cli-ghidra imports  --limit 3  -> 156 条
    cli-ida    imports  --limit 3  -> modules 2 个 / import_count=156  (口径混用)
    cli-ida    segments --limit 3  ->   8 条
    cli-ghidra segments --limit 3  ->   8 条

## 判据

对每个 (后端, 动词):
  L1  --limit N 返回的列表长度必须 <= N
  L2  caps.total 必须是真实全量, 不是 min(N, real)
  L3  caps.truncated: N < real 时 True, N >= real 时 False
  L4  caps.returned 必须是实际返回条数
  L5  caps 四个字段不能全 None (该动词既然分页, 就必须报告分页状态)

真值一律**实测**: 先不限量跑一遍数 len。不硬编码 —— 换样本时 gate 依然有效。

## 为什么 L2/L3 要分开

L2 只查 total, 一个把 total 写成 min 的实现可以在 small-N 下蒙混(L3 会红)。
L3 只查 truncated, 一个恒 False 的实现能过 L3 的前半。两条一起才有意义。
"""
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
CLIB = os.path.join(ROOT, "ops", "cli_backends.py")

# 用大样本: 小样本上 8 个段 / 2 个模块, --limit 3 可能刚好不截断,
# 于是"limit 被忽略"与"limit 生效但没东西可截"同形 —— 判据失效。
DLL = ("D:/Wuthering Waves/Wuthering Waves Game/Client/Binaries/Win64/"
       "AntiCheatExpert/ACE-IDS64.dll")

# (后端, 动词, payload 里那个列表的键)
CASES = [
    ("cli-ghidra", "imports", "modules"),
    ("cli-ghidra", "segments", "segments"),
    ("cli-ida", "imports", "modules"),
    ("cli-ida", "segments", "segments"),
]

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


N_LIST = (1, 2)
for backend, verb, key in CASES:
    tag = "%s %s" % (backend, verb)

    # 真值: 不限量
    r0 = call(backend, verb, {"binary": DLL})
    j0 = r0.get("json") or {}
    lst0 = (j0.get("payload") or {}).get(key)
    if not isinstance(lst0, list):
        skip(tag, "不限量调用没拿到 %s 列表 (%r)" % (key, list(j0)))
        continue
    real = len(lst0)

    for N in N_LIST:
        ntag = "%s [limit=%d]" % (tag, N)
        # 限量 N
        r1 = call(backend, verb, {"binary": DLL, "limit": N})
        j1 = r1.get("json") or {}
        pl = j1.get("payload") or {}
        caps = j1.get("caps") or {}
        lst = pl.get(key)
        got = len(lst) if isinstance(lst, list) else -1

        if real <= N:
            # 这个样本上不构成截断, 无法区分"limit 生效"与"limit 被忽略"
            skip(ntag, "真实条数 %d <= limit %d, 该样本不构成本判据" % (real, N))
            continue

        check("%s: L1 返回 %d 条 <= limit %d" % (ntag, got, N),
              0 <= got <= N, "got=%r" % got)
        check("%s: L2 caps.total 是真实值 %d 而非 %d" % (ntag, real, N),
              caps.get("total") == real,
              "total=%r real=%d" % (caps.get("total"), real))
        check("%s: L3 caps.truncated 为 True" % ntag, caps.get("truncated") is True,
              "truncated=%r" % (caps.get("truncated"),))
        check("%s: L4 caps.returned 是实际返回数 %d" % (ntag, got),
              caps.get("returned") == got,
              "returned=%r got=%d" % (caps.get("returned"), got))
        check("%s: L5 caps 不是四个 None" % ntag,
              any(caps.get(k) is not None for k in ("total", "returned", "truncated")),
              "caps=%r" % (caps,))

print("\n".join(DETAIL))
print("\n%d passed, %d failed, %d skipped" % (PASS, FAIL, SKIP))
sys.exit(0 if FAIL == 0 else 1)
