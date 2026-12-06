"""gate: bn mlil 的 block_count 必须是不随 --limit 缩水的真值。

HARD-BUG(2026-12-06 实测, 修前):
  sub_41b2f4 真有 358 个 MLIL 基本块
  mlil --limit 1  ->  payload.block_count = 1, caps.total = 1,
                      caps.truncated = None, verdict = pass
消费者读到「这个函数只有 1 个基本块」—— 确定但错误的陈述, 而且没有任何
地方提示截断。这比 unknown 更坏: unknown 会让人去查, 假话不会。

判据(每个都对着一个独立的失效模式):
  M1 不限量时 block_count 是真实块数(以 len(blocks) 交叉验证)
  M2 --limit 1 时 block_count **不变**
  M3 caps.total == 真实块数(不是 1)
  M4 caps.returned == 实际返回块数
  M5 caps.truncated is True
  M6 payload.truncated is True
  M7 不限量时 caps.truncated is False 且 total == returned
  M8 每块的 insn_count 是真值(不因 limit 变), returned_insns <= insn_count
  M9 insn_count 总数不随 limit 变

夹具按 size 降序取最大的函数 —— 按地址升序拿到的前 60 个全是导入桩,
block_count 恒 0, 那会让整个 gate 静默 skip(第一版探针就是这么失败的)。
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


def call(verb, args, timeout=2400):
    p = subprocess.run([PY, CLIB, "call", "cli-bn", verb, json.dumps(args)],
                       capture_output=True, timeout=timeout, cwd=ROOT,
                       stdin=subprocess.DEVNULL)
    raw = (p.stdout or b"").decode("utf-8", "backslashreplace")
    i = raw.find("{")
    return json.loads(raw[i:]) if i >= 0 else {"_raw": raw[:300]}


def pl(d):
    return ((d.get("json") or {}).get("payload")) or {}


def cp(d):
    return ((d.get("json") or {}).get("caps")) or {}


d = call("funcs", {"binary": SO})
fns = [f for f in (pl(d).get("functions") or []) if f.get("ea")]
fns.sort(key=lambda f: (f.get("size") or 0), reverse=True)
if not fns:
    print("!! 拿不到函数表")
    sys.exit(3)

ea = "0x%x" % fns[0]["ea"]
nm = fns[0].get("name")
full = call("mlil", {"binary": SO, "target": ea})
p_full = pl(full)
if p_full.get("error"):
    print("!! 最大的函数 %s 取 MLIL 失败: %r" % (nm, p_full.get("error")))
    sys.exit(3)

real_blocks = p_full.get("block_count")
real_insns = p_full.get("insn_count")
if not real_blocks or real_blocks < 2:
    skip("mlil", "最大函数 %s 只有 %r 个块, 无法测截断" % (nm, real_blocks))
    print("\n".join(DETAIL))
    sys.exit(0)

lim = call("mlil", {"binary": SO, "target": ea, "limit": 1})
p_lim, c_lim = pl(lim), cp(lim)

# M1: 不限量时是真值
check("M1 不限量 block_count == len(blocks)",
      real_blocks == len(p_full.get("blocks") or []),
      "block_count=%r len=%d" % (real_blocks, len(p_full.get("blocks") or [])))

# M2: limit 不改真值 —— 这是本 gate 的核心
check("M2 --limit 1 时 block_count 仍是 %d" % real_blocks,
      p_lim.get("block_count") == real_blocks,
      "block_count=%r (真实 %d)" % (p_lim.get("block_count"), real_blocks))

# M3-M6: caps 四字段
check("M3 caps.total == %d" % real_blocks,
      c_lim.get("total") == real_blocks, "total=%r" % (c_lim.get("total"),))
got = len(p_lim.get("blocks") or [])
check("M4 caps.returned == %d" % got, c_lim.get("returned") == got,
      "returned=%r got=%d" % (c_lim.get("returned"), got))
check("M5 caps.truncated is True", c_lim.get("truncated") is True,
      "truncated=%r" % (c_lim.get("truncated"),))
check("M6 payload.truncated is True", p_lim.get("truncated") is True,
      "truncated=%r" % (p_lim.get("truncated"),))

# M7: 阴性侧 —— 不限量时不该声称截断
c_full = cp(full)
check("M7 不限量 caps.truncated is False",
      c_full.get("truncated") is False, "caps=%r" % (c_full,))
check("M7b 不限量 caps.total == caps.returned",
      c_full.get("total") == c_full.get("returned"),
      "caps=%r" % (c_full,))

# M8: 块内 insn_count 也是真值
b_lim = (p_lim.get("blocks") or [{}])[0]
if b_lim:
    check("M8 首块 insn_count 不随 limit 缩水(%r)" % b_lim.get("insn_count"),
          (b_lim.get("insn_count") or 0) > (b_lim.get("returned_insns") or 0)
          or (b_lim.get("insn_count") == b_lim.get("returned_insns")),
          "insn_count=%r returned_insns=%r"
          % (b_lim.get("insn_count"), b_lim.get("returned_insns")))

# M9: 指令总数不变
# 旧实现整个没有 insn_count 字段 —— 那种情况下 M9 必须判 FAIL 而不是让
# %d 格式化抛 TypeError。判据崩溃和判据失败是两件事: 崩溃看起来像"gate 坏
# 了", 失败才是"代码坏了"。
check("M9 insn_count 总数在 limit 下不变(%r)" % (real_insns,),
      real_insns is not None and p_lim.get("insn_count") == real_insns,
      "limit=%r full=%r" % (p_lim.get("insn_count"), real_insns))

print("夹具: %s (%s)  真实 %r 块 / %r 指令" % (nm, ea, real_blocks, real_insns))
print("\n".join(DETAIL))
print("\n%d passed, %d failed, %d skipped" % (PASS, FAIL, SKIP))
sys.exit(0 if FAIL == 0 else 1)
