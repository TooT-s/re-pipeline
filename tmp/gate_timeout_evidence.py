"""gate: 超时不能等于"什么都没发生"。

旧实现 `except subprocess.TimeoutExpired: return {...,"error":"exceeded"}` 把
subprocess.run **已经捕获**的部分 stdout/stderr 全丢了。实测 66.8 MB 的
ACE-Base64.dll 跑 cli-bn info 超时 300s 后, 调用方只看到
    {"stage":"timeout","stderr_tail":""}
无从判断卡在哪一步, 也看不出子进程吐了多少东西。

判据:
  T1 超时的 stage 是 timeout (别把超时误报成崩溃/成功)
  T2 超时结果带 partial=True (标明这是部分证据)
  T3 超时结果带 partial_stdout_bytes / partial_stderr_bytes (即使为 0)
  T4 超时的 verdict 不得为 "pass" (部分输出不能冒充成功);
     但 verdict 键必须**存在** —— 调用方按 verdict 门控是既有契约
     (见 ops/cli_backends.py:876-895 的 _fail docstring)。
     原始措辞「不能有 verdict」是错的: 那正是已被修掉的 KeyError 缺陷。
  T5 超时前的部分 stdout 被带出来 (含已有 JSON 信封)
  T5b 超时前的部分 stderr 被带出来
  T6 正常完成的调用不受影响 (不该出现 partial 字段)

T5 用真子进程而不是 mock —— mock 会连"subprocess.run 到底保留不保留输出"
这个前提一起 mock 掉, 而那正是本 gate 要验的东西。
"""
import json
import os
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable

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


# ---- 造一个真驱动: 先吐信封再挂住 ----
DRIVER = r'''
import json, sys, time

ev = {"verdict": "pass", "evidence_id": "ev-partial", "partial_marker": 1,
      "caps": {"returned": 1, "total": 1, "truncated": False},
      "assertions": [{"claim": "子进程已经吐出了完整信封", "verdict": "pass"}],
      "payload": {"mode": "probe"}}
print(json.dumps(ev), flush=True)
sys.stderr.write("diagnostic-before-hang\n")
sys.stderr.flush()
time.sleep(120)
'''
drv_path = os.path.join(ROOT, "tmp", "_hang_driver.py")
with open(drv_path, "w", encoding="utf-8") as fh:
    fh.write(DRIVER)

sys.path.insert(0, os.path.join(ROOT, "ops"))
import cli_backends as clib  # noqa: E402

clib.CLI_BACKENDS["_probe_hang"] = {
    "kind": "cli",
    "driver": os.path.relpath(drv_path, os.path.join(ROOT, "ops")),
    "timeout": 4,
    "verbs": {"": {"needs_binary": False}},
}
clib.BACKEND_FLAGS["_probe_hang"] = ("--envelope",)

try:
    r = clib.cli_call("_probe_hang", "", {}, timeout=4)
finally:
    clib.CLI_BACKENDS.pop("_probe_hang", None)
    clib.BACKEND_FLAGS.pop("_probe_hang", None)

check("T1 超时的 stage 是 timeout", r.get("stage") == "timeout",
      "stage=%r error=%r" % (r.get("stage"), r.get("error")))
check("T2 超时结果带 partial=True", r.get("partial") is True,
      "partial=%r keys=%s" % (r.get("partial"), ",".join(sorted(r))))
check("T3 超时结果带 partial_stdout_bytes / partial_stderr_bytes",
      "partial_stdout_bytes" in r and "partial_stderr_bytes" in r,
      "keys=%s" % ",".join(sorted(r)))
# T4 的原始措辞是「超时结果不能有 verdict」。这条判据**本身是错的**，
# 2026-12-13 修正。理由写在 ops/cli_backends.py:889-895 的 `_fail` docstring 里：
# 「verdict 必须是**每一条**返回路径都有的键 —— 契约是『调用方可按 verdict
#   门控』。原先 4 条提前返回（usage / timeout / spawn×2）全都没有 verdict 键…
#   于是调用方在异常路径上 `if r["verdict"] == "fail"` 直接 KeyError，
#   或者 `if r.get("verdict")` 恒假、把超时当成『没超时』。」
# 所以「超时结果没有 verdict」不是正确行为，而是已经被修掉的缺陷。
#
# T4 真正要防的是**部分输出冒充完整结论**。能表达这件事的判据只有一条：
# 超时的 verdict 不得是 "pass"。允许 "fail"（聚合层没走完 = 失败）与
# "unknown"（不确定），因为需要区分时看 `stage`，不看 verdict。
check("T4 超时的 verdict 不得为 pass（部分输出不能冒充成功）",
      r.get("verdict") != "pass",
      "verdict=%r stage=%r" % (r.get("verdict"), r.get("stage")))
# T4b 契约的另一半：verdict 键必须**存在**（否则调用方按 verdict 门控会崩）。
check("T4b 超时结果必须带 verdict 键（调用方可按 verdict 门控）",
      "verdict" in r, "keys=%s" % ",".join(sorted(r)))

pj = r.get("partial_json")
check("T5 超时前的部分 stdout 被带出来",
      isinstance(pj, dict) and pj.get("partial_marker") == 1,
      "partial_json=%r tail=%r"
      % (pj, (r.get("partial_stdout_tail") or "")[:100]))
check("T5b 超时前的 stderr 被带出来",
      "diagnostic-before-hang" in (r.get("stderr_tail") or ""),
      "stderr_tail=%r" % (r.get("stderr_tail") or "",))

# ---- T6: 正常调用不该带 partial ----
SO = os.path.join(ROOT, "corpus", "native", "arm64-v8a",
                  "com.github.gschwind.fiddle_assistant__libnative-lib.so")
if os.path.isfile(SO):
    okr = clib.cli_call("cli-kuna", "info", {"binary": SO}, timeout=300)
    check("T6 成功调用不带 partial 字段", "partial" not in okr,
          "keys=%s" % ",".join(sorted(okr)))
    check("T6b 成功调用仍然 ok", okr.get("ok") is True,
          "ok=%r" % (okr.get("ok"),))
else:
    DETAIL.append("  SKIP  T6 缺样本 %s" % SO)

print("\n".join(DETAIL))
print("\n%d/%d passed, %d failed" % (PASS, PASS + FAIL, FAIL))
sys.exit(0 if FAIL == 0 else 1)
