# -*- coding: utf-8 -*-
"""gate: 信封里的耗时必须可对账。

要抓的缺陷形态（2026-12-06 floss_ids 现场）：
    timing.elapsed_s = 794.33
    limitations      = ['floss: exit=-1 duration=600.4s timed_out=True']
两个数差 194 秒，而 limitations 里**没有任何一条**为那 194 秒作证。
读者只能得出「计时器有 bug」这个错误结论；真相是中间有一次
0xC0000005 崩溃重试没被记录。

判据不是「limitations 里有没有 duration」，而是：
**逐次记录之和 ≈ elapsed_s**，且次数与真实尝试次数一致。
"""
import importlib.util
import os
import re
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OPS = os.path.join(REPO, "ops")
sys.path.insert(0, OPS)
sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

PY = sys.executable
RESULTS = []


def check(name, ok, detail):
    RESULTS.append((name, ok, detail))
    print("[%s] %-52s %s" % ("PASS" if ok else "FAIL", name, detail))
    return ok


def load_triage():
    spec = importlib.util.spec_from_file_location(
        "tb_under_test", os.path.join(OPS, "triage-batch.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def child_script(tmp, plan):
    """按 plan 逐次行为：('crash', 秒) 或 ('hang',) 或 ('ok', 秒)。"""
    counter = os.path.join(tmp, "n.txt")
    path = os.path.join(tmp, "child.py")
    body = '''
import os, sys, time
plan = %r
c = r"%s"
n = int(open(c).read()) if os.path.exists(c) else 0
open(c, "w").write(str(n + 1))
step = plan[n] if n < len(plan) else plan[-1]
kind = step[0]
if kind == "crash":
    # 必须走 ExitProcess 才能产生**真的** 0xC0000005：实测 (Python 3.10/Windows)
    #   sys.exit(0xC0000005)      -> returncode 4294967295 = 0xFFFFFFFF  ← 不在 _CRASH_CODES
    #   os._exit(0xC0000005)      -> returncode 1                        ← 被截断
    #   ExitProcess(0xC0000005)   -> returncode 3221225477 = 0xC0000005  ← 正确
    # 用 sys.exit 会让 run_with_retry 的崩溃判定永不命中，于是 B/C/D 三条
    # 一起红（2026-12-12 实测），而真正要测的「逐次记账」根本没被执行到。
    time.sleep(step[1])
    import ctypes
    ctypes.windll.kernel32.ExitProcess(0xC0000005)
if kind == "hang":
    time.sleep(300)
time.sleep(step[1] if len(step) > 1 else 0)
''' % (plan, counter)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    return path


DUR_RX = re.compile(r"duration=([0-9.]+)s")
TOTAL_RX = re.compile(r"合计 ([0-9.]+)s")


def main():
    tb = load_triage()

    # ── A: 单次运行 —— 一条记录，无「合计」行 ─────────────────────
    tmp = tempfile.mkdtemp(prefix="gate-nr-a-")
    script = child_script(tmp, [("ok", 1.0)])
    ev = tb.Evidence(provider="probe", provider_version="x", operation="probe",
                     subject="a", authority="artifact")
    run = tb.run_backend([PY, script], timeout=30)
    ev.note_run(run, label="probe")
    lim = ev.envelope({"mode": "probe"}).get("limitations") or []
    runs_lines = [l for l in lim if l.startswith("probe:")]
    no_total = not any("合计" in l for l in lim)
    check("A 单次运行只有一条记录、不出现合计行",
          len(runs_lines) == 1 and no_total,
          "记录=%d 无合计=%s -> %s" % (len(runs_lines), no_total, runs_lines))

    # ── B: 崩溃后重试成功 —— 两次都要出现，且合计对得上 ────────────
    tmp = tempfile.mkdtemp(prefix="gate-nr-b-")
    script = child_script(tmp, [("crash", 2.0), ("ok", 1.0)])
    ev = tb.Evidence(provider="probe", provider_version="x", operation="probe",
                     subject="b", authority="artifact")
    run, attempts, all_runs = tb.run_with_retry([PY, script], timeout=30, retries=3)
    ev.note_run(run, label="probe", runs=all_runs)
    env = ev.envelope({"mode": "probe"})
    lim = env.get("limitations") or []
    n_attempts_logged = len([l for l in lim if re.search(r"第\d+次", l)])
    total = TOTAL_RX.search("\n".join(lim))
    parts = [float(x) for l in lim if "第" in l and "次" in l
             for x in DUR_RX.findall(l)]
    ok_b = (len(attempts) == 2 and n_attempts_logged == 2
            and total is not None
            and abs(float(total.group(1)) - sum(parts)) <= 1.0)
    check("B 崩溃重试：两次都记账且合计 == 各次之和",
          ok_b,
          "attempts=%s 记录=%d 合计行=%s 各次之和=%.1f"
          % (attempts, n_attempts_logged,
             total.group(1) + "s" if total else None, sum(parts)))

    # ── C: 核心判据 —— elapsed_s 必须能被逐次记录解释 ─────────────
    tmp = tempfile.mkdtemp(prefix="gate-nr-c-")
    script = child_script(tmp, [("crash", 4.0), ("hang",)])
    ev = tb.Evidence(provider="probe", provider_version="x", operation="probe",
                     subject="c", authority="artifact")
    t_ev = time.time()
    run, attempts, all_runs = tb.run_with_retry([PY, script], timeout=8, retries=3)
    ev.note_run(run, label="probe", runs=all_runs)
    env = ev.envelope({"mode": "probe"})
    elapsed = env["timing"]["elapsed_s"]
    wall = time.time() - t_ev
    lim = env.get("limitations") or []
    parts = [float(x) for l in lim if re.search(r"第\d+次", l)
             for x in DUR_RX.findall(l)]
    explained = sum(parts)
    # 逐次记录之和必须覆盖墙钟的绝大部分（>90%）—— 没被记录的时间
    # 正是这个 gate 要抓的东西
    covered = explained / elapsed if elapsed else 0
    ok_c = (len(attempts) == 2 and covered >= 0.90
            and abs(elapsed - wall) <= 3.0)
    check("C elapsed_s 被逐次记录解释（覆盖率 >=90%）",
          ok_c,
          "elapsed=%.1fs 各次之和=%.1fs 覆盖率=%.1f%% 差=%.1fs"
          % (elapsed, explained, covered * 100, abs(elapsed - wall)))

    # ── D: 阴性对照 —— 只传最后一次 run 时，必须解释不了 ────────────
    #
    # 如果这条也「覆盖率 >=90%」，说明 C 段的判据根本没在测东西。
    tmp = tempfile.mkdtemp(prefix="gate-nr-d-")
    script = child_script(tmp, [("crash", 4.0), ("hang",)])
    ev2 = tb.Evidence(provider="probe", provider_version="x", operation="probe",
                      subject="d", authority="artifact")
    run2, attempts2, all_runs2 = tb.run_with_retry([PY, script], timeout=8, retries=3)
    ev2.note_run(run2, label="probe")          # 故意不传 runs
    env2 = ev2.envelope({"mode": "probe"})
    lim2 = env2.get("limitations") or []
    parts2 = [float(x) for l in lim2 for x in DUR_RX.findall(l)]
    covered2 = sum(parts2) / env2["timing"]["elapsed_s"]
    check("D 阴性对照：只记最后一次时覆盖率必须 <90%",
          covered2 < 0.90,
          "elapsed=%.1fs 唯一记录=%.1fs 覆盖率=%.1f%%"
          % (env2["timing"]["elapsed_s"], sum(parts2), covered2 * 100))

    fails = [r for r in RESULTS if not r[1]]
    print("-" * 78)
    print("pass=%d fail=%d (总 %d)" % (len(RESULTS) - len(fails), len(fails),
                                       len(RESULTS)))
    for name, ok, detail in fails:
        print("  FAIL %s -> %s" % (name, detail))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
