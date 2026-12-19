#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gate: 「证据文本截断后当判据」扫描器的判据有效性。

⚠ 这个 gate 的第一版是**假的**，记录在此（2026-12-08）
-------------------------------------------------------
它用 `tmp/probe_taplmatch_positive.py` —— 我手写的复刻 —— 做阳性对照，
PASS 5 FAIL 0。换成 git 历史里的**真代码**一测，扫描器连一个都抓不到：

    git show 67a5744^:ops/triage-batch.py > tmp/_real_buggy_triage.py
    python tmp/scan_taplmatch.py tmp/_real_buggy_triage.py
    → 未发现「证据文本截断后当判据」的写法

那条命令当时是真的跑过的，输出也是真的。所以「PASS 5」不代表判据有效，
只代表「扫描器认同我写的那个复刻」。**一个抓不到已知缺陷的尺子，
它的 clean 与尺子坏了在证据上完全等价。**

本版把 P1 换成真代码三向对照：
  P1  修前真代码 → 必须报出 427 CROSS
  P5  修复后真代码 → 必须干净
  P5b 修复前后其余三处 tail（同为截断、但只进 payload）→ 必须不报
这三条一起成立，才说明能区分「判据用了截断文本」与「只是展示了截断文本」。

用法: python tmp/gate_taplmatch.py
"""
import io
import os
import subprocess
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN = os.path.join(ROOT, "tmp", "scan_taplmatch.py")
PY = sys.executable

PASS = FAIL = 0
LINES = []


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        LINES.append("  [PASS] %-58s %s" % (name, detail))
    else:
        FAIL += 1
        LINES.append("  [FAIL] %-58s %s" % (name, detail))


def run_scan(target):
    r = subprocess.run([PY, SCAN, target], capture_output=True,
                       text=True, encoding="utf-8", errors="replace")
    return r.stdout


def make_fixtures():
    """从 git 历史取真代码，不凭记忆重写。"""
    pre = os.path.join(ROOT, "tmp", "_real_buggy_triage.py")
    if not os.path.exists(pre):
        with open(pre, "w", encoding="utf-8", newline="\n") as f:
            f.write(subprocess.run(
                ["git", "show", "67a5744^:ops/triage-batch.py"],
                cwd=ROOT, capture_output=True, text=True,
                encoding="utf-8", errors="replace").stdout)
    return pre


def main():
    print("=" * 84)
    print("gate: 证据截断当判据 —— 扫描器判据有效性（阳性对照取自 git 真代码）")
    print("=" * 84)

    pre = make_fixtures()
    pre_out = run_scan(pre)
    post_out = run_scan(os.path.join(ROOT, "ops", "triage-batch.py"))

    print("\n=== P1. 阳性对照：修前的真代码必须被抓到 ===")
    hit427 = "427" in pre_out and "CROSS" in pre_out
    check("P1a 修前真代码报出 427 CROSS", hit427,
          "截断 %s 字节的 tail 传进 capa_failure_reason" %
          ("800" if "-800" in pre_out else "?"))
    check("P1b 报的是跨过程形态而非局部形态", "CROSS" in pre_out and
          "capa_failure_reason" in pre_out, "缺陷在 30 行外的调用方")
    n_pre = pre_out.count("\n  ") if "\n  " in pre_out else 0
    check("P1c 只有 1 处（不把展示用 tail 也报出来）",
          "共 1 处" in pre_out, "同文件另 3 处 tail 只进 payload")

    print("\n=== P5. 阴性对照：修复后的真代码必须干净 ===")
    check("P5 修复后 ops/triage-batch.py 无命中",
          "未发现" in post_out,
          "修复点是 capa_failure_reason(rc, full) 改用全量 stderr")
    full_used = "capa_failure_reason(run.exit_code, full)" in io.open(
        os.path.join(ROOT, "ops", "triage-batch.py"), encoding="utf-8").read()
    check("P5b 修复确实换了判据输入量", full_used,
          "same-call-site 只有实参变了 → 扫描器必须能分辨")

    print("\n=== P2. 展示型截断不得报出 ===")
    src = (
        'import re\n'
        'def f(stderr, rc):\n'
        '    tail = (stderr or "")[-800:]\n'
        '    payload = {"stderr_tail": tail}\n'
        '    ev = record("x", tail[:200] or "empty")\n'
        '    return payload\n'
    )
    tmp = os.path.join(ROOT, "tmp", "_p2_show_only.py")
    io.open(tmp, "w", encoding="utf-8", newline="\n").write(src)
    out = run_scan(tmp)
    check("P2 只进 payload/observed 的截断不报", "未发现" in out,
          "tail 只出现在 dict 与 record 的 observed 里")

    print("\n=== P3. 全库 ===")
    # 按文件归属统计，不能写成「命中里有一处在 _abandoned 就算过」——
    # 那正是我批评过的「条件太松、掩盖其余命中」。
    ops_out = run_scan(os.path.join(ROOT, "ops"))
    per_file, cur = {}, None
    for ln in ops_out.splitlines():
        st = ln.strip()
        if st and not st.startswith(("[", "共", "未发现")) \
                and ("DECIDE" not in ln and "CROSS" not in ln):
            cur = st
            per_file.setdefault(cur, 0)
        elif "DECIDE" in ln or "CROSS" in ln:
            per_file[cur] = per_file.get(cur, 0) + 1
    # 排除判据是「**不产生判定**」，不是「在 _abandoned/ 里」（triage-hard 2026-12-08 指出）。
    # 一旦 _abandoned/ 里出现 def reason(rc, tail) 那种产出 verdict 的字，
    # 它与活跃代码的缺陷等价，只是没人调用 —— 路径豁免会把它静默放过。
    VERDICT_TOKENS = ("assert_", "verdict", "ev.record", "assert_unknown",
                      "assert_not_applicable", "assert_count", "assert_note")
    live = {}
    for f, n in per_file.items():
        if not n:
            continue
        try:
            body = io.open(f, encoding="utf-8", errors="replace").read()
        except OSError:
            live[f] = n
            continue
        produces_verdict = any(t in body for t in VERDICT_TOKENS)
        if produces_verdict:
            live[f] = n
    abandoned_only = {f: n for f, n in per_file.items()
                      if n and f not in live and "_abandoned" in f.replace("\\", "/")}
    check("P3 ops/ 无证据截断当判据（排除不产生判定的文件）",
          len(live) == 0,
          "产生判定且命中的文件 %d 个：%s；另 %d 个不产生判定（%s）" % (
              len(live), sorted(os.path.basename(x) for x in live)[:3],
              len(abandoned_only),
              sorted(os.path.basename(x) for x in abandoned_only)[:3]))

    print("\n=== P6. _abandoned 豁免的边界：加了判定就必须变红 ===")
    # R132: unique per process — a fixed filename lets a concurrent scan/cleanup steal it.
    import uuid as _uuid
    _tag = _uuid.uuid4().hex[:8]
    mut = os.path.join(ROOT, "ops", "_abandoned", "_mutant_verdict_%s.py" % _tag)
    io.open(mut, "w", encoding="utf-8", newline="\n").write(
        "def reason_of(rc, tail):\n"
        "    low = (tail or '').lower()\n"
        "    if 'invalid rule set' in low:\n"
        "        return 'rules'\n"
        "    return ''\n"
        "\n"
        "def run(proc, ev):\n"
        "    tail = (proc.stderr or '')[-800:]\n"
        "    r = reason_of(proc.exit_code, tail)\n"
        "    ev.assert_note('reason', r or 'none')\n"
        "    return r\n")
    try:
        out6 = run_scan(os.path.join(ROOT, "ops"))
        per6, cur6 = {}, None
        for ln in out6.splitlines():
            st = ln.strip()
            if st and not st.startswith(("[", "共", "未发现")) \
                    and ("DECIDE" not in ln and "CROSS" not in ln):
                cur6 = st
                per6.setdefault(cur6, 0)
            elif "DECIDE" in ln or "CROSS" in ln:
                per6[cur6] = per6.get(cur6, 0) + 1
        hit_mut = any(("_mutant_verdict_%s" % _tag) in f and n for f, n in per6.items())
        check("P6 _abandoned 里带断言的缺陷仍被报出", hit_mut,
              "路径豁免换成「不产生判定」后，这个变体不再被放过")
    finally:
        if os.path.exists(mut):
            os.remove(mut)

    print("\n=== P4. 判据输入量 ===")
    txt = io.open(os.path.join(ROOT, "ops", "triage-batch.py"),
                  encoding="utf-8").read()
    check("P4a 有 full = run.stderr（读全文）",
          "full = " in txt and "run.stderr" in txt, "根因常在首行")
    check("P4b tail 与 full 分开：full 判根因、tail 进 payload",
          "payload[\"stderr_tail\"] = tail" in txt, "两个量职责不同")

    print("\n" + "=" * 84)
    for ln in LINES:
        print(ln)
    print("=" * 84)
    print("PASS %d   FAIL %d" % (PASS, FAIL))
    print("=" * 84)
    for f in (tmp, os.path.join(ROOT, "tmp", "_p2_show_only.py")):
        if os.path.exists(f):
            os.remove(f)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
