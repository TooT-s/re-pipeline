# -*- coding: utf-8 -*-
"""变异自检：证明 gate_note_run 的四段判据真的会红。

M1  退回「只记最后一次」        -> C 必须 fail（覆盖率掉到 ~65%）
M2  合计行不写（少了那行）      -> B 必须 fail（合计行=None）
M3  合计写成各次之和 * 2        -> B 必须 fail（合计 != 各次之和）
M4  对照：只改注释              -> 全绿
"""
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OPS = os.path.join(REPO, "ops")
GATE = os.path.join(REPO, "tmp", "gate_note_run.py")
sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

MUTATIONS = [
    ("M1 退回只记最后一次", [
        ('        if len(seq) > 1:', '        if False:'),
    ]),
    ("M2 不写合计行", [
        ('            self.limit("%s 共 %d 次尝试，合计 %.1fs（重试的原因是崩溃码）"\n'
         '                       % (label, len(seq), total))',
         '            pass  # MUTATED: 不写合计'),
    ]),
    ("M3 合计写成两倍", [
        ('                       % (label, len(seq), total))',
         '                       % (label, len(seq), total * 2))'),
    ]),
    ("M4 对照：只改注释", [
        ('        `runs` 是**本次操作做过的全部尝试**',
         '        `runs` 是**本次操作做过的全部尝试**(mutated-comment)'),
    ]),
]


def mutate(src, edits, label):
    out = src
    for old, new in edits:
        n = out.count(old)
        if n != 1:
            print("    锚点命中 %d 次（要求恰好 1 次）：%r" % (n, old[:60]))
            return None
        out = out.replace(old, new)
    return out


def main():
    with open(os.path.join(OPS, "recli.py"), encoding="utf-8") as fh:
        orig = fh.read()

    results = []
    for label, edits in MUTATIONS:
        print("\n=== %s ===" % label)
        mutated = mutate(orig, edits, label)
        if mutated is None:
            results.append((label, "SKIP", "锚点漂了"))
            continue

        work = tempfile.mkdtemp(prefix="selfcheck-nr-")
        try:
            os.makedirs(os.path.join(work, "ops"))
            os.makedirs(os.path.join(work, "tmp"))
            for name in os.listdir(OPS):
                src = os.path.join(OPS, name)
                if os.path.isfile(src):
                    shutil.copy2(src, os.path.join(work, "ops", name))
            with open(os.path.join(work, "ops", "recli.py"), "w",
                      encoding="utf-8", newline="\n") as fh:
                fh.write(mutated)
            shutil.copy2(GATE, os.path.join(work, "tmp", "gate_note_run.py"))

            env = dict(os.environ, PYTHONIOENCODING="utf-8")
            proc = subprocess.run(
                [sys.executable, os.path.join(work, "tmp", "gate_note_run.py")],
                capture_output=True, text=True, encoding="utf-8",
                errors="backslashreplace", timeout=300, env=env)
            text = (proc.stdout or "") + (proc.stderr or "")
            want_fail = not label.startswith("M4")
            ok = (proc.returncode != 0) if want_fail else (proc.returncode == 0)
            results.append((label, "pass" if ok else "fail",
                            "rc=%d（期望 %s）" % (proc.returncode,
                                                 "非 0" if want_fail else "0")))
            print("    %s rc=%d" % ("[符合预期]" if ok else "[不符合预期]",
                                    proc.returncode))
            for ln in text.splitlines():
                if ln.startswith("[FAIL]") or ln.startswith("pass="):
                    print("      " + ln)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    print("\n" + "-" * 78)
    bad = [r for r in results if r[1] != "pass"]
    for label, verdict, detail in results:
        print("  %-28s %-5s %s" % (label, verdict, detail))
    print("-" * 78)
    if bad:
        print("自检失败：%d 项" % len(bad))
        return 1
    print("自检通过：四段判据都能抓到对应的回退")
    return 0


if __name__ == "__main__":
    sys.exit(main())
