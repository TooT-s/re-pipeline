#!/usr/bin/env python3
"""gate 自检：确认 gate_yara_rules.py 能抓到"规则集编不过却被当成没命中"。

变异打在 `ops/triage-batch.py` 的 cmd_yara：
  M1 退回旧判据：不看 stderr 的 error，只按 rc 判。
     期望 A 段 FAIL（整库仍报 hit_count=0 而不是 unknown）。
  M2 只数 missing_includes、漏掉普通 error。
     期望 A 段 FAIL（rule_errors 恒 0，判据不完整）。
  M3 对照（不改）→ 全绿。

M3 必须存在：否则"M1/M2 都红"可能只是环境坏了。
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER = os.path.join(ROOT, "ops", "triage-batch.py")
GATE = os.path.join(HERE, "gate_yara_rules.py")
PY = sys.executable or "python"

M1_FROM = '''    if n_err or n_missing_inc:
'''
M1_TO = '''    if False:  # M1: 退回旧判据，不看 stderr 的 error
'''

M2_FROM = '''    n_err = len(re.findall(r"^error:", err_text, re.M))
'''
M2_TO = '''    n_err = 0  # M2: 只数 missing_includes，漏掉普通 error
'''


def run_gate(root):
    gate = os.path.join(root, "tmp", "gate_yara_rules.py")
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    r = subprocess.run([PY, gate], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env=env,
                       timeout=3600)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def build_tree():
    base = os.path.join(ROOT, "tmp", "_mut_yara")
    if os.path.isdir(base):
        shutil.rmtree(base, ignore_errors=True)
    ops_dst = os.path.join(base, "ops")
    os.makedirs(ops_dst, exist_ok=True)
    os.makedirs(os.path.join(base, "tmp"), exist_ok=True)
    for fn in os.listdir(os.path.join(ROOT, "ops")):
        if fn.endswith(".py"):
            shutil.copy2(os.path.join(ROOT, "ops", fn),
                         os.path.join(ops_dst, fn))
    corpus_src = os.path.join(ROOT, "corpus")
    corpus_dst = os.path.join(base, "corpus")
    r = subprocess.run(["cmd", "/c", "mklink", "/J", corpus_dst, corpus_src],
                       capture_output=True, text=True)
    if r.returncode != 0:
        return None, "junction 失败"
    return base, None


def main():
    src = open(DRIVER, encoding="utf-8").read()
    for tag, frag in (("M1", M1_FROM), ("M2", M2_FROM)):
        if frag not in src:
            print("FAIL  找不到 %s 的变异锚点；自检需跟着驱动改" % tag)
            return 1

    base, err = build_tree()
    if err:
        print("SKIP  %s" % err)
        return 0

    results = {}
    drv = os.path.join(base, "ops", "triage-batch.py")
    try:
        shutil.copy2(DRIVER, drv)
        shutil.copy2(GATE, os.path.join(base, "tmp", "gate_yara_rules.py"))
        results["M3 未改动（对照）"] = run_gate(base)

        open(drv, "w", encoding="utf-8").write(src.replace(M1_FROM, M1_TO, 1))
        results["M1 不看 stderr 的 error"] = run_gate(base)

        open(drv, "w", encoding="utf-8").write(src.replace(M2_FROM, M2_TO, 1))
        results["M2 只数 missing_includes"] = run_gate(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)

    print("gate 自检（yara）\n" + "=" * 60)
    bad = 0
    for name, (rc, out) in results.items():
        caught = rc != 0
        if name.startswith("M3"):
            good, label = (not caught), "绿（应 PASS）"
        else:
            good, label = caught, "被抓到（应 FAIL）"
        if not good:
            bad += 1
        print("\n[%s] rc=%d  期望：%s  ->  %s"
              % (name, rc, label, "OK" if good else "**不符**"))
        for ln in [l.strip() for l in out.splitlines()
                   if l.strip().startswith("FAIL")][:4]:
            print("      " + ln)

    print("\n" + "=" * 60)
    if bad:
        print("FAIL  %d 个变异未被正确处理" % bad)
        return 1
    print("PASS  三个变异全部符合预期")
    return 0


if __name__ == "__main__":
    sys.exit(main())
