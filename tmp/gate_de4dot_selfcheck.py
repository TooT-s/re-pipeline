#!/usr/bin/env python3
"""gate 自检：确认 gate_de4dot_argv.py 能抓到"参数顺序写错"这个 bug。

变异打在 `ops/triage-batch.py` 的 cmd_de4dot：
  M1 退回旧形态 `-o <dir> <sample>`。
     期望：被 usage_shown 与交叉验证同时抓到。
  M2 「双重失效」：同时退回旧形态 + usage_shown 恒 False。
     这是最危险的组合 —— 参数被拒（rc=2）却既不识别 usage，
     又被当成"非 .NET 程序集"。只有交叉验证能抓住它
     （比较驱动报的 rc 与 gate 自己用正确 argv 跑出来的 rc）。
     期望：被交叉验证抓到。
  M3 对照（不改）→ 全绿。

M3 必须存在：否则"M1/M2 都红"可能只是环境坏了。

注意 M2 的原始设计（只把 usage_shown 改 False、argv 保持正确）是**无效变异**：
正确 argv 下本来就不打印 usage，硬编码 False 不改变任何可观测行为，
所以"没抓到"是对的。这里改成真正有语义的双重失效。
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER = os.path.join(ROOT, "ops", "triage-batch.py")
GATE = os.path.join(HERE, "gate_de4dot_argv.py")
PY = sys.executable or "python"

M1_FROM = '''    if args.detect:
        argv = [exe, "-d", args.binary]
    else:
        argv = [exe, args.binary, "-o", outfile]
'''
M1_TO = '''    if args.detect:
        argv = [exe, "-d", args.binary]
    else:
        argv = [exe, "-o", os.path.dirname(outfile), args.binary]
'''

M2_FROM = '''    usage_shown = bool(re.search(r"^\\s*(Usage|Options):", raw, re.M))
'''
M2_TO = '''    usage_shown = False  # M2: 不识别 usage
'''


def run_gate(root):
    gate = os.path.join(root, "tmp", "gate_de4dot_argv.py")
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    r = subprocess.run([PY, gate], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env=env,
                       timeout=1800)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def build_tree():
    base = os.path.join(ROOT, "tmp", "_mut_d4")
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
        shutil.copy2(GATE, os.path.join(base, "tmp", "gate_de4dot_argv.py"))
        results["M3 未改动（对照）"] = run_gate(base)

        open(drv, "w", encoding="utf-8").write(src.replace(M1_FROM, M1_TO, 1))
        results["M1 退回 -o <dir> <sample>"] = run_gate(base)

        # M2 双重失效：两个变异同时打
        m2 = src.replace(M1_FROM, M1_TO, 1).replace(M2_FROM, M2_TO, 1)
        open(drv, "w", encoding="utf-8").write(m2)
        results["M2 旧形态 + 不识别 usage"] = run_gate(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)

    print("gate 自检（de4dot）\n" + "=" * 60)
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
