#!/usr/bin/env python3
"""gate 自检：往驱动的副本里注入已知错误，确认 gate 会报 FAIL。

gate 全 PASS 不证明 gate 有效 —— 那些 case 本来就都该 pass。
只有当注入已知错误后 gate 报 FAIL，才证明它有分辨力。

三个变异都打在 `ops/triage-batch.py` 的模块级 `capa_parse_hits()` 上：

  M1 退回 capa<10 的驱动：完全不读 data["rules"]。
     期望 A 段 FAIL（3 条→0 条）、C 段 FAIL（39→0）。
  M2 不排除 matches 为空的规则：`if isinstance(rv, dict)` 去掉
     `and rv.get("matches")`。期望 A 段 FAIL（混进 contain loop）。
  M3 对照，不改任何东西。期望全部 PASS。

M3 是必须的：没有它，"三个变异都 FAIL" 可能只是环境坏了。
2026-12-06 第一版自检就是这样翻车的 —— 临时树只拷了 triage-batch.py，
缺 ops/ 下的依赖模块，三个变异全红，看着像"全抓到"。
"""
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER = os.path.join(ROOT, "ops", "triage-batch.py")
GATE = os.path.join(HERE, "gate_capa_rules_shape.py")
PY = sys.executable or "python"

# 模块级 capa_parse_hits() 里的两处关键行（缩进 4，模块级函数体内）
M1_FROM = '''    all_rules = data.get("rules") or {}
    caps = []
    for rname, rv in all_rules.items():
        if isinstance(rv, dict) and rv.get("matches"):
            caps.append(rname)
'''
M1_TO = '''    all_rules = data.get("rules") or {}
    caps = []
    # M1: 模拟 capa<10 的旧驱动，完全不读 data["rules"]
'''

M2_FROM = '''    for rname, rv in all_rules.items():
        if isinstance(rv, dict) and rv.get("matches"):
            caps.append(rname)
    new_shape = bool(caps)
'''
M2_TO = '''    for rname, rv in all_rules.items():
        if isinstance(rv, dict):
            caps.append(rname)
    new_shape = bool(caps)
'''


def run_gate(root):
    gate = os.path.join(root, "tmp", "gate_capa_rules_shape.py")
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    r = subprocess.run([PY, gate], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env=env,
                       timeout=1800)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def build_tree():
    """建最小树：ops/*.py 全拷（driver 依赖同目录模块），corpus 用 junction。"""
    base = os.path.join(ROOT, "tmp", "_mut")
    if os.path.isdir(base):
        shutil.rmtree(base, ignore_errors=True)
    ops_dst = os.path.join(base, "ops")
    os.makedirs(ops_dst, exist_ok=True)
    os.makedirs(os.path.join(base, "tmp"), exist_ok=True)
    copied = 0
    for fn in os.listdir(os.path.join(ROOT, "ops")):
        if fn.endswith(".py"):
            shutil.copy2(os.path.join(ROOT, "ops", fn),
                         os.path.join(ops_dst, fn))
            copied += 1
    if copied == 0:
        return None, "ops/*.py 一个都没拷到"
    corpus_src = os.path.join(ROOT, "corpus")
    corpus_dst = os.path.join(base, "corpus")
    if not os.path.isdir(corpus_dst):
        r = subprocess.run(["cmd", "/c", "mklink", "/J", corpus_dst, corpus_src],
                           capture_output=True, text=True)
        if r.returncode != 0:
            return None, ("junction 失败: %s"
                          % ((r.stdout or "") + (r.stderr or "")).strip())
    return base, None


def main():
    src = open(DRIVER, encoding="utf-8").read()
    for tag, frag in (("M1", M1_FROM), ("M2", M2_FROM)):
        if frag not in src:
            print("FAIL  驱动里找不到 %s 的变异锚点；gate 自检已失效，"
                  "需要跟着驱动改" % tag)
            return 1

    base, err = build_tree()
    if err:
        print("SKIP  %s" % err)
        return 0

    results = {}
    drv_dst = os.path.join(base, "ops", "triage-batch.py")
    try:
        # M3 对照
        shutil.copy2(DRIVER, drv_dst)
        shutil.copy2(GATE, os.path.join(base, "tmp",
                                        "gate_capa_rules_shape.py"))
        results["M3 未改动（对照）"] = run_gate(base)

        # M1 退回只读 capabilities
        open(drv_dst, "w", encoding="utf-8").write(src.replace(M1_FROM, M1_TO, 1))
        results["M1 退回只读 capabilities"] = run_gate(base)

        # M2 不排除无 matches
        open(drv_dst, "w", encoding="utf-8").write(src.replace(M2_FROM, M2_TO, 1))
        results["M2 不排除无 matches 的规则"] = run_gate(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)

    print("gate 自检\n" + "=" * 60)
    bad = 0
    for name, (rc, out) in results.items():
        caught = (rc != 0)
        if name.startswith("M3"):
            good, label = (not caught), "绿（应 PASS）"
        else:
            good, label = caught, "被抓到（应 FAIL）"
        if not good:
            bad += 1
        print("\n[%s] rc=%d  期望：%s  ->  %s"
              % (name, rc, label, "OK" if good else "**不符**"))
        tail = [ln.strip() for ln in out.strip().splitlines()
                if ln.strip().startswith("FAIL")]
        for ln in tail[:5]:
            print("      " + ln)

    print("\n" + "=" * 60)
    if bad:
        print("FAIL  %d 个变异未被正确处理" % bad)
        return 1
    print("PASS  三个变异全部符合预期（M1/M2 被抓，M3 保持绿）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
