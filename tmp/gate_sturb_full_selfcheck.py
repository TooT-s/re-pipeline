# -*- coding: utf-8 -*-
"""gate: gate_sturb_full.py 的比对判据必须真的能抓回归。

本文件只是 `gate_sturb_full.py --selfcheck` 的 runner 入口 —— 因为
`tmp/run_all_gates.py` 的路径模型是 `tmp/gate_<name>.py <args>`，而
`--selfcheck` 需要一个独立的 gate 名才能在列表里出现（给 `sturb_full`
加 GATE_ARGS 会顶掉它真正的比对段）。

为什么这条自检必须存在（2026-12-13 实测）：
  `gate_sturb_full.py` 原判据是 `json.dumps(ref) == json.dumps(cur)`，
  commit a34c7ff 给 sturb 加了 5 个观测字段后它**永远红**。把判据改成
  「核心字段逐位相等 + 新字段必须已登记」后，我第一次做变异测试是去改写
  `tmp/sturb_*.json` —— 三个变异体里两个幸存，因为 gate 自己会先重跑驱动
  **覆写**那两个快照。判据的变异体测不到判据 = 没测。

所以比对逻辑被抽成纯函数 `compare()`，本自检直接喂合成快照：
  C1 对照（等价 + 已登记新字段）应当 PASS
  M1 核心字段改值                      应当 FAIL
  M2 核心 found 多一条                  应当 FAIL
  M3 塞未登记的新字段                    应当 FAIL
  M4 cur 缺核心字段                     应当 FAIL
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, "gate_sturb_full.py")

p = subprocess.run([sys.executable, TARGET, "--selfcheck"],
                   capture_output=True, text=True, encoding="utf-8",
                   errors="replace",
                   env=dict(os.environ, PYTHONIOENCODING="utf-8"),
                   cwd=os.path.dirname(HERE), timeout=300)
out = (p.stdout or "") + (p.stderr or "")
sys.stdout.write(out)

if p.returncode != 0:
    print("GATE = FAIL  --selfcheck rc=%d" % p.returncode)
    sys.exit(1)

# 除了 rc，还要确认四段都真的被判过 —— rc=0 但只跑了两段也是假绿。
need = ["C1 对照", "M1 核心 funcs", "M2 核心 found", "M3 塞未登记", "M4 cur 少了"]
absent = [s for s in need if s not in out]
if absent:
    print("GATE = FAIL  自检少跑了这几段: %s" % absent)
    sys.exit(1)

print("GATE = PASS  四段判据 + 一条对照全部执行并符合预期")
