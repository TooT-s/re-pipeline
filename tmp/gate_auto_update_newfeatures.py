#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate: dsh-auto-update 的新增能力面——坏版本台账、市场来源标注、预算与文案分档

判据本体在 `tmp/gate_auto_update_newfeatures.mjs`（.mjs —— 必须 import 生产的 `plugins/dsh-auto-update/lib/*.js`
与 client 侧被 swc 编译前的真实模块才算数，不是把被测逻辑重写一遍）。
runner 的路径模型是 `tmp/gate_<name>.py`，所以这里是一个转发入口 ——
与本仓 `gate_bili_objective_ttl.py` / `gate_sturb_full_selfcheck.py` 同一模式。

**为什么需要这个 .py 才不是摆设**：`tmp/build_gate_manifest.py` 只扫
`f.startswith("gate_") and f.endswith(".py")`，`tmp/run_all_gates.py` 也按
`tmp/gate_<name>.py` 拼路径。只有 .mjs 的话，本条 151 条断言既不在 ORDER 里、
也不在 gates.json 里，**任何一次「全量跑门禁」都不会执行它** —— 一个跑不到的
判据等于没有判据（AGENTS.md §0.7 同一类错误）。

退出码语义原样透传（runner 的 classify() 按它判 RED/GREEN）：
  0 = PASS（`--mutate` 时为 MUTANT KILLED）
  1 = FAIL（`--mutate` 时为 MUTANT SURVIVED）
  2 = ENV broken（node 不在 / 判据本体缺失 / 超时）—— 2 不能与 1 混用：
      前者是「判据没跑」，后者是「判据跑了且不通过」。
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MJS = os.path.join(ROOT, "tmp", "gate_auto_update_newfeatures.mjs")

# 实测耗时决定这里，别按感觉写：0.1 秒。留 3 倍余量，仍能把「挂死」
# 与「跑得慢」分开（挂死会是 timeout → 2，而不是一个可疑的 RED）。
TIMEOUT_S = 120


def main(argv):
    if not os.path.isfile(MJS):
        print("ENV broken: 判据本体不在场 %s" % MJS)
        return 2
    # node 的输出是 UTF-8（脚本里全是中文断言名）。Windows 默认 GBK 解码会把
    # 门禁自己的日志变成 UnicodeDecodeError —— 那不是判据失败，是通道坏了。
    env = dict(os.environ)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    try:
        r = subprocess.run(
            ["node", MJS] + list(argv),
            capture_output=True,
            cwd=ROOT,
            env=env,
            timeout=TIMEOUT_S,
        )
    except FileNotFoundError:
        print("ENV broken: 找不到 node —— 本条判据需要 node（被测代码是 ESM）")
        return 2
    except subprocess.TimeoutExpired:
        print("ENV broken: node 超过 %ss 未返回" % TIMEOUT_S)
        return 2
    out = (r.stdout or b"").decode("utf-8", "replace")
    err = (r.stderr or b"").decode("utf-8", "replace")
    sys.stdout.write(out)
    if err.strip():
        sys.stderr.write(err)
    return r.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
