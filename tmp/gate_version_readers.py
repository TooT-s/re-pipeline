#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate: 本地版本读取器六探针——每条都配阴性对照，不拿错误字段当版本号

判据本体在 `tmp/gate_version_readers.mjs`（.mjs —— 必须 import 生产的
`plugins/dsh-auto-update/lib/*.js` 才算数，不是把被测逻辑重写一遍）。
runner 的路径模型是 `tmp/gate_<name>.py`，所以这里是一个转发入口 ——
与本仓 `gate_auto_update.py` / `gate_bili_objective_ttl.py` 同一模式。

**为什么需要这个 .py 才不是摆设**：`tmp/build_gate_manifest.py` 与
`tmp/run_all_gates.py` 都按 `tmp/gate_<name>.py` 找门禁。只有 .mjs 的话，
本条的 60 条断言既不在 ORDER 里、也不在 gates.json 里，
**任何一次「全量跑门禁」都不会执行它** —— 一个跑不到的判据等于没有判据。
（这正是 2026-12-16 发现的那一类缺陷：`gate_manifest_check` 的 C4 只扫
`*.py`，于是 9 个 .mjs 门禁里 3 个孤儿的红/绿从没进过任何台账。）

退出码语义原样透传（runner 的 classify() 按它判 RED/GREEN）：
  0 = PASS
  1 = FAIL（判据跑了且不通过）
  2 = ENV broken（node 不在 / 判据本体缺失 / 超时）—— 2 不能与 1 混用：
      前者是「判据没跑」，后者是「判据跑了且不通过」。
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MJS = os.path.join(ROOT, "tmp", "gate_version_readers.mjs")

# 实测耗时决定这里，别按感觉写：180 秒。留够余量，仍能把「挂死」
# 与「跑得慢」分开（挂死会是 timeout -> 2，而不是一个可疑的 RED）。
TIMEOUT_S = 540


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
