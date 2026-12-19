#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate: billion-context 压缩提示词不得把旧目标当永久 binding。

判据本体在 `tmp/gate_bili_objective_ttl.mjs`（必须直接 import 生产的 dist chunk，
用真实 `buildCompressSystemPrompt` / `resolveCompressPrompts` / `resolveCompressSurfaceDetailed`
算出来，不是重写一遍被测逻辑）。runner 的路径模型是 `tmp/gate_<name>.py`，
所以这里是一个转发入口 —— 与本仓 `gate_sturb_full_selfcheck.py` 同一模式。

退出码语义原样透传：
  0 = PASS（`--mutate` 时为 MUTANT KILLED）
  1 = FAIL（`--mutate` 时为 MUTANT SURVIVED）
  2 = ENV broken（chunk 导出被上游重构掉 / 配置文件不可读 / 变异锚点消失）
     —— 2 不能与 1 混用：前者是「判据没跑」，后者是「判据跑了且不通过」。
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MJS = os.path.join(ROOT, "tmp", "gate_bili_objective_ttl.mjs")


def main(argv):
    if not os.path.isfile(MJS):
        print("ENV broken: 判据本体不在场 %s" % MJS)
        return 2
    # node 的输出是 UTF-8（脚本里全是中文断言名）。Windows 默认 GBK 解码会把
    # 门禁自己的日志变成 UnicodeDecodeError —— 那不是判据失败，是通道坏了，
    # 所以这里显式钉住 utf-8，并把解码失败记成 ENV broken（2），不是 RED（1）。
    env = dict(os.environ)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    try:
        r = subprocess.run(
            ["node", MJS] + list(argv),
            capture_output=True,
            cwd=ROOT,
            env=env,
            timeout=180,
        )
    except FileNotFoundError:
        print("ENV broken: 找不到 node —— 本条判据需要 node（bc 的生产 chunk 是 ESM）")
        return 2
    except subprocess.TimeoutExpired:
        print("ENV broken: node 超过 180s 未返回")
        return 2
    out = (r.stdout or b"").decode("utf-8", "replace")
    err = (r.stderr or b"").decode("utf-8", "replace")
    sys.stdout.write(out)
    if err.strip():
        sys.stderr.write(err)
    return r.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
