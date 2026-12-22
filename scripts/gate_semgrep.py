#!/usr/bin/env python
"""层 2 规则轴闸门：把 semgrep 包成只依赖退出码的固定入口。

为什么需要这层 wrapper（2026-12-23 实测，两条都踩过）：

1. **PYTHONUTF8 必须显式设**。本机 `semgrep` 装在 Python 3.10
   （`C:\\Users\\20484\\AppData\\Local\\Programs\\Python\\Python310\\Scripts\\semgrep.exe`），
   而 Python 3.10 在 Windows 上默认用 locale 编码（本机 GBK/936）读文件。
   `.semgrep.yml` 是 UTF-8 且含中文 → 不加 PYTHONUTF8=1 时直接崩：

       UnicodeDecodeError: 'gbk' codec can't decode byte 0x82 in position 4

   这不是 semgrep 的 bug，是「Python x 中文 x Windows locale」的老问题。
   在 wrapper 里设环境变量比要求每个开发者记得 export 可靠。

2. **pre-commit 只传 staged 文件**，但 `semgrep --config X <dir>` 会扫整棵树。
   全仓扫一次实测约 70 秒且会把存量（ops/、tmp/ 里 2026-12 之前的脚本）
   全判红——闸门在存量上误报一次，人就学会忽略它。所以本脚本**只扫传入的文件**；
   存量清理走 /audit，不在提交闸门上强求。

纪律（AGENTS.md §6.7 第 6 条 / R-001 / R-005）：
  - **只依赖退出码**，不解析 semgrep 的任何输出文案。所以 semgrep 换版本、
    换语言、改版式，本闸门都不受影响。
  - semgrep 缺失时 **fail-closed**（exit 1），不静默放行。台账已登记 semgrep
    是层 2 的必需组件；缺了就红，让人去 `pip install semgrep`。
    「工具没装所以跳过」正是 §6.7 第 3 条禁止的降级。

退出码：0=通过 / 1=拦截（有命中或缺工具）/ 2=参数或配置错误。
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / ".semgrep.yml"

# 只对这些后缀跑 semgrep；其余（.md/.tsv/.log/二进制）不参与规则轴。
SCAN_EXTS = {".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx",
             ".yaml", ".yml", ".json", ".sh", ".ps1", ".psm1"}


def main(argv: list[str]) -> int:
    if not CONFIG.is_file():
        sys.stderr.write(f"层2 规则轴未生效：缺规则文件 {CONFIG}\n")
        return 2

    exe = shutil.which("semgrep")
    if not exe:
        sys.stderr.write(
            "层2 规则轴 FAIL：semgrep 不在 PATH。\n"
            "  按 AGENTS.md §6.2 该轴为硬闸，缺工具记为未生效并拦截，不静默放行。\n"
            "  修复：pip install semgrep\n"
        )
        return 1

    targets = [
        p for p in argv
        if Path(p).suffix.lower() in SCAN_EXTS and (ROOT / p).exists()
    ]
    if not targets:
        # 没有可扫文件不是失败：本 hook 对非代码改动不该报红。
        sys.stderr.write("层2 规则轴：本次改动无可扫文件，跳过（不是通过，是无输入）\n")
        return 0

    env = dict(os.environ)
    # 见模块 docstring 第 1 条：Python 3.10 + GBK locale 的必需开关。
    env["PYTHONUTF8"] = "1"
    env.setdefault("PYTHONIOENCODING", "utf-8")

    cmd = [exe, "--config", str(CONFIG), "--error", "--quiet",
           "--metrics", "off", "--no-git-ignore", *targets]
    proc = subprocess.run(cmd, cwd=str(ROOT), env=env,
                          capture_output=True, timeout=600)
    # 只把 semgrep 自己的输出原样转给上层**供人读**，判定不看它。
    if proc.stdout:
        sys.stdout.write(proc.stdout.decode("utf-8", "replace"))
    if proc.stderr:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace")[:4000])

    if proc.returncode == 0:
        return 0
    sys.stderr.write(f"\n层2 规则轴拦截：semgrep exit={proc.returncode}"
                     f"（扫描 {len(targets)} 个文件）\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
