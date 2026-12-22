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

「2 = 参数或配置错误」的确切范围（2026-12-23 审查修正，原先写在这里却在代码里
静默降级成 0 —— 声称的契约和实现不一致，就是 §6.2.1.6 说的「以为有保护，
其实没有」）：

  - 规则文件缺失（`CONFIG` 不存在）；
  - 传入**目录**：本闸门只扫文件，`gate_semgrep.py scripts` 不会扫整目录；
  - 传入**不存在的路径**：静默跳过等于把「拼错了」报成绿。

「0 = 通过」也包括「本次改动没有需要过规则轴的文件」（例如只改了 .md）：
那不是参数错误，是本次改动确实落在规则轴范围外，会往 stderr 写一行说明留痕。
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# 允许契约测试注入一个不存在的规则路径，用来验证「缺规则必须 exit 2」这条分支
# （否则该分支没有判据，改坏了也没人知道）。生产路径不设该变量；设了只会让
# 闸门更严——配置找不到就红。
_cfg_env = os.environ.get("PIPELINE_SEMGREP_CONFIG")
CONFIG = (ROOT / _cfg_env) if _cfg_env else (ROOT / ".semgrep.yml")

# 只对这些后缀跑 semgrep；其余（.md/.tsv/.log/二进制）不参与规则轴。
SCAN_EXTS = {".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx",
             ".yaml", ".yml", ".json", ".sh", ".ps1", ".psm1"}


def main(argv: list[str]) -> int:
    # 证据可读性：本文件的提示是中文，默认会按系统代码页（本机 GBK/936）写
    # stderr，而上层契约测试按 utf-8 解码 → 拿到的是乱码（审查实测：
    # `:: ��2 ������ FAIL��semgrep ���� PATH��`）。判据只看退出码，结论不受
    # 影响，但「拦住了却说不出为什么」等于把证据毁了。
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):   # 被重定向成不可重配置的流时放弃
            pass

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

    targets: list[str] = []
    problems: list[str] = []
    for raw in argv:
        path = Path(raw)
        resolved = path if path.is_absolute() else (ROOT / raw)
        if resolved.is_dir():
            problems.append(f"不接受目录，本闸门只扫文件: {raw}")
        elif not resolved.exists():
            if resolved.is_symlink():
                continue        # 坏软链：扫不了，但也不是调用者的参数错
            problems.append(f"路径不存在: {raw}")
        elif path.suffix.lower() in SCAN_EXTS:
            targets.append(raw)

    if problems:
        for line in problems:
            sys.stderr.write(f"层2 规则轴参数错误：{line}\n")
        sys.stderr.write(
            "退出码 2 = 参数或配置错误。\n"
            "  - 要扫整目录请显式列文件，或直接用 `semgrep --config .semgrep.yml <dir>`；\n"
            "  - 在 pre-commit 里本闸门由 staged 文件驱动，无需手工传目录。\n"
        )
        return 2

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
