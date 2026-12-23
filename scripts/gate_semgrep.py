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

**崩溃重试（2026-12-23 补，来自一次真实假红）**：本机 `semgrep.exe` 会间歇性
以 `0xFFFFFFFF` 异常终止，而同一命令手工重跑即为 0。闸门若不重试，干净文件会
被随机判红——「在干净代码上误报一次，人就学会忽略它」（AGENTS.md §6.2.1.5）。

重试范围**窄到崩溃形态**：只有 `rc < 0` 或 `rc ∈ {0xFFFFFFFF, 0xFFFFFFFE,
0x80000003, 0xC0000005}` 才重试，且最多 2 次。**绝不给 exit 1 第二次机会**
——那是有命中的判决，放行两次等于把闸门拆了。两个崩溃码常量与契约测试的
`CRASH_EXIT_CODES` 保持一致；那边有判据守着，这里靠 `semgrep.crash_retry`
判据守着（见 scripts/pipeline_contract_test.py 的 check_semgrep）。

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

# 测试专用 seam：让"前 N 次调用伪装成崩溃"可被确定性驱动。
# 没有它，「崩溃才重试」这条分支只能靠等 semgrep 自己崩，无法写判据——
# 而没有判据保护的分支就是「以为有保护，其实没有」(AGENTS.md §6.2.1.6)。
# 生产路径不设该变量；设了只会**增加**重试次数，不会放宽任何判定。
_crash_env = os.environ.get("PIPELINE_SEMGREP_FAKE_CRASH")
FAKE_CRASH_ATTEMPTS = 0
if _crash_env:
    try:
        FAKE_CRASH_ATTEMPTS = max(0, int(_crash_env))
    except ValueError:
        FAKE_CRASH_ATTEMPTS = 0

# 只对这些后缀跑 semgrep；其余（.md/.tsv/.log/二进制）不参与规则轴。
SCAN_EXTS = {".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx",
             ".yaml", ".yml", ".json", ".sh", ".ps1", ".psm1"}

# 进程异常终止的退出码（与 pipeline_contract_test.py 的 CRASH_EXIT_CODES 同源）。
CRASH_EXIT_CODES: frozenset[int] = frozenset(
    {0xFFFFFFFF, 0xFFFFFFFE, 0x80000003, 0xC0000005})

# 崩溃重试次数是**安全常量，不是可调参数**：多给一次就是多给真实违规一次机会。
RETRY_ON_CRASH = 2


def crash_like(rc: int) -> bool:
    """这个退出码像不像进程异常终止，而不是「程序跑完并给出了判决」。

    只在崩溃时允许重试 —— 绝不能给 exit 1（真命中规则）第二次机会，
    否则等于把闸门放行两次。
    """
    return rc < 0 or rc in CRASH_EXIT_CODES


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
    # 崩溃重试：只对「异常终止」重试，绝不对 exit 1 重试（见模块 docstring）。
    attempts: list[str] = []
    proc = None
    for i in range(1, RETRY_ON_CRASH + 1):
        if i <= FAKE_CRASH_ATTEMPTS:
            # 测试 seam：不真的跑 semgrep，伪造一个崩溃退出码。
            # 用 SimpleNamespace 而不是临时类，避免"为测试造一个类型"。
            from types import SimpleNamespace
            proc = SimpleNamespace(returncode=0xFFFFFFFF, stdout=b"",
                                   stderr=b"seam: forced crash\n")
            attempts.append(f"#{i} exit={proc.returncode}(seam)")
            continue
        proc = subprocess.run(cmd, cwd=str(ROOT), env=env,
                              capture_output=True, timeout=600)
        attempts.append(f"#{i} exit={proc.returncode}")
        if not crash_like(proc.returncode):
            break
    assert proc is not None                       # RETRY_ON_CRASH >= 1 保证

    # 只把 semgrep 自己的输出原样转给上层**供人读**，判定不看它。
    if proc.stdout:
        sys.stdout.write(proc.stdout.decode("utf-8", "replace"))
    if proc.stderr:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace")[:4000])

    if proc.returncode == 0:
        if len(attempts) > 1:                     # 重试过就留痕，别让偶发崩溃隐形
            sys.stderr.write("层2 规则轴：semgrep 崩溃重试后通过（%s）\n"
                             % " / ".join(attempts))
        return 0
    sys.stderr.write(f"\n层2 规则轴拦截：semgrep exit={proc.returncode}"
                     f"（扫描 {len(targets)} 个文件；尝试 {len(attempts)} 次:"
                     f" {' / '.join(attempts)}）\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
