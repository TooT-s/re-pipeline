#!/usr/bin/env python
"""层 1 编辑时自检（AGENTS.md §6.2）—— 由 PostToolUse hook 调用。

安全红线（AGENTS.md §6.7 第 5 条）：hook 不经沙箱与审批，本脚本必须**只读**。
因此：
  - 只读目标文件、只调编译器/解释器的语法检查；
  - 不写任何文件（不生成 .pyc 到源码目录 —— 用 os.environ 关掉字节码落盘）；
  - 不联网、不安装、不启动服务；
  - 不改文件（提供的是检查，不是 --fix）。

判据只看退出码，不解析编译器输出的格式细节（§6.7 第 6 条）。

用法：
  python scripts/lang_check.py <file> [<file>...]
退出码：
  0 = 全部通过（或无可检查项）
  1 = 有文件语法错误
  2 = 用法错误（无参数）

hook 会把它 stderr 的内容结构化回喂会话，所以错误信息要人类可读。
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

# 关键：不让 py_compile 往 __pycache__ 写 .pyc —— 那会让 hook 变成「会写文件的脚本」
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

# 解释器优先级：显式给出更快/更新的那个，缺失则回落到 sys.executable
PY = "D:/python.exe" if Path("D:/python.exe").exists() else sys.executable

SKIP_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
                 ".zip", ".gz", ".7z", ".xz", ".whl", ".dll", ".exe",
                 ".so", ".dex", ".apk", ".i64", ".pdf", ".woff", ".woff2",
                 ".pyc", ".pyd", ".map", ".lock")

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass


def run(cmd: list[str], cwd: str | None = None) -> tuple[int, str]:
    """跑一条检查命令，返回 (退出码, stderr+stdout 合并的前若干行)。"""
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=120,
        )
    except FileNotFoundError:
        return 127, f"命令不存在: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"超时(120s): {' '.join(cmd)}"
    out = ((proc.stderr or "") + (proc.stdout or "")).strip()
    return proc.returncode, out


def check_one(path: str) -> tuple[str, int, str]:
    """返回 (后缀类别, 退出码, 输出)。"""
    p = Path(path)
    if not p.is_file():
        return ("missing", 0, "")

    suffix = p.suffix.lower()
    if suffix in SKIP_SUFFIXES:
        return ("skipped", 0, "")

    if suffix == ".py":
        # 只编译不落盘：-c 里手动 compile()，避免 py_compile 写 __pycache__
        code = (
            "import sys,pathlib;"
            "src=pathlib.Path(sys.argv[1]).read_text(encoding='utf-8',errors='replace');"
            "compile(src,sys.argv[1],'exec')"
        )
        rc, out = run([PY, "-c", code, str(p)])
        return ("py", rc, out)

    if suffix in (".js", ".mjs", ".cjs"):
        node = "node"
        rc, out = run([node, "--check", str(p)])
        return ("js", rc, out)

    if suffix == ".json":
        code = (
            "import sys,json,pathlib;"
            "json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))"
        )
        rc, out = run([PY, "-c", code, str(p)])
        return ("json", rc, out)

    if suffix in (".yaml", ".yml"):
        code = (
            "import sys,pathlib;"
            "d=pathlib.Path(sys.argv[1]).read_text(encoding='utf-8');"
            "\nimport importlib\n"
            "try:\n"
            "    y=importlib.import_module('yaml')\n"
            "except ImportError:\n"
            "    print('PyYAML 未安装，跳过 YAML 检查'); raise SystemExit(0)\n"
            "y.safe_load(d)\n"
        )
        rc, out = run([PY, "-c", code, str(p)])
        return ("yaml", rc, out)

    if suffix == ".ts":
        # 实测 node --check 对 .ts 会误报（合法 TS 也 SyntaxError），
        # 而仓库无 tsc。这里如实报告「未生效」，不制造假红。
        return ("ts", 0, "未生效：仓库无 tsc，node --check 对 .ts 不可用")

    return ("other", 0, "")


def main(argv: list[str]) -> int:
    files = [a for a in argv[1:] if not a.startswith("-")]
    if not files:
        print("lang_check: 需要至少一个文件路径", file=sys.stderr)
        return 2

    failures: list[str] = []
    notes: list[str] = []
    checked = 0

    for f in files:
        kind, rc, out = check_one(f)
        if kind in ("skipped", "missing", "other"):
            continue
        if kind == "ts":
            notes.append(f"{f}: {out}")
            continue
        checked += 1
        if rc != 0:
            failures.append(f"[{kind}] {f}\n{out}")

    if notes:
        for n in notes:
            print(f"注意 {n}", file=sys.stderr)

    if failures:
        print(f"层 1 闸门拦截：{len(failures)} 个文件有语法错误", file=sys.stderr)
        for blk in failures:
            print(blk, file=sys.stderr)
        print("修好后会自动重跑；禁止绕过闸门。", file=sys.stderr)
        return 1

    if checked:
        print(f"层 1 闸门通过：{checked} 个文件", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
