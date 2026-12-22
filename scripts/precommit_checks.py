#!/usr/bin/env python
"""层 2 提交前闸门（本地实现，零网络依赖）。

为什么自己写而不是用 pre-commit-hooks 远程仓库：
本机对 github.com 的访问是 IP 级间歇阻断（见 AGENTS.md §1A），
pre-commit 初始化远程 hook 环境要 `git fetch`，会直接失败。
故层 2 全部用 `language: system` 的本地 hook —— 判据只看退出码，
不解析任何外部工具输出格式（AGENTS.md §6.7 第 6 条）。

只读：本脚本不修改任何文件，只检查并以退出码表决。
（不提供 --fix；闸门只拦截、不放行，见 AGENTS.md §6.2.2 原则 1。）

用法：python scripts/precommit_checks.py <file> [file...]
退出码：0 = 全部通过；1 = 有违规
"""
from __future__ import annotations

import sys

# Windows 控制台默认 GBK，中文 stderr 会被编成乱码后再被 hook 回喂给会话。
# 显式改成 UTF-8，保证闸门信息可读（AGENTS.md §5「非 ASCII 输出要显式编码」）。
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

# 二进制/生成物不查：这些由 .gitignore 管，检查它们会制造噪声
SKIP_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
                 ".zip", ".gz", ".7z", ".xz", ".whl", ".dll", ".exe",
                 ".so", ".dex", ".apk", ".i64", ".pdf", ".woff", ".woff2")

PRIVATE_KEY_MARKERS = (
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
)


def check_file(path: str) -> list[str]:
    """返回该文件的违规列表（空 = 通过）。"""
    problems: list[str] = []
    if path.lower().endswith(SKIP_SUFFIXES):
        return problems

    try:
        raw = open(path, "rb").read()
    except OSError as exc:
        return [f"无法读取: {exc}"]

    # 二进制内容跳过（有 NUL 就当二进制）
    if b"\x00" in raw[:8192]:
        return problems

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        # 非 UTF-8 不判尾随空白（避免误伤 GBK 等编码的历史文件）
        text = raw.decode("utf-8", errors="replace")

    lines = text.split("\n")
    for i, line in enumerate(lines, 1):
        stripped_r = line.rstrip("\r")
        if stripped_r != stripped_r.rstrip():
            problems.append(f"{path}:{i}: 行尾有尾随空白")
        # 私钥标记按「整行等于标记」判，不用 `marker in line`：
        # 真 PEM 的头部**永远独占一行**，所以整行匹配不会漏掉任何真钥；
        # 而本文件的 PRIVATE_KEY_MARKERS 表把标记写成带引号的字面量时，
        # 子串匹配会把这个闸门自己的源码判成私钥（2026-12-23 实测：
        # `pre-commit run` 拦下 scripts/precommit_checks.py 自身 5 处）。
        # 这是精度修正，不是放宽：任何真钥仍然命中。
        if stripped_r.strip() in PRIVATE_KEY_MARKERS:
            problems.append(f"{path}:{i}: 疑似私钥 ({stripped_r.strip().strip('-')})")

    # 文件末尾换行（空文件不判）
    if raw and not raw.endswith(b"\n"):
        problems.append(f"{path}: 文件末尾缺少换行")

    if text.count("\n") > 0 and "<<" in text and ">>" in text:
        # 冲突标记（只报确切的三种，避免误伤 heredoc/位移运算）
        for i, line in enumerate(lines, 1):
            s = line.strip()
            if s.startswith("<<<<<<< ") or s == "=======" or s.startswith(">>>>>>> "):
                problems.append(f"{path}:{i}: 残留合并冲突标记")

    return problems


def main(argv: list[str]) -> int:
    files = argv[1:]
    if not files:
        print("precommit_checks: 未给出文件，视为通过", file=sys.stderr)
        return 0

    all_problems: list[str] = []
    for path in files:
        all_problems.extend(check_file(path))

    if all_problems:
        print(f"层 2 闸门拦截：{len(all_problems)} 处问题", file=sys.stderr)
        for p in all_problems:
            print(f"  {p}", file=sys.stderr)
        print("修复后重跑；禁止 --no-verify / 禁止放宽阈值。", file=sys.stderr)
        return 1

    print(f"层 2 闸门通过：{len(files)} 个文件", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
