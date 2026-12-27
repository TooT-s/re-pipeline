#!/usr/bin/env python
"""gate_ocr.main() 的**范围模式**（--from/--to）判据探针 —— 全部打桩，不跑 ocr。

为什么需要它：层 3 的 GitHub Actions PR 检查要审「分支范围 diff」而不是 staged
文件，2026-12-26 给 gate_ocr.py 加了 `--from <base> [--to <head>]`。这条入口是
CI 闸门的唯一路径 —— 若 `--from/--to` 没真的传给 ocr，ocr 会退化成「看工作树
staged 改动」= 在 CI 的干净 checkout 上**永远零改动 → 永远通过**（又一盏绿灯）。

本探针只读 `main()` 的退出码与 dry-run 打印的命令（不解析任何外部工具输出）：

  C1 range(from+to)            → exit 0，命令含 --from origin/master 与 --to HEAD
  C2 只给 --from               → exit 0，命令含 --from、不含 --to
  C3 只给 --to                 → exit 0，命令含 --to
  C4 --scan 与 --from 同用     → exit 2（层 5 与层 3 混用无法判定）
  C5 range + 位置文件参数      → exit 2（不猜、不静默忽略）
  C6 --scan 与 --to 同用       → exit 2
  C7 老的文件模式不变          → exit 0，仍走 review、无 --from
  C8 无参数（空 files）        → exit 0（没有可审文件 = 跳过，非失败）

变异自检（改坏 main 后探针必须变红）：
  M1 丢 --from/--to 不透传   → C1 红
  M2 --scan 与 --from 不报错   → C4 红
  M3 range + 文件不报错        → C5 红

用法：python tmp/probe_gate_ocr_range.py
退出码：0 全过 / 1 有失败 / 2 探针自身坏了。
"""

from __future__ import annotations

import contextlib
import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import gate_ocr  # noqa: E402


def _capture(argv: list[str]) -> tuple[int, str, str]:
    """在进程内调用 gate_ocr.main(argv)，返回 (rc, stdout, stderr)。

    把 find_ocr 打桩成固定字符串 `OCR`，避免探针依赖本机装没装 ocr；
    再用 dry-run 让 main 在构造完命令后就返回，不真的起子进程。
    """
    buf_o, buf_e = io.StringIO(), io.StringIO()
    original = gate_ocr.find_ocr
    gate_ocr.find_ocr = lambda: "OCR"          # type: ignore[assignment]
    try:
        with contextlib.redirect_stdout(buf_o), contextlib.redirect_stderr(buf_e):
            rc = gate_ocr.main(argv)
    finally:
        gate_ocr.find_ocr = original
    return rc, buf_o.getvalue(), buf_e.getvalue()


def cases():
    """[(名字, argv, 断言(rc, out, err) -> bool, 期望说明)]"""
    f = str(ROOT / "scripts" / "gate_ocr.py")
    return [
        ("C1 range(from+to) dry-run",
         ["--from", "origin/master", "--to", "HEAD", "--dry-run"],
         lambda rc, out, err: rc == 0
         and "'--from', 'origin/master'" in out and "'--to', 'HEAD'" in out,
         "exit 0 且命令透传 --from/--to"),
        ("C2 只给 --from",
         ["--from", "origin/master", "--dry-run"],
         lambda rc, out, err: rc == 0 and "'--from', 'origin/master'" in out
         and "'--to'" not in out,
         "exit 0；只含 --from，不凭空造 --to"),
        ("C3 只给 --to",
         ["--to", "FEATURE", "--dry-run"],
         lambda rc, out, err: rc == 0 and "'--to', 'FEATURE'" in out,
         "exit 0 且命令透传 --to"),
        ("C4 --scan 与 --from 同用",
         ["--scan", "--from", "origin/master", "--dry-run"],
         lambda rc, out, err: rc == 2,
         "exit 2（不把层 5 的 scan 当层 3 的 review 用）"),
        ("C5 range + 位置文件参数",
         ["--from", "origin/master", f, "--dry-run"],
         lambda rc, out, err: rc == 2,
         "exit 2（范围由 git diff 定，不接受文件清单）"),
        ("C6 --scan 与 --to 同用",
         ["--scan", "--to", "HEAD", "--dry-run"],
         lambda rc, out, err: rc == 2,
         "exit 2"),
        ("C7 老的文件模式不变",
         ["--dry-run", f],
         lambda rc, out, err: rc == 0 and "'review'" in out and "--from" not in out,
         "exit 0、仍走 review、无 --from"),
        ("C8 无参数（空 files）",
         [],
         lambda rc, out, err: rc == 0,
         "exit 0（没有可审文件 = 跳过，不是失败）"),
    ]


def run(verbose: bool = True) -> tuple[int, int]:
    fails = 0
    cs = cases()
    for name, argv, pred, want in cs:
        rc, out, err = _capture(argv)
        ok = False
        try:
            ok = bool(pred(rc, out, err))
        except Exception as e:  # noqa: BLE001
            err += f"\n  [断言异常] {type(e).__name__}: {e}"
        if verbose:
            print(f"[{'PASS' if ok else 'FAIL'}] {name} :: rc={rc} 期望：{want}")
            if not ok:
                print(f"    out={out.strip()[:200]!r} err={err.strip()[:200]!r}")
        if not ok:
            fails += 1
    return fails, len(cs)


def mutation_selfcheck() -> list[str]:
    """改坏 main 后探针必须变红。返回存活变异名（空 = 全被抓）。"""
    original = gate_ocr.main

    def m1(argv):
        """M1：范围模式忘了把 --from/--to 交给 ocr（参数从 argv 里丢掉）。"""
        out = []
        skip = False
        for a in argv:
            if skip:
                skip = False
                continue
            if a in ("--from", "--to"):
                skip = True
                continue
            out.append(a)
        return original(out)

    def m2(argv):
        """M2：--scan 与 --from 同用不报错，直接当 scan 跑。"""
        if "--scan" in argv and "--from" in argv:
            argv = [a for a in argv if a not in ("--from", "origin/master")]
        return original(argv)

    def m3(argv):
        """M3：range + 位置文件不报错，静默丢文件（仍走 range）。"""
        if "--from" in argv and any("gate_ocr.py" in a for a in argv):
            argv = [a for a in argv if "gate_ocr.py" not in a]
        return original(argv)

    mutants = [
        ("M1 丢 --from/--to 不透传", m1),
        ("M2 --scan 与 --from 不报错", m2),
        ("M3 range + 文件不报错", m3),
    ]
    survivors = []
    for label, fn in mutants:
        gate_ocr.main = fn  # type: ignore[assignment]
        try:
            fails, _ = run(verbose=False)
        finally:
            gate_ocr.main = original
        if fails == 0:
            survivors.append(label)
            print(f"  [SURVIVED] {label} —— 探针没抓到，判据无效")
        else:
            print(f"  [killed]   {label} —— 被抓（{fails} 个 case 变红）")
    return survivors


# m1 需要拿到「原 main」的打印输出，而 gate_ocr.main 此时已被替换成 m1 自己 ——
# 因此单独保存一份原始函数（mutation_selfcheck 里的 `original`）。


def _capture_original(fn, argv):
    buf_o, buf_e = io.StringIO(), io.StringIO()
    orig_find = gate_ocr.find_ocr
    gate_ocr.find_ocr = lambda: "OCR"
    try:
        with contextlib.redirect_stdout(buf_o), contextlib.redirect_stderr(buf_e):
            rc = fn(argv)
    finally:
        gate_ocr.find_ocr = orig_find
    return rc, buf_o.getvalue(), buf_e.getvalue()


def main() -> int:
    total_fails, total = run(verbose=True)
    print(f"\n分支判据：{total - total_fails}/{total} PASS")
    if total_fails:
        return 1

    print("\n变异自检（改坏 main 后探针必须变红）：")
    survivors = mutation_selfcheck()
    if survivors:
        print(f"\n{survivors} 存活 —— 探针无判别力，判据不算生效")
        return 1

    print("\n全部通过：分支判据 + 变异自检")
    return 0


if __name__ == "__main__":
    sys.exit(main())
