# -*- coding: utf-8 -*-
"""floss note 归因错误：把「.NET 走语言专用路径」说成「--only 收了范围」。

真实现状（`ops/triage-batch.py:693-695`）：
    if not enable_stack_strings and not enable_decoded_strings:
        ev.assert_note("栈/解码串分支未启用（--only 收了范围）", "static-only")

括号里那句是**断言了一个并未发生的事实**。实测 dotnet-Hello：
    argv      = ['-j','-n','6','Hello.exe']      ← 没有 --only
    language  = dotnet
    enabled   = stack=False decoded=False tight=False
    static    = 59 条

floss 对 .NET 样本自己关掉那三个分支（走 language_strings 路径），
与调用方传没传 --only 无关。下游读到 "--only 收了范围" 会去查自己的
命令行，而真相在样本的语言类型上 —— 又是一个**错误方向固定**的误判：
它永远指向"你限制了范围"，而永不指向"这个样本类型不适用"。

判据：note 的文本必须与 enabled 的**真实病因**一致。
  args.only 非空 且 enabled 全 false  → "调用方用 --only 收了范围"（原文本正确）
  args.only 为空 且 enabled 全 false  → "floss 对该样本类型不开这些分支"
  （.NET / 其他托管语言）
"""
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8")

PY = r"D:\python.exe"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OPS = os.path.join(ROOT, "ops")


def run(argv, timeout=900):
    r = subprocess.run([PY, os.path.join(OPS, "triage-batch.py")] + argv,
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout, cwd=ROOT)
    try:
        return json.loads(r.stdout), r.returncode
    except Exception:
        return {"_parse_fail": True, "_out": r.stdout[-300:], "_err": r.stderr[-300:]}, r.returncode


CASES = [
    # (标签, argv, 期望病因)
    ("dotnet 无 --only", ["floss", r"corpus\packers\dotnet-samples\Hello.exe", "--envelope"],
     "language"),
    ("dotnet 显式 --only static", ["floss", r"corpus\packers\dotnet-samples\Hello.exe",
                                   "--only", "static", "--envelope"], "caller"),
    ("native 无 --only", ["floss", r"corpus\windows\7z2408-x64.exe", "--envelope"],
     None),  # 不该进这个分支
]


def main():
    print("%-26s %-10s %-22s %s" % ("用例", "args.only", "enabled(stack/decode)", "note 文本"))
    print("-" * 104)
    problems = []
    for label, argv, want in CASES:
        try:
            env, rc = run(argv)
        except subprocess.TimeoutExpired:
            print("%-26s TIMEOUT" % label)
            continue
        pay = env.get("payload") or {}
        en = pay.get("enabled") or {}
        actual_argv = pay.get("argv") or []
        has_only = "--only" in actual_argv
        en_flag = "%s/%s" % (int(bool(en.get("enable_stack_strings"))),
                             int(bool(en.get("enable_decoded_strings"))))
        note = ""
        for a in (env.get("assertions") or []):
            if "未启用" in (a.get("claim") or "") or "分支" in (a.get("claim") or ""):
                note = a.get("claim") or ""
        print("%-26s %-10s %-22s %s" % (label, "有" if has_only else "无", en_flag,
                                        note or "(无 note)"))
        if want == "language":
            if "only" in note.lower() or "--only" in note:
                problems.append((label, note,
                                 "argv 里没有 --only，note 却归因到 --only；"
                                 "真实病因是 language=%s" % pay.get("language")))
    print("\n" + "=" * 104)
    if problems:
        print("★ 归因错误 %d 处：" % len(problems))
        for lb, nt, why in problems:
            print("  %-24s %s" % (lb, why))
            print("  %-24s note=%r" % ("", nt))
        print("""
修法（ops/triage-batch.py:693-695 由 triage-hard 落，我只提供判据）：
    if not enable_stack and not enable_decoded:
        if args.only:
            cause = "调用方用 --only 收了范围"
        else:
            cause = "floss 对该样本类型（language=%s）不开这些分支" % analysis.get("language")
        ev.assert_note("栈/解码串分支未启用", cause)
""")
        return 1
    print("未发现归因错误")
    return 0


if __name__ == "__main__":
    sys.exit(main())
