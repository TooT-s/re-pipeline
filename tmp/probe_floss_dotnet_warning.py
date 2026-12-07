# -*- coding: utf-8 -*-
"""floss 对 .NET 的口径丢失：WARNING 不进 envelope，下游只看到「59 条静态串」。

## 实测事实（原始 stderr，逐字）
    WARNING: floss: .NET language-specific string extraction is not supported yet
    WARNING: floss: FLOSS does NOT attempt to deobfuscate any strings from .NET binaries
    INFO: floss: disabled string deobfuscation

## 后果
floss 的 JSON 是 `{analysis, metadata, strings}`，`strings.language_strings` 对 .NET
**永远是 0**（未实现），而不是「提取了但没有」。可是在 envelope 上：
    counts.language_strings         = 0
    counts.language_strings_missed  = 0
    enabled.enable_stack_strings    = False
    enabled.enable_decoded_strings  = False
    verdict                         = pass

「未实现」与「实现了但没找到」在证据上**完全同形**。下游读到 0，会当成阴性结论。
这正是「0 是没分析，不是不存在」的第三次出现 —— 前两次是 VMP 的函数发现
（triage-hard 已修）和 capa 的规则加载。

## 判据要的
floss 自己的 WARNING 就是最强的现成证据，但它只写在 stderr、不进信封。
信封必须至少留下「这台 floss 对这类样本声明了能力缺口」这一条。

## 附带：我自己的第六次同形错误
上一条命令写 `floss ... 2>&1 | python -c json.load` —— 把 WARNING 混进 JSON 流
导致 `Expecting value: line 1 column 1 (char 0)`，我据此差点报出「floss 完全
没提取任何字符串」。真相是 `strings.static_strings` 有 **59 条**，`flag{...}`
就在里面（UTF-16LE，offset 1550）。**读错结构 + 混流，两个错误叠在一起
造出了一个不存在的严重缺陷。**
"""
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = r"D:\python.exe"
FLOSS = r"C:\Users\20484\tools\floss\floss.EXE"

CASES = [
    ("dotnet-Hello",    r"corpus\packers\dotnet-samples\Hello.exe", "dotnet"),
    ("dotnet-Confuser", r"corpus\packers\tools\Confuser.CLI.exe",   "dotnet"),
    ("native-7z",       r"corpus\windows\7z2408-x64.exe",           "native"),
]


def run_floss(binary):
    """stdout 与 stderr **分开**读 —— 这是本探针的第一条判据。"""
    r = subprocess.run([FLOSS, "-j", "-n", "6", binary],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", cwd=ROOT, timeout=1800)
    return r.stdout, r.stderr, r.returncode


def main():
    print("%-18s %-8s %-6s %-8s %-8s %s" % (
        "样本", "language", "静态串", "lang串", "enabled", "stderr 有 .NET 缺口声明"))
    print("-" * 100)
    rows = []
    for label, p, kind in CASES:
        full = os.path.join(ROOT, p)
        if not os.path.exists(full):
            print("%-18s (缺失)" % label)
            continue
        out, err, rc = run_floss(full)
        try:
            d = json.loads(out)          # 只解析 stdout
        except Exception as e:
            print("%-18s JSON 解析失败: %s" % (label, e))
            continue
        st = d.get("strings") or {}
        an = d.get("analysis") or {}
        lang = (d.get("metadata") or {}).get("language") or an.get("language")
        n_static = len(st.get("static_strings") or [])
        n_lang = len(st.get("language_strings") or [])
        n_missed = len(st.get("language_strings_missed") or [])
        en = "%s/%s" % (int(bool(an.get("enable_stack_strings"))),
                        int(bool(an.get("enable_decoded_strings"))))
        gap = ".NET" in err and ("not supported" in err or "does NOT" in err)
        rows.append(dict(label=label, kind=kind, lang=lang, n_static=n_static,
                         n_lang=n_lang, n_missed=n_missed, gap=gap, err=err))
        print("%-18s %-8s %-6d %-8d %-8s %s" % (
            label, lang, n_static, n_lang, en, "★ 是" if gap else "否"))

    print("\n" + "=" * 100)
    # 判据一：.NET 样本的静态串里必须有源码里的字面量 —— 证明「0」不是「这个文件没串」
    print("判据一：.NET 样本的 static_strings 里有源码字面量吗")
    h = next((r for r in rows if r["label"] == "dotnet-Hello"), None)
    if h:
        full = os.path.join(ROOT, CASES[0][1])
        out, err, rc = run_floss(full)
        d = json.loads(out)
        ss = [s.get("string") for s in ((d.get("strings") or {}).get("static_strings") or [])
              if isinstance(s, dict)]
        want = "flag{confuserex_dynciper_test}"
        hit = want in ss
        print("  %-40s → %s" % (want, "有" if hit else "没有"))
        print("  static 总数 = %d（不是 0）" % len(ss))
        if not hit:
            print("  ⚠ 源码里的字面量没提出来 → 这才是真缺陷")

    # 判据二：floss 声明了能力缺口，信封里能不能看见
    print("\n判据二：floss 的 .NET 能力缺口声明是否进入 envelope")
    r = subprocess.run([PY, os.path.join(ROOT, "ops", "triage-batch.py"),
                        "floss", CASES[0][1], "--envelope"],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", cwd=ROOT, timeout=1800)
    try:
        env = json.loads(r.stdout)
    except Exception:
        env = {}
    blob = json.dumps(env, ensure_ascii=False)
    has_gap = ("not supported" in blob) or ("does NOT" in blob) or ("deobfuscate" in blob)
    n_missed_env = ((env.get("payload") or {}).get("counts") or {}).get("language_strings_missed")
    print("  envelope 含能力缺口声明 =", has_gap)
    print("  payload.counts.language_strings_missed =", n_missed_env)
    print("  envelope.verdict =", env.get("verdict"))
    print("  envelope.limitations =", env.get("limitations"))
    if not has_gap:
        print("""
★ 缺陷：floss 在 stderr 明确说「.NET 的语言专用串提取**尚未实现**」、
  「FLOSS **不尝试**对 .NET 二进制做去混淆」，而信封里一个字都没有。
  下游看到 language_strings=0 / language_strings_missed=0 两个 0，
  会读成「提取了，没有」，实际是「根本没实现」。

判据怎么修（ops/ 由 triage-hard 落）：
  成功路径也要 note_run 的 stderr —— 至少匹配这几条声明：
    r'\\.NET .*not supported'
    r'does NOT attempt to deobfuscate'
    r'disabled string deobfuscation'
  命中则 assert_not_applicable('floss 能对该样本做语言级去混淆', '<原文行>')，
  并把 language_strings_missed 与 language_strings 一起当**未实现**解释。
""")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
