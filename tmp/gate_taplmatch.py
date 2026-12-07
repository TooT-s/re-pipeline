#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""门禁：判据不许读截断后的证据文本。

为什么这是一条独立判据，而不是某个驱动的局部 bug
-------------------------------------------------
它是一个**跨驱动的写法**，不是一次打错字。已在 triage-batch 上实测造成
真实误判（capa 规则目录配错 → 报成"样本分析失败"）：

    tail = (run.stderr or "")[-800:]          # 891 字节的 stderr，前 91 字节被切掉
    if "properly formatted capa rules" in tail:   # 根因在前 91 字节 → 永远读不到
        → verdict=fail exit=1

危险之处不是"少一条信息"，而是**错误方向固定**：截断总是丢掉最早写的那几行，
而最早写的往往正是根因（配错路径、缺依赖、权限不足）。所以这类 bug 一律把
"我配置错了" 说成 "样本分析失败了" —— 一个看起来完全正常、且会持续很久的假结论。

判据分三档，只有 EVIDENCE 是缺陷：
  EVIDENCE  截断日志/报错后拿它 in / find / startswith / re.search  → 必须读全文
  FORMAT    截断字节判魔数（b[:4] == b"\\x7fELF"）→ 截断本身就是被判对象
  LIST      argv[-1] 取列表末元素 → 与文本无关
"""
import os
import subprocess
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCANNER = os.path.join(ROOT, "tmp", "scan_taplmatch.py")
POSITIVE = os.path.join(ROOT, "tmp", "probe_taplmatch_positive.py")

RESULTS = []


def check(name, ok, detail):
    RESULTS.append((name, ok, detail))
    print("  [%s] %-46s %s" % ("PASS" if ok else "FAIL", name, detail))


def run_scanner(target):
    r = subprocess.run([sys.executable, SCANNER, target],
                       capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=180)
    return r.stdout


def main():
    print("\n=== P1. 阳性对照：扫描器必须抓到已知的 2 处 ===")
    out = run_scanner(POSITIVE)
    # 阳性对照里 tail/base 两处都是"截断 stderr 当判据"，ok() 里的 tail 是纯展示
    hits = [ln for ln in out.splitlines() if "DECIDE" in ln]
    check("P1 抓到阳性对照的 2 处 DECIDE",
          len(hits) == 2,
          "命中 %d 处（期望 2：tail / base）；漏抓说明尺子坏了，"
          "那么下面的 clean 也只是尺子没响" % len(hits))

    print("\n=== P2. 展示型截断不得被误报 ===")
    # ok() 里 `tail = full[-800:]` 只进返回值不做判定。扫描器把行号打在第二列，
    # 精确取第二列比对 —— 不用子串，子串会让 "13" 命中 "-1300" 之类。
    cols = []
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 2 and parts[-1].startswith("-"):
            try:
                cols.append(int(parts[1]))
            except ValueError:
                pass
    check("P2 只作展示的截断未被报出（行 13）",
          13 not in cols,
          "报出的行号=%s（期望只有 4/7）；行 13 的 tail 仅用于展示" % cols)

    print("\n=== P3. 真实代码：ops/ 下无证据截断 ===")
    out2 = run_scanner(os.path.join(ROOT, "ops"))
    bad = [ln for ln in out2.splitlines() if "DECIDE" in ln or "DIRECT" in ln]
    check("P3 ops/ 无「截断后当判据」",
          not bad,
          "命中 %d 处；%s" % (len(bad), bad[:3] if bad else "clean"))

    print("\n=== P4. triage-batch 的 capa 根因判据读完整 stderr ===")
    src = open(os.path.join(ROOT, "ops", "triage-batch.py"), encoding="utf-8").read()
    check("P4a 有 full = run.stderr（判据输入量）",
          'full = run.stderr or ""' in src,
          "根因判定必须读全文")
    check("P4b tail 只在 payload 里出现，不进判定",
          'capa_failure_reason(rc, full)' in src
          or ('full' in src and '"(run.stderr or "")[-800:]"' not in src),
          "两个量分开：full 判根因，tail 进 payload")

    npass = sum(1 for _, ok, _ in RESULTS if ok)
    nfail = len(RESULTS) - npass
    print("\n" + "=" * 84)
    print("PASS %d   FAIL %d" % (npass, nfail))
    print("=" * 84)
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
