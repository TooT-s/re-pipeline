"""变异测试报告：把「哪条判据其实抓不住」变成可读的证据。

用法：
    python scripts/mutation_report.py            # 读上次 mutmut 结果并报告
    python scripts/mutation_report.py --json     # 机器可读
    python scripts/mutation_report.py --check    # 击杀率低于基线则 exit 1

为什么它必须是一个**独立入口**而不是塞进契约测试：
契约测试每次提交都跑（秒级），变异测试跑一轮要 7 分钟。两者节拍不同。
本脚本只读 `mutmut results` / `mutmut show` 的**结果**，不重新跑变异。

设计约束（AGENTS.md §6.7-6）：本脚本**只依赖 mutmut 的固定入口与退出码**，
不解析它的自然语言输出。`mutmut results --all true` 的行格式
`<module>.x_<fn>__mutmut_N: <status>` 是它声明的机器可读形态；
若上游改了这个格式，`--check` 会因「解析到 0 条」而 fail-closed，
而不是静默报「全绿」。
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "verify" / "mutation-baseline.json"

# 2026-12-23 实测：本脚本输出含中文，若 stdout 保持默认编码（本机 cp936），
# 重定向到文件后 `json.load` 会 UnicodeDecodeError: 'utf-8' codec can't decode
# byte 0xb2。这与 §6.2.1.4 是同一类缺陷（协议/数据通道必须显式编码），
# 区别只是这里不是 hook 的 JSON 协议，而是**自己的机器可读输出**。
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):   # 被重定向到不支持 reconfigure 的对象
        pass

# mutmut 的结果行形态（见 mutmut 的 `results` 子命令输出）。
# 用宽松一点的正则以容忍数字后缀变化，但**必须**能区分出 status。
RESULT_RE = re.compile(r"^(?P<name>\S+?):\s*(?P<status>[a-z ]+)\s*$")

STATUSES = ("killed", "survived", "timeout", "no tests", "skipped", "suspicious",
            "untested", "check was interrupted by user")


def mutmut_available() -> bool:
    try:
        subprocess.run(["mutmut", "--version"], capture_output=True, timeout=60)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def collect() -> tuple[dict[str, str], int]:
    """返回 ({mutant_name: status}, mutmut 的退出码)。

    ## 为什么要把退出码一起返回（2026-12-23 实测的缺陷）

    原实现只读 stdout、**完全忽略 `mutmut results` 的退出码**。而它有两个
    完全不同的失败形态，stdout 都是空/乱，原实现把它们压成同一个 rc=3：

    | 情形 | mutmut exit | stdout |
    |---|---|---|
    | 还没跑过变异（缓存缺失） | **1** | Python traceback |
    | 跑过，但一条结果都没解析出来（上游改了输出格式） | 0 | 有内容，形态变了 |
    | 真的没问题但一条都没有 | 0 | 空 |

    第一种是**基础设施故障**（该重跑 `mutmut run`，或者 mutmut 自己坏了），
    第二种才是「上游格式变了」。把前者报成「未验证 SKIP」，与 §6.2.1.3
    是同一形态：**把真故障压成 SKIP，等于让这条轴闭嘴**。

    调用方据此分流：exit != 0 → 报故障（exit 2，FAIL）；exit == 0 但解析不到
    → 报「格式变了/没跑过」（exit 3，SKIP）。
    """
    proc = subprocess.run(["mutmut", "results", "--all", "true"],
                          capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=300)
    out: dict[str, str] = {}
    for line in (proc.stdout or "").splitlines():
        m = RESULT_RE.match(line.strip())
        if not m:
            continue
        status = m.group("status").strip()
        # `no tests` 里带空格；其余单词。只收已知状态，防止把表头当数据。
        if status in STATUSES:
            out[m.group("name")] = status
    return out, proc.returncode


def diff_of(name: str) -> tuple[str, str]:
    """取某个变异体的改动（- 行 / + 行）。取不到返回空串。"""
    try:
        proc = subprocess.run(["mutmut", "show", name], capture_output=True,
                              text=True, encoding="utf-8", errors="replace",
                              timeout=120)
    except subprocess.SubprocessError:
        return "", ""
    old = new = ""
    for line in (proc.stdout or proc.stderr or "").splitlines():
        if line.startswith("---") or line.startswith("+++"):
            continue
        if line.startswith("-") and not old:
            old = line[1:].strip()
        elif line.startswith("+") and not new:
            new = line[1:].strip()
        if old and new:
            break
    return old, new


def classify(old: str, new: str) -> str:
    """给存活变异体贴一个粗略标签，方便人快速扫读。

    注意：标签是**线索不是判决**。「STR」不等于「等价」——
    2026-12-23 实测过 `main` 的诊断串变异体里，`checked = 1` 是真实计数错误
    （不是字符串）。所以这里只做分组，最终是否等价仍由人/测试决定。
    """
    if not old and not new:
        return "UNKNOWN"
    if new == "None" or new == "":
        return "TRUNCATED"          # 被改成 None / 空 → 几乎总是真缺陷
    if "XX" in new and new.replace("XX", "") == old.replace("XX", ""):
        return "STR_WRAPPED"        # mutmut 的两头加 XX
    if old.lower() == new.lower() and old != new:
        return "STR_CASE"           # 仅大小写
    if any(q in old for q in "\"'") and any(q in new for q in "\"'"):
        return "STR_LITERAL"        # 字符串字面量内部改动
    return "CODE"                   # 触及表达式/分支 → 优先人工判断


def report(names: dict[str, str]) -> dict:
    counts = collections.Counter(names.values())
    killed = counts.get("killed", 0)
    survived = counts.get("survived", 0)
    denom = killed + survived
    rate = (killed / denom) if denom else 0.0

    grouped: dict[str, list[dict]] = collections.defaultdict(list)
    for name, status in sorted(names.items()):
        if status != "survived":
            continue
        old, new = diff_of(name)
        kind = classify(old, new)
        fn = name.split(".x_")[-1].split("__")[0] if ".x_" in name else name
        grouped[kind].append({"name": name, "function": fn,
                              "old": old, "new": new})
    return {"counts": dict(counts), "killed": killed, "survived": survived,
            "kill_rate": round(rate, 4), "survivors_by_kind": grouped}


def load_baseline() -> float | None:
    if not BASELINE.is_file():
        return None
    try:
        return float(json.loads(BASELINE.read_text(encoding="utf-8"))["kill_rate"])
    except (KeyError, ValueError, json.JSONDecodeError):
        return None


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--check", action="store_true",
                    help="击杀率低于基线则 exit 1")
    ap.add_argument("--write-baseline", action="store_true",
                    help="把本次击杀率写成新基线（需人工确认后使用）")
    args = ap.parse_args(argv[1:])

    if not mutmut_available():
        print("mutation_report: mutmut 不可用", file=sys.stderr)
        return 2

    names, mm_rc = collect()
    if mm_rc != 0:
        # 基础设施故障（实测：缓存缺失时 `mutmut results` exit=1 + traceback）。
        # 这一支**不能**和「解析不到结果」混成同一条 SKIP —— 前者要人去看看
        # mutmut 本身，后者要人去看看上游输出格式（§6.2.1.3 同一形态）。
        print(f"mutation_report: `mutmut results` 自身失败（exit={mm_rc}），"
              f"不是「还没跑过」。先确认 mutmut 可用，再跑 `mutmut run`。",
              file=sys.stderr)
        return 2
    if not names:
        # fail-closed：解析不到任何结果时不能报「全绿」
        print("mutation_report: 未解析到任何变异体结果。"
              "先在项目根跑 `mutmut run`；若已跑过，说明 mutmut 输出格式变了。",
              file=sys.stderr)
        return 3

    data = report(names)
    data["baseline"] = load_baseline()

    if args.write_baseline:
        BASELINE.parent.mkdir(parents=True, exist_ok=True)
        BASELINE.write_text(json.dumps(
            {"kill_rate": data["kill_rate"], "killed": data["killed"],
             "survived": data["survived"],
             "note": "由 scripts/mutation_report.py --write-baseline 写入；"
                     "只在人工确认击杀率提升是有意为之之后更新。"},
            ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"基线已写入 {BASELINE}", file=sys.stderr)

    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        c = data["counts"]
        print(f"变异体总数 {sum(c.values())}：{c}")
        print(f"击杀率 {data['killed']}/{data['killed']+data['survived']}"
              f" = {data['kill_rate']:.1%}"
              f"（基线 {data['baseline'] if data['baseline'] is not None else '未设'}）")
        print()
        for kind, rows in sorted(data["survivors_by_kind"].items()):
            print(f"── {kind} ({len(rows)})")
            show = rows if kind in ("CODE", "TRUNCATED", "UNKNOWN") else rows[:3]
            for r in show:
                print(f"   {r['function']:24} {r['old'][:56]}")
                print(f"   {'':24} → {r['new'][:56]}")
            if len(rows) > len(show):
                print(f"   … 其余 {len(rows)-len(show)} 条同型，省略")
            print()

    if args.check:
        base = data["baseline"]
        if base is None:
            print("mutation_report: 无基线，无法判定回归（先 --write-baseline）",
                  file=sys.stderr)
            return 3
        if data["kill_rate"] + 1e-9 < base:
            print(f"mutation_report: 击杀率回归 {data['kill_rate']:.1%} < 基线 {base:.1%}",
                  file=sys.stderr)
            return 1
        print(f"mutation_report: 击杀率 {data['kill_rate']:.1%} ≥ 基线 {base:.1%}",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
