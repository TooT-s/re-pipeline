#!/usr/bin/env python
"""层 3 Spec 轴闸门：diff 是否覆盖了需求**每一条**，输出覆盖矩阵。

═══════════ 这一轴为什么必须独立成闸门 ═══════════

Standards 轴问「代码合不合规范」，行为轴问「行为对不对」，两轴都不问
**「需求是不是被完整做了」**。一个 PR 可以既规范、行为也对，却只实现了需求
的三分之一 —— 而且测试全绿，因为没人给「没实现的部分」写测试。

Spec 轴的做法是**逐条核对并输出覆盖矩阵**，不是给一个总分：每条需求一行
（covered=yes/partial/no），任一 required 条目不 covered 就拦。这样报告能直接
回答「哪一条没做」，而不是「评分 72」。

═══════════ 需求从哪来（三条入口，缺一即 exit 2）═══════════

  * `--spec-file <file>`   —— 本机/CI 里先落盘的需求文本（CI 从 PR body 取）；
  * `--spec-text "..."`    —— 直接给；
  * 两者都给 → 拼起来（PR body + 补充说明）。

**没有需求输入时 exit 2，绝不放行**：空需求集会让覆盖矩阵「覆盖 0 条、0 条未覆盖」
→ 真空绿。这是本闸门最容易变成一盏永远绿的灯的地方，所以它是一个显式的
fail-closed 分支（有判据守着）。

═══════════ 判决契约 ═══════════

    {
      "schema": "pipeline.spec/v1",
      "verdict": "ship" | "block",
      "requirements": [
        {"id": "R1", "covered": "yes"|"partial"|"no",
         "severity": "blocker"|"major"|"minor"|"medium"|"low",
         "path": "scripts/x.py", "line": 12}
      ]
    }

只读 `schema` / `verdict` / `requirements[].{id,covered,severity,path,line}`。
不读任何自然语言字段（`notes`/`summary`/`reason`/`message`/`content`）。

三条额外的 fail-closed（都是「真空绿」的形态，逐一守住）：

  1. `requirements` 为空数组 → exit 2（覆盖 0 条证明不了任何事）；
  2. `covered` 出现枚举外的值 → exit 2（不认识就不猜）；
  3. 一条 `covered="no"` 的 severity 若模型标成 minor 而 verdict=ship →
     照 severity 判（放行），但把该行打进证据 —— 等级是模型声明的，
     闸门不替它加严；反过来 verdict=block 却无任何非 covered 条目 → 判拦截
     （`judge_consistency` 已覆盖）。

═══════════ 退出码 ═══════════

  0 = 通过（无超阈值未覆盖条目）
  1 = 拦截（有超阈值未覆盖条目 / 模型判 block / 自相矛盾）
  2 = 无法判定（无需求输入 / 端点不可达 / schema 不认识 / JSON 坏 / 参数错 /
      requirements 为空 / covered 枚举外）

与 `gate_judge.py`、`gate_ocr.py` 同一套 0/1/2 语义（见 AGENTS.md §6.5）。
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import llm_gate as G

KNOWN_SPEC_SCHEMAS = {"pipeline.spec/v1"}
COVERED_VALUES = {"yes", "partial", "no"}

MAX_DIFF_BYTES = 120_000
MAX_FILES = 40

REQ_KEYS = {"id", "covered", "path", "line"}

WHO = "gate_spec"

SYSTEM = """你是需求覆盖审查者（Spec 轴）。你不判代码风格，也不判实现是否优雅，
只判一件事：**需求逐条有没有被这次改动覆盖**。

输入给你：需求文本（PR 描述或规格），以及这次改动的 diff。

做法：
1. 把需求文本拆成一条条**可检查的**需求，给每条一个短 id（R1, R2, ...）。
   不要把同一条拆成两条，也不要合并两条。
2. 每条判断 covered：
   - "yes"      = diff 里有明确实现或明确测试证明它被做了；
   - "partial"  = 做了一部分（说清缺哪部分才叫部分，但只写在你的思考里，别输出）；
   - "no"       = diff 里找不到它被做的证据。
3. 每条给 severity（未覆盖时这条有多严重）：
   blocker = 核心行为缺失/需求明确要求却完全没做
   major   = 重要部分缺失或只做了一半
   minor   = 边缘细节缺失
   medium  = 可选增强未做
   low     = 措辞级
4. 只判需求文本里**真的写了**的要求。不要发明需求，不要因为「通常还要有 X」就
   判 no。

只输出一个 JSON 对象，不要任何其它文字：
{"schema":"pipeline.spec/v1","verdict":"ship"|"block",
 "requirements":[{"id":"R1","covered":"yes|partial|no","severity":"...",
                  "path":"（可选，最相关的文件）","line":0}]}

requirements 必须**至少一条**（需求文本非空却给空数组，等于拒绝工作）。
全部 covered="yes" 时 verdict 用 "ship"。"""


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def collect_diff(root: Path, from_ref: str, to_ref: str) -> tuple[str, list[str], bool]:
    """与 gate_judge 同一实现口径（各自独立，避免共用件的隐式耦合）。"""
    p = subprocess.run(["git", "diff", "--name-only", f"{from_ref}..{to_ref}"],
                       cwd=str(root), capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    if p.returncode != 0:
        raise G.Undecidable(
            f"git diff --name-only {from_ref}..{to_ref} 失败（exit {p.returncode}）；"
            f"ref 可能不存在（浅克隆要 fetch 两端）: {(p.stdout or '')[:200]}")
    files = [ln for ln in p.stdout.splitlines() if ln.strip()]
    if not files:
        return "", [], False
    selected, truncated = files[:MAX_FILES], len(files) > MAX_FILES
    d = subprocess.run(["git", "diff", "--no-color", "--unified=1",
                        f"{from_ref}..{to_ref}", "--", *selected],
                       cwd=str(root), capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    if d.returncode != 0:
        raise G.Undecidable(f"git diff 失败（exit {d.returncode}）: {(d.stdout or '')[:200]}")
    diff = d.stdout
    if len(diff) > MAX_DIFF_BYTES:
        diff, truncated = diff[:MAX_DIFF_BYTES], True
    return diff, files, truncated


def build_messages(spec: str, diff: str, files: list[str], truncated: bool) -> list[dict]:
    parts = ["需求文本：", "```", spec[:20000], "```", "",
             f"改动文件 {len(files)} 个："]
    parts += [f"- {f}" for f in files[:MAX_FILES]]
    parts += ["", "diff：", "```diff", diff, "```"]
    if truncated:
        parts.append("\n注意：diff 已截断。看不到证据的需求判 partial 或 no，"
                     "不要假设已实现。")
    return [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": "\n".join(parts)}]


def decide(obj: dict, threshold: int) -> list[str]:
    """判决入口（无网络）。真空绿三条 fail-closed 都在这里。"""
    schema = G.require_schema(obj, KNOWN_SPEC_SCHEMAS, WHO)
    verdict = G.require_verdict(obj, WHO)

    reqs = obj.get("requirements")
    if not isinstance(reqs, list):
        raise G.Undecidable(f"{WHO}: 缺 requirements 数组（契约要求必须有）")
    if not reqs:
        # 真空绿：需求非空却覆盖 0 条。这不是通过，是拒绝工作。
        raise G.Undecidable(
            f"{WHO}: requirements 是空数组 —— 覆盖 0 条需求证明不了任何事"
            "（真空绿），判无法判定而不是通过")

    uncovered: dict[int, int] = {}
    covered_n = 0
    rows: list[str] = []
    for i, item in enumerate(reqs):
        if not isinstance(item, dict):
            raise G.Undecidable(f"{WHO}: 第 {i} 条不是对象")
        cov = item.get("covered")
        if not isinstance(cov, str) or cov.strip().lower() not in COVERED_VALUES:
            raise G.Undecidable(
                f"{WHO}: 第 {i} 条 covered={cov!r} 不在 {sorted(COVERED_VALUES)}")
        cov = cov.strip().lower()
        sev = item.get("severity") or "medium"
        if not isinstance(sev, str) or sev.strip().lower() not in G.SEVERITY_RANK:
            raise G.Undecidable(
                f"{WHO}: 第 {i} 条 severity={sev!r} 不在 {sorted(G.SEVERITY_RANK)}")
        rank = G.SEVERITY_RANK[sev.strip().lower()]
        rid = item.get("id")
        rid_s = rid if isinstance(rid, str) and rid else f"#{i}"
        if cov == "yes":
            covered_n += 1
        else:
            uncovered[rank] = uncovered.get(rank, 0) + 1
        bits = [rid_s, f"covered={cov}", f"severity={sev.strip().lower()}"]
        pth = item.get("path")
        if isinstance(pth, str) and pth:
            bits.append(f"path={pth}")
        ln = item.get("line")
        if isinstance(ln, int) and ln:
            bits.append(f"line={ln}")
        rows.append(" ".join(bits))

    # 一致性：用「未覆盖条目」的分级去比阈值。covered=yes 的 severity 不参与判定
    # （它表示「如果没做会有多严重」，已经做了就不再是风险）。
    G.judge_consistency(verdict, uncovered, threshold, WHO)
    head = [f"schema={schema} verdict={verdict} 需求 {len(reqs)} 条，"
            f"covered=yes {covered_n} 条，未覆盖 {len(reqs) - covered_n} 条",
            f"未覆盖分级：{G._fmt(uncovered) if uncovered else '（无）'}"]
    return head + rows[:40]


def main(argv: list[str]) -> int:
    _configure_stdio()
    ap = argparse.ArgumentParser(
        description="层 3 Spec 轴闸门（逐条覆盖矩阵，不是总评分）")
    ap.add_argument("--from", dest="from_ref", required=False, default="", metavar="REF",
                    help="范围起点（PR 的 base.sha）")
    ap.add_argument("--to", dest="to_ref", default="HEAD", metavar="REF",
                    help="范围终点（默认 HEAD）")
    ap.add_argument("--spec-file", default="", metavar="FILE",
                    help="需求文本文件（CI 里由 PR body 落盘）")
    ap.add_argument("--spec-text", default="", help="需求文本（直接给）")
    ap.add_argument("--max-allowed", default=None,
                    help=f"允许的最高未覆盖等级（默认 {G.DEFAULT_MAX_ALLOWED}"
                         " = 拦 major+blocker）")
    ap.add_argument("--root", default=".", help="仓库根（默认当前目录）")
    ap.add_argument("--decide-only", action="store_true",
                    help="不发请求：从 stdin 读一个 JSON 对象直接判决")
    ap.add_argument("--dry-run", action="store_true",
                    help="只收集范围/需求摘要，不发请求")
    args = ap.parse_args(argv)

    root = Path(args.root).resolve()

    # 需求文本先拼起来（decide-only 不需要它，但真跑必须有）。
    spec_parts = []
    if args.spec_text.strip():
        spec_parts.append(args.spec_text.strip())
    if args.spec_file:
        p = Path(args.spec_file)
        try:
            spec_parts.append(p.read_text(encoding="utf-8", errors="replace").strip())
        except OSError as e:
            print(f"{WHO}: 读不到 --spec-file {p}: {e}", file=sys.stderr)
            return G.EXIT_UNDECIDABLE
    spec = "\n\n".join(x for x in spec_parts if x)

    if args.decide_only:
        try:
            threshold = G.max_allowed_rank(args.max_allowed or G.DEFAULT_MAX_ALLOWED)
            try:
                obj = json.loads(sys.stdin.read() or "{}")
            except json.JSONDecodeError as e:
                # 同 gate_judge：坏 JSON 走 exit 2，不许冒成 traceback（未捕获异常
                # 的退出码也是非零，会被误读成「拦了」）。
                raise G.Undecidable(f"stdin 不是 JSON: {e}") from None
            if not isinstance(obj, dict):
                raise G.Undecidable("stdin 不是 JSON 对象")
            lines = decide(obj, threshold)
        except G.Undecidable as e:
            print(f"{WHO}: 无法判定（exit 2）", file=sys.stderr)
            print(f"  {e}", file=sys.stderr)
            return G.EXIT_UNDECIDABLE
        except G.Blocked as e:
            print(f"{WHO}: 拦截（exit 1）")
            print(f"  {e}")
            return G.EXIT_BLOCK
        G.report(f"{WHO}: 通过（exit 0）", lines)
        return G.EXIT_OK

    if not args.from_ref:
        print(f"{WHO}: 缺少 --from —— Spec 轴必须有范围", file=sys.stderr)
        return G.EXIT_UNDECIDABLE
    if not spec:
        # 最容易变成永远绿的灯的分支：没有需求 → 覆盖矩阵毫无内容。
        print(f"{WHO}: 没有需求输入（--spec-file / --spec-text 都空）→ 无法判定"
              f"（exit 2）。空需求集会让「覆盖 0 条、0 条未覆盖」真空绿，"
              f"所以这是 fail-closed，不是通过。", file=sys.stderr)
        return G.EXIT_UNDECIDABLE

    try:
        threshold = G.max_allowed_rank(args.max_allowed or G.DEFAULT_MAX_ALLOWED)
        diff, files, truncated = collect_diff(root, args.from_ref, args.to_ref)
    except G.Undecidable as e:
        print(f"{WHO}: 无法判定（exit 2）", file=sys.stderr)
        print(f"  {e}", file=sys.stderr)
        return G.EXIT_UNDECIDABLE

    if not files:
        G.report(f"{WHO}: 通过（exit 0）",
                 [f"范围 {args.from_ref}..{args.to_ref} 无文件改动 —— 但需求非空，"
                  f"「无改动」与「需求已满足」不是一回事：请确认这个 PR 是否漏了实现"])
        return G.EXIT_OK

    if args.dry_run:
        G.report(f"{WHO}(dry-run): 通过（exit 0）",
                 [f"范围 {args.from_ref}..{args.to_ref}：{len(files)} 个文件",
                  f"需求文本 {len(spec)} 字符（{spec.count(chr(10)) + 1} 行）",
                  f"diff {len(diff)} 字节，截断={truncated}，阈值 rank={threshold}",
                  "（dry-run 不发请求，不构成判决）"])
        return G.EXIT_OK

    try:
        cfg = G.endpoint_config()
        obj = G.chat_json(build_messages(spec, diff, files, truncated), cfg)
        lines = decide(obj, threshold)
    except G.Undecidable as e:
        print(f"{WHO}: 无法判定（exit 2）", file=sys.stderr)
        print(f"  {e}", file=sys.stderr)
        return G.EXIT_UNDECIDABLE
    except G.Blocked as e:
        print(f"{WHO}: 拦截（exit 1）")
        print(f"  {e}")
        return G.EXIT_BLOCK

    if truncated:
        lines.append("验证等级 bounded：diff 已截断，未见部分未被判过")
    G.report(f"{WHO}: 通过（exit 0）", lines)
    return G.EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
