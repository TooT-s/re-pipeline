#!/usr/bin/env python
"""层 3 行为轴闸门：判「改动真的做到它说要做的事吗」，不是「测试绿了吗」。

═══════════ 这一轴在补什么 ═══════════

层 3 原有两轴：
  * Standards 轴（`scripts/gate_ocr.py`）—— 代码是否符合本仓库规范；
  * Spec 轴（`scripts/gate_spec.py`）—— diff 是否覆盖需求每一条。

**两轴都判不到的一件事**：测试全绿，但测试本身是摆设（只断言 True、把失败标
skip、测的是自己 mock 出来的东西）。AGENTS.md §6.7-1 把「摆设测试」列为禁止项，
而 2026-12-23 的台账里它**没有任何自动化拦截**，只能靠人工 —— 本闸门就是把它
变成一个可执行判据的那一层。

═══════════ 与 100x judge 的关系（如实记录能力边界）═══════════

任务书把行为轴指定为「100x judge」。实测（2026-12-28）：

  * `100x` CLI 存在（0.1.10），`100x doctor` 0 fail，judge 已配
    `deepseek-v4.1-flash via workbuddy`；
  * 但 `review.command` 是 **null** —— judge 走的是**桌面 agent app 的 subagent
    工具**（workbuddy 驱动），不是可独立执行的命令；
  * 且 `100x review-run` 自述「macOS and Linux, or WSL on Windows」，而
    GitHub 的 `windows-latest` runner 没有 WSL。

**结论**：100x judge **无法在 GitHub Actions 里运行**，这不是缺配置，是能力
边界。所以本闸门是行为轴的 **CI 可执行版**：同一轴、同一判据（行为是否真的对、
测试是否摆设），用同一份模型端点把判决变成 0/1/2。本机仍可用 100x judge
做更重的轮次审查（它有多轮、triage、grind），本闸门不替代它，只保证这一轴在
**合并前**有人守 —— 一轴不进 CI 就等于没有。

═══════════ 判决契约（自己声明的 schema，只读声明式字段）═══════════

模型必须返回一个 JSON 对象：

    {
      "schema": "pipeline.judge/v1",
      "verdict": "ship" | "block",
      "findings": [
        {"severity": "blocker"|"major"|"minor"|"medium"|"low",
         "axis": "behaviour" | "test-quality",
         "path": "scripts/x.py", "line": 12}
      ]
    }

本闸门**只读** `schema` / `verdict` / `findings[].severity` /
`findings[].axis` / `findings[].path` / `findings[].line`。
**不读**任何自然语言字段（`notes` / `summary` / `reason` / `message` / `content`）——
它们措辞会变，换模型即失效（§6.7-6 例外条款第 1 条，由
`tmp/probe_llm_gate_fields.py` 用 AST 守着）。

═══════════ 退出码（与 §6.2.1 的 1/2 语义一致）═══════════

  0 = 通过（无超阈值发现）
  1 = 拦截（有超阈值发现 / 模型判 block / 判决与明细自相矛盾）
  2 = 无法判定（端点不可达或配额耗尽 / schema 不认识 / JSON 坏 / 参数错 /
      给了范围却拿不到 diff）

**2 绝不合并成 0**：这一轴没跑成时 PR 应当红，但红的原因要能分辨 —— 1 去改代码，
2 去修端点。

═══════════ 方差（必须承认，别拿重跑当修好）═══════════

LLM 判官不是可复现判决。本闸门做的降方差措施：
  * `temperature=0`；
  * 判决只由**枚举字段**构成，不由文案构成；
  * 阈值默认 `medium` → 只拦 major/blocker，minor/medium 只打印。

残余方差无法消除。**重跑到绿 = 拆闸门**（案例法第 14 条）：一条 blocker/major
要由人 triage —— 要么改代码，要么在本文件顶部的「已知误判」里留下理由并改判据。
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import llm_gate as G

KNOW_JUDGE_SCHEMAS = {"pipeline.judge/v1"}

# 单次送审的 diff 上限。超了就截断并**在证据行里写明截断**（验证等级 bounded）。
MAX_DIFF_BYTES = 120_000
MAX_FILES = 40

# findings 里允许被当作证据行打印的键（也是探针的白名单口径）。
FINDING_KEYS = {"axis", "path", "line"}

WHO = "gate_judge"

SYSTEM = """你是代码行为审查者（行为轴），不是规范审查者。规范由另一个闸门负责。

判两件事，只判这两件：

1. behaviour：改动是否真的做到它声称要做的事？看 diff 的实际逻辑与它的意图
   （提交信息、注释、函数名、测试期望）。指出会让功能出错的具体位置。
   不要提风格、命名、格式、文档措辞 —— 那些不属于本轴。

2. test-quality：本 diff 新增或修改的测试**是不是摆设**。摆设的判据是：
   - 只断言 True / 常量 / 自己刚 mock 出来的值；
   - 断言的是实现细节而不是行为（改了实现就红、改了行为不红）；
   - 把失败标 skip / xfail 来让 CI 绿；
   - 没有断言（只调用不验证）；
   - 测的分支与本次改动无关（零覆盖本次改动）。
   一条测试「在植入错误时不会失败」就是摆设。

严重级别：
  blocker = 功能会错，或测试是摆设而它保护的正是本次改动
  major   = 明显行为偏差，或测试几乎无判别力
  minor   = 可疑但不确定
  medium  = 提示
  low     = 风格性风险

只输出一个 JSON 对象，不要任何其它文字：
{"schema":"pipeline.judge/v1","verdict":"ship"|"block",
 "findings":[{"severity":"...","axis":"behaviour"|"test-quality","path":"...","line":N}]}
没有发现时 findings 用空数组、verdict 用 "ship"。不确定就用 minor，不要为了
显得严格而虚构发现。"""


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _git(args: list[str], cwd: Path) -> tuple[int, str]:
    p = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True,
                       text=True, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout


def collect_diff(root: Path, from_ref: str, to_ref: str) -> tuple[str, list[str], bool]:
    """取范围 diff。返回 (diff 文本, 文件清单, 是否被截断)。

    范围为空 → 返回空 diff（调用方判「无待审改动」，exit 0 并留痕）。
    ref 不存在 → 抛 Undecidable（参数错，不是「没改动」）。
    """
    rc, out = _git(["diff", "--name-only", f"{from_ref}..{to_ref}"], root)
    if rc != 0:
        # 区分「ref 不认识」与「没有差异」：前者 rc!=0，后者 rc==0 且空输出。
        raise G.Undecidable(
            f"git diff --name-only {from_ref}..{to_ref} 失败（exit {rc}）；"
            f"ref 可能不存在（浅克隆要 fetch 两端）: {out[:200]}")
    files = [ln for ln in out.splitlines() if ln.strip()]
    if not files:
        return "", [], False

    selected, truncated = files[:MAX_FILES], len(files) > MAX_FILES
    rc, diff = _git(["diff", "--no-color", "--unified=1", f"{from_ref}..{to_ref}",
                     "--", *selected], root)
    if rc != 0:
        raise G.Undecidable(f"git diff 失败（exit {rc}）: {diff[:200]}")
    if len(diff) > MAX_DIFF_BYTES:
        diff = diff[:MAX_DIFF_BYTES]
        truncated = True
    return diff, files, truncated


def build_messages(diff: str, files: list[str], evidence: str,
                   truncated: bool) -> list[dict]:
    parts = [f"改动文件 {len(files)} 个：", *(f"- {f}" for f in files[:MAX_FILES])]
    if len(files) > MAX_FILES:
        parts.append(f"- …（另有 {len(files) - MAX_FILES} 个未列出）")
    parts.append("")
    if evidence.strip():
        parts += ["构建/测试证据（节选）：", evidence[:6000], ""]
    else:
        parts.append("（没有提供构建/测试证据；按 diff 与可见测试判。）")
    parts += ["diff：", "```diff", diff, "```"]
    if truncated:
        parts.append("\n注意：diff 已被截断（文件数或字节数上限）。若结论依赖未见"
                     "部分，请只报你能看到的问题，并把不确定的判为 minor。")
    return [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": "\n".join(parts)}]


def decide(obj: dict, threshold: int) -> list[str]:
    """判决入口（无网络，可被 --decide-only 与契约测试直接调用）。

    返回证据行；是否拦由抛 Blocked 表达。
    """
    schema = G.require_schema(obj, KNOW_JUDGE_SCHEMAS, WHO)
    verdict = G.require_verdict(obj, WHO)
    findings = obj.get("findings")
    if findings is None:
        findings = []
    counts, lines = G.count_findings(findings, WHO, FINDING_KEYS)
    G.judge_consistency(verdict, counts, threshold, WHO)
    head = [f"schema={schema} verdict={verdict} findings={len(findings)}",
            f"分级：{G._fmt(counts) if counts else '（无发现）'}"]
    return head + lines[:20]


def main(argv: list[str]) -> int:
    _configure_stdio()
    ap = argparse.ArgumentParser(
        description="层 3 行为轴闸门（行为是否真的对 + 测试是否摆设）")
    ap.add_argument("--from", dest="from_ref", default="", metavar="REF",
                    help="范围起点（PR 的 base；CI 传 base.sha）")
    ap.add_argument("--to", dest="to_ref", default="HEAD", metavar="REF",
                    help="范围终点（默认 HEAD）")
    ap.add_argument("--evidence", default="", metavar="FILE",
                    help="构建/测试证据文件（pytest 摘要等），给判官当上下文")
    ap.add_argument("--max-allowed", default=None,
                    help=f"允许的最高等级（默认 {G.DEFAULT_MAX_ALLOWED} = 拦 major+blocker）")
    ap.add_argument("--root", default=".", help="仓库根（默认当前目录）")
    ap.add_argument("--decide-only", action="store_true",
                    help="不发请求：从 stdin 读一个 JSON 对象直接判决"
                         "（契约测试与人工复核用；这是**无网络**路径）")
    ap.add_argument("--dry-run", action="store_true",
                    help="只收集范围与 diff 摘要，不发请求")
    args = ap.parse_args(argv)

    root = Path(args.root).resolve()

    if args.decide_only:
        try:
            threshold = G.max_allowed_rank(args.max_allowed or G.DEFAULT_MAX_ALLOWED)
            try:
                obj = json.loads(sys.stdin.read() or "{}")
            except json.JSONDecodeError as e:
                # stdin 坏 JSON 必须走 exit 2，不能让解析异常冒成 traceback：
                # 未捕获异常的退出码也是非零，会被读成「拦了」，而实际是闸门崩了。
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
        print(f"{WHO}: 缺少 --from —— 行为轴必须有范围（不许对空集合判通过）",
              file=sys.stderr)
        return G.EXIT_UNDECIDABLE

    try:
        threshold = G.max_allowed_rank(args.max_allowed or G.DEFAULT_MAX_ALLOWED)
        diff, files, truncated = collect_diff(root, args.from_ref, args.to_ref)
    except G.Undecidable as e:
        print(f"{WHO}: 无法判定（exit 2）", file=sys.stderr)
        print(f"  {e}", file=sys.stderr)
        return G.EXIT_UNDECIDABLE

    if not files:
        # 空范围：没有待审改动。这不是「通过一次审查」，但闸门语义是
        # 「没有东西该被拦」，所以 0，并把「为什么是 0」打到证据行（同 gate_ocr）。
        G.report(f"{WHO}: 通过（exit 0）",
                 [f"范围 {args.from_ref}..{args.to_ref} 无文件改动 —— 无可判对象，"
                  f"非失败（不是「审过了」）"])
        return G.EXIT_OK

    if args.dry_run:
        G.report(f"{WHO}(dry-run): 通过（exit 0）",
                 [f"范围 {args.from_ref}..{args.to_ref}：{len(files)} 个文件",
                  f"diff {len(diff)} 字节，截断={truncated}",
                  f"阈值 rank={threshold}",
                  "（dry-run 不发请求，不构成判决）"])
        return G.EXIT_OK

    evidence = ""
    if args.evidence:
        p = Path(args.evidence)
        try:
            evidence = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            # 读不到证据文件 → 无法判定，不是「没有证据就少判一条」。
            print(f"{WHO}: 读不到 --evidence {p}: {e}", file=sys.stderr)
            return G.EXIT_UNDECIDABLE

    try:
        cfg = G.endpoint_config()
        obj = G.chat_json(build_messages(diff, files, evidence, truncated), cfg)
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
        lines.append("验证等级 bounded：diff 已截断（文件数或字节上限），"
                     "未见部分未被判过")
    G.report(f"{WHO}: 通过（exit 0）", lines)
    return G.EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
