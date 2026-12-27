#!/usr/bin/env python
"""层 3 Standards 轴闸门：把 ocr review 包成按严重级别判定的固定入口。

═══ 为什么需要这一层（2026-12-23 实测，这是本次审计最重要的发现之一）═══

`ocr review` **对发现的问题返回 exit 0**。实测：对一个含
`os.system("rm -rf /")`、`eval()`、`exec(x)`、读 `/etc/passwd` 的文件跑 review，
它报出 5 条评论（其中 2 条 severity=critical、2 条 high、1 条 medium），
**退出码是 0**。

`ocr review --help` 也印证了这一点：文档只承诺「操作失败返回非零」——
`--max-tokens-budget` 的说明写的是 "Operational failures ... exit non-zero"，
`--analysis` 的说明写的是 "incomplete Analysis warns without changing the
Review exit status"。也就是说退出码表达的是**这次审查跑完了没有**，不是
**代码有没有问题**。

后果：如果按 AGENTS.md §6.7-6「只依赖退出码」直接拿 `ocr review` 当层 3 闸门，
那个闸门**永远放行**。它会是一盏永远绿的灯 —— 比没有闸门更糟，因为它会让人
以为 Standards 轴在拦。

═══ 所以这一层的契约改用「结构化输出的固定字段」═══

§6.7-6 的原意是「不解析**人类可读文案**，因为换版本会变」。**结构化输出**是另一
回事：`--format json` 声明的 `manifest.schema_version` 就是它自己的版本契约。
本闸门只读三样东西，全都是**声明式的**，不是文案：

  1. `manifest.schema_version`   —— 不认识的 schema 直接 fail-closed（exit 2），
     绝不「读不懂就当通过」。
  2. `manifest.terminal_state`   —— 只认 `"complete"`；其它（failed/partial/…）
     一律 exit 1。唯一例外是 `"skipped"` **且** `manifest.coverage` 声明
     `selected == []`、`excluded` 非空且逐条 `exclude_reason == "unsupported_ext"`
     （= 范围内没有可审对象，2026-12-28 实测）。其余 skipped 一律 exit 1。
  3. `comments[].severity`       —— 分级计数，按阈值判定。

**不读** `comments[].content`（自然语言）、不读 `message`（文案）、不读
`summary.comments`（计数，可能与数组不一致）。这样 ocr 换措辞、换模型、
换语言都不影响本闸门；只有它改 schema 才会红，而那时**应该**红。

═══ 阈值 ═══

`--max-allowed` 的语义是「**允许的最高**等级」，比它更严重的一律拦。

  默认 `medium` → 拦 critical + high，放行 medium/low。

为什么默认不拦 medium：Standards 轴是**提交闸门**，要求它零 medium 会把仓库
逼到忽略闸门（§6.2.1.5「误报一次，人就学会忽略」）。medium/low 仍然打印出来
供人看，只是不阻断。

可用 `OCR_GATE_MAX_ALLOWED`（或 `--max-allowed`）调整，取值 critical / high /
medium / low / none：

  `none`     → 什么都拦（最严）
  `low`      → 拦 medium/high/critical
  `medium`   → 拦 high/critical（**默认**）
  `high`     → 只拦 critical
  `critical` → 什么都不拦（只有这条等于「只当报告用」）

**默认值即契约**：改它等于改闸门，必须同步契约测试与 AGENTS.md §6.2.1。

═══ 退出码 ═══

  0 = 通过（无超过阈值的发现；或本次改动没有可审文件 / coverage 证明
      terminal_state=skipped 是因为「没有可审对象」）
  1 = 拦截（有超过阈值的发现 / terminal_state 不是 complete（除上条）/ ocr 操作失败）
  2 = 无法判定（ocr 缺失、schema 不认识、JSON 解析失败、参数错）

**2 必须与 1 区分**：1 表示「代码有问题」，2 表示「闸门自己没法判断」。
把 2 混成 0 就是 §6.2.1.3 说的「把真故障压成通过」；混成 1 会让人去改一个
根本不坏的 diff。**两者都不许静默变成 0。**

═══ 已知限制（如实记录，不假装没有）═══

  1. 端点需要本地 marvis 桥（scripts/marvis-openai-bridge.mjs）在跑。桥不在时
     ocr 会失败 → 本闸门 exit 1。**这是有意的 fail-closed**：层 3 未生效就不该
     报绿。但要注意这与「发现了问题」的 exit 1 同码 —— 证据栏会写明是哪一类，
     人看得到，机器判定只看退出码（这是刻意的：机器不该去猜自然语言）。
  2. 上游风控是间歇的（约半数请求 403）。重试在 ocr 内部；重试耗尽后本闸门
     exit 1。同样无法与「真有问题」区分 —— 见上面第 1 条。
  3. 只审**staged** 文件（与 pre-commit / gate_semgrep.py 一致）。全仓存量审查
     走 /audit。

═══ 范围模式（层 3 CI 用，2026-12-26 加）═══

GitHub Actions 的 PR 检查要审「PR 的分支范围」，不是 staged 文件，所以多了
`--from <base-ref> [--to <head-ref>]`：这两个 flag 原样交给 `ocr review --from/--to`
（merge-base 模式，见 `ocr review --help`）。范围模式下：
  - 位置文件参数不再有意义 → 给了就 exit 2（不猜，不静默忽略）；
  - `--scan` 与范围模式互斥（层 3 vs 层 5）→ exit 2；
  - **不**走 `filter_reviewable`（哪些文件进了 diff 由 ocr 的 git 逻辑决定）。
退出码语义与文件模式完全一致（0/1/2）。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


def _configure_stdio() -> None:
    """stdout/stderr 一律 UTF-8。

    2026-12-26 CI 第二次跑（windows-latest）抓到：ocr review 跑了 11 分 48 秒
    之后的判决打印 `print(f"gate_ocr: {head}（exit {rc}）")` 在 cp1252 stdout 上
    抛 `UnicodeEncodeError: 'charmap' codec can't encode characters ...` ——
    判决还没打出来就 exit 1。本机 stdout 是 GBK 能编中文所以本地没暴露。

    输出流编码问题永远不能变成「闸门崩了」冒充「闸门拦了」。
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


# 严重级别的序。数字越大越严重；`none` 是「什么都不拦」的显式出口。
SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# 「允许的最高等级」默认值。语义：比它更严重的才拦。
#   medium → 拦 critical + high。
DEFAULT_MAX_ALLOWED = "medium"

# 认识的 schema 版本。**只列真的验证过能读的那些**；遇到别的版本 exit 2，
# 不猜、不降级。加新版本前先实测它的字段名，别照着旧版填。
KNOWN_SCHEMAS = {"ocr.run-manifest/v1"}

# 什么样的后缀值得送去审。与 lang_check 的 CODE_EXTS 保持同一族，但只留
# 「有语义、值得 LLM 读」的：.json/.tsv/.csv 这类数据文件送进去只会得到噪音。
REVIEWABLE = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs",
    ".java", ".kt", ".swift", ".rb", ".php", ".ps1", ".psm1",
    ".sh", ".bash", ".bend", ".yml", ".yaml",
}

EXIT_OK = 0
EXIT_BLOCK = 1
EXIT_UNDECIDABLE = 2


def find_ocr() -> str | None:
    """定位 ocr 可执行文件。Windows 上是 ocr.CMD，shutil.which 会处理 PATHEXT。"""
    return shutil.which("ocr")


def filter_reviewable(paths: list[str]) -> list[str]:
    """只留下值得送审的路径；不存在的路径直接忽略（不是错误，见 docstring）。"""
    out: list[str] = []
    for p in paths:
        f = Path(p)
        if not f.is_file():
            continue
        if f.suffix.lower() in REVIEWABLE:
            out.append(str(f))
    return out


def parse_manifest(payload: str) -> tuple[str | None, dict | None, str]:
    """从 ocr 的 stdout 里取出 JSON 对象。

    返回 (错误说明, 解析出的对象, 原始片段)。错误说明为 None 表示成功。

    为什么要自己找 JSON：ocr 会把进度行（`[ocr] ▶ code_comment`）写到 stderr，
    但实测在 `--format json` 下 stdout 也可能混进少量非 JSON 前缀（取决于
    audience）。稳妥做法是从第一个 `{` 起尝试解析到能成功为止，而不是假设
    「整个 stdout 是纯 JSON」。这并不是在解析文案 —— 只是在定位结构化载荷。
    """
    text = payload.strip()
    if not text:
        return "stdout 为空（ocr 可能只往 stderr 写了失败原因）", None, ""

    # 快路径：整段就是 JSON。
    # 必须检查是 dict：`json.loads("[{...}]")` 会成功返回 list，而下游
    # decide() 用 .get() 访问 —— 返回非 dict 会让它抛 AttributeError。
    # 2026-12-23 由 tmp/probe_gate_ocr_io.py 的 A8 抓出（原实现只 catch
    # JSONDecodeError，对「合法 JSON 但形状不对」无防护）。
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        pass
    else:
        if isinstance(obj, dict):
            return None, obj, text
        # 整段是合法 JSON 但不是对象（最常见：顶层数组）。
        # 这是**没见过的形状**，不许把数组里的第一个对象当成载荷 ——
        # 那等于对「上游把单次结果改成了结果列表」这件事装看不见。
        return (f"stdout 是合法 JSON 但顶层是 {type(obj).__name__} 而不是 object"
                f" —— 形状不认识，fail-closed"), None, text[:400]

    # 慢路径：从每个 `{` 起用 raw_decode 试着解一个对象出来。
    #
    # 这里必须用 raw_decode 而不是 json.loads(text[i:])：
    # 2026-12-23 `ocr scan` 自审时报的真缺陷（high/bug，gate_ocr.py:156）——
    # `json.loads` 要求整段都是 JSON，**尾随**的非 JSON 文本会让它抛
    # `Extra data`，于是「载荷完全合法、后面多了一行进度输出」被判成
    # 「找不到 JSON」→ exit 2。实测 `ocr scan` 的 stdout 就是这样：
    # `[ocr] ...` 进度行 + JSON + 可能还有别的尾巴。
    # raw_decode 只解前缀对象、忽略尾随字节，正合需要。
    dec = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch != "{":
            continue
        # 跳过「数组元素」：紧邻的（跳过空白后）前一字符是 `[` 时，
        # 这个 `{` 属于一个数组，不是顶层载荷。前缀文本里出现 `[` 不影响
        # 判断，因为只有**紧邻**的那个字符才被检查。
        j = i - 1
        while j >= 0 and text[j] in " \t\r\n":
            j -= 1
        if j >= 0 and text[j] == "[":
            continue
        try:
            obj, _end = dec.raw_decode(text[i:])
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            return None, obj, text[i:]
    return "stdout 里找不到可解析的 JSON 对象", None, text[:400]


def _skipped_is_empty_scope(coverage: object) -> bool:
    """terminal_state='skipped' 可放行 iff coverage 声明「没有任何可审对象」。

    2026-12-28 实测（PR #2，diff 只有 AGENTS.md / .tsv / changelog.md）：
      manifest.terminal_state == "skipped"
      manifest.coverage.selected == []
      manifest.coverage.excluded == [{"path": ..., "exclude_reason": "unsupported_ext"}, ...]
    放行依据是它**声明的 coverage**，不是 message 文案（"Review skipped: no
    items were selected." 属自然语言，本闸门不读）。任何一条不满足（selected
    非空 / excluded 空 / exclude_reason 未知或缺失）都 fail-closed —— 那意味着
    「它说没东西可审，但声明里还有别的状态」。
    """
    if not isinstance(coverage, dict):
        return False
    if coverage.get("selected") != []:
        return False
    excluded = coverage.get("excluded")
    if not isinstance(excluded, list) or not excluded:
        return False
    return all(isinstance(e, dict) and e.get("exclude_reason") == "unsupported_ext"
               for e in excluded)


def decide(obj: dict, max_allowed: str) -> tuple[int, list[str]]:
    """按输出的**声明字段** + severity 判定。返回 (退出码, 证据行)。

    `ocr` 的两个子命令给出**两种不同形状**的 JSON（2026-12-23 实测）：

      `review` → {"manifest": {"schema_version": "ocr.run-manifest/v1",
                               "terminal_state": "complete", ...},
                  "comments": [...]}
      `scan`   → {"status": "success", "comments": [...], ...}
                 （**没有** manifest / schema_version / terminal_state）

    两者对发现的问题**都返回 exit 0**（实测：review 对 2 critical + 2 high + 1 medium
    返回 0；scan 对 2 critical + 3 high 返回 0）。所以两个子命令都要经本闸门。

    形状识别用**声明字段的存在性**，不是猜：
      有 `manifest` 对象      → 按 review 形状（schema 白名单 + terminal_state）
      只有 `status` 字段      → 按 scan 形状（只认 status == "success"）
      两者都认不出            → exit 2，不猜

    两条路径都要求 `comments` 是数组、都按 `severity` 分级、都走同一个阈值。
    """
    lines: list[str] = []

    manifest = obj.get("manifest")
    if isinstance(manifest, dict):
        # ── review 形状 ──────────────────────────────────────────
        schema = manifest.get("schema_version")
        if schema not in KNOWN_SCHEMAS:
            return EXIT_UNDECIDABLE, [
                f"未知 schema_version={schema!r}，只认识 {sorted(KNOWN_SCHEMAS)}",
                "  遇到新版本先实测字段名再扩充 KNOWN_SCHEMAS —— 不猜、不降级",
            ]
        state = manifest.get("terminal_state")
        lines.append(f"形状=review schema={schema} terminal_state={state}")
        if state == "skipped" and _skipped_is_empty_scope(manifest.get("coverage")):
            # 2026-12-28 实测（PR #2，diff 里只有 .md/.tsv）：ocr review 返回
            # terminal_state="skipped"、message "Review skipped: no items were
            # selected."，manifest.coverage.selected == []，excluded 逐条
            # exclude_reason="unsupported_ext"。范围内没有可审对象不是失败；
            # 但放行必须由它**声明的 coverage** 证明，而不是凭 message 文案。
            exc = manifest["coverage"].get("excluded") or []
            lines.append(f"  无可审对象：coverage.selected=[]，{len(exc)} 个变更"
                         f"全被标 unsupported_ext —— terminal_state='skipped' 视为通过")
        elif state == "skipped":
            lines.append("terminal_state='skipped'，但 manifest.coverage 不能证明"
                         "「没有可审对象」（缺 coverage / selected 非空 / excluded 空 /"
                         " 未知 exclude_reason）—— fail-closed")
            return EXIT_BLOCK, lines
        elif state != "complete":
            lines.append(f"审查未完成（terminal_state={state!r}）—— fail-closed")
            return EXIT_BLOCK, lines
    elif "status" in obj:
        # ── scan 形状 ────────────────────────────────────────────
        # scan 没有 schema_version。它用 `status` 表达「跑完了没有」。
        # 只认 `success`；其它值（failed / partial / 未知）一律拦。
        # 这是把 scan 的契约**钉住**：它哪天换字段名，就会落到下面的 else 分支
        # 变成 exit 2，而不是静默放行。
        status = obj.get("status")
        lines.append(f"形状=scan status={status!r}")
        if status != "success":
            lines.append(f"扫描未成功（status={status!r}）—— fail-closed")
            return EXIT_BLOCK, lines
    else:
        return EXIT_UNDECIDABLE, [
            "输出既无 manifest 也无 status —— 认不出是 review 还是 scan，无法判定",
            "  不要猜；确认 ocr 版本后把新形状加进 decide() 并配探针",
        ]

    comments = obj.get("comments")
    if not isinstance(comments, list):
        return EXIT_UNDECIDABLE, lines + ["输出里没有 comments 数组 —— 无法计数"]

    # 数组里混进非对象 = 形状不认识 = 不许当「没有发现」。
    # 2026-12-23 `ocr scan` 自审时报的 high/bug（gate_ocr.py:258）：
    # 原实现对非 dict 元素 `continue`，于是 `comments: [null, "..."]` 会
    # 数出零条发现并返回 EXIT_OK —— 又一个 fail-open。
    # 这里改成整体 exit 2：不是「这些条目算 critical」（那是猜严重度），
    # 而是「这个数组的形状我没见过」，闸门应当说自己判断不了。
    bad_entries = [i for i, c in enumerate(comments) if not isinstance(c, dict)]
    if bad_entries:
        return EXIT_UNDECIDABLE, lines + [
            f"comments 里有 {len(bad_entries)} 个非对象元素"
            f"（下标 {bad_entries[:5]}{'…' if len(bad_entries) > 5 else ''}）"
            f" —— 形状不认识，fail-closed，不当作「没有发现」",
            "  上游可能把单条评论改成了别的编码；确认新形状后再扩充 decide()",
        ]

    # 分级计数。severity 缺失/未知一律按 critical 算（保守：宁可拦，不可放过）。
    # 判据：等级**严格高于** max_allowed 的才拦。max_allowed=medium → 拦 critical+high。
    counts: dict[str, int] = {}
    unknown = 0
    blocking: list[str] = []
    allowed_rank = SEVERITY_RANK[max_allowed]
    for c in comments:
        sev = str(c.get("severity") or "").lower()
        if sev not in SEVERITY_RANK:
            unknown += 1
            sev = "critical"  # 保守归类：未知等级当最严重
        counts[sev] = counts.get(sev, 0) + 1
        if SEVERITY_RANK[sev] > allowed_rank:
            path = c.get("path", "?")
            line = c.get("start_line", "?")
            blocking.append(f"{path}:{line} [{sev}] {str(c.get('category', ''))}")

    dist = " ".join(f"{k}={v}" for k, v in sorted(counts.items(), key=lambda kv: -SEVERITY_RANK[kv[0]]))
    lines.append(f"评论 {len(comments)} 条：{dist or '（无）'}"
                 + (f"，未知 severity {unknown} 条按 critical 计" if unknown else ""))
    if allowed_rank >= SEVERITY_RANK["critical"]:
        lines.append("阈值：max-allowed=critical → 不拦任何等级（报告模式）")
    else:
        lines.append(f"阈值：max-allowed={max_allowed} → 拦高于它的等级"
                     f"（即 {'/'.join(k for k, v in SEVERITY_RANK.items() if v > allowed_rank)}）")

    if blocking:
        lines.append(f"拦截 {len(blocking)} 条：")
        lines.extend(f"  - {b}" for b in blocking[:20])
        if len(blocking) > 20:
            lines.append(f"  …另有 {len(blocking) - 20} 条")
        return EXIT_BLOCK, lines

    lines.append("无超过阈值的发现")
    return EXIT_OK, lines


def main(argv: list[str]) -> int:
    _configure_stdio()
    ap = argparse.ArgumentParser(
        description="层 3 Standards 轴闸门（按 severity 判定，不靠 ocr 的退出码）")
    ap.add_argument("files", nargs="*", help="要审的文件（通常是 pre-commit 传的 staged 文件）")
    ap.add_argument("--background", "-b", default="",
                    help="给审查者的业务上下文")
    ap.add_argument("--scan", action="store_true",
                    help="用 `ocr scan`（存量全文件扫描，层 5 周期审计）而不是 `ocr review`"
                         "（diff 审查，层 3 PR 级）。两者 JSON 形状不同，decide() 按声明字段区分")
    ap.add_argument("--from", dest="from_ref", default="", metavar="REF",
                    help="配 review 用：起点 ref（PR 的 base 分支），透传给 `ocr review --from`"
                         "（merge-base 范围审查，层 3 CI 用）")
    ap.add_argument("--to", dest="to_ref", default="", metavar="REF",
                    help="配 review 用：终点 ref（PR 的 head）；省略时 ocr 默认 HEAD")
    ap.add_argument("--path", action="append", default=[], metavar="PATH",
                    help="配 --scan 用：要扫的 repo-relative 路径（可重复，也可用位置参数）；"
                         "不给就扫全仓。目录可以，不做后缀过滤")
    ap.add_argument("--max-allowed", default=None,
                    help=f"允许的最高等级；比它更严重的才拦"
                         f"（默认取 OCR_GATE_MAX_ALLOWED 或 {DEFAULT_MAX_ALLOWED} = 拦 critical+high）")
    ap.add_argument("--dry-run", action="store_true",
                    help="只打印将要执行的命令与过滤结果，不真跑 ocr")
    args = ap.parse_args(argv)

    range_mode = bool(args.from_ref or args.to_ref)
    if range_mode and args.scan:
        print("gate_ocr: --from/--to 只用于 review（层 3）；与 --scan（层 5）同用无法判定",
              file=sys.stderr)
        return EXIT_UNDECIDABLE
    if range_mode and args.files:
        print("gate_ocr: 范围模式（--from/--to）不接受位置文件参数 —— "
              "审哪些文件由 ocr 按 git diff 决定", file=sys.stderr)
        return EXIT_UNDECIDABLE

    max_allowed = (args.max_allowed
                   or os.environ.get("OCR_GATE_MAX_ALLOWED")
                   or DEFAULT_MAX_ALLOWED).lower()
    if max_allowed not in SEVERITY_RANK:
        print(f"gate_ocr: 无效的 --max-allowed={max_allowed!r}；"
              f"可选 {sorted(SEVERITY_RANK)}", file=sys.stderr)
        return EXIT_UNDECIDABLE

    # --scan 时 files 是「要扫哪些路径」（repo-relative），可以是目录；
    # 不给就扫全仓。此时不做 REVIEWABLE 后缀过滤 —— 那是 review 的语义
    # （diff 里只挑代码审），scan 本来就是扫存量。
    if args.scan:
        # 位置参数与 --path 都收（`gate_ocr.py --scan --path x` 和
        # `gate_ocr.py --scan x` 等价），省得调用方猜哪种写法。
        targets = list(args.files) + list(args.path)
    elif range_mode:
        # 范围由 git diff 决定；这里没有「待送审文件清单」。
        targets = []
    else:
        targets = filter_reviewable(args.files)
        if not targets:
            # 本次改动没有可审代码（例如只改 .md）。这不是参数错误，也不是通过
            # 一次真审查 —— 但闸门的语义是「没有东西该被拦」，所以 0，并留痕。
            print(f"gate_ocr: 本次 {len(args.files)} 个文件里没有可审代码"
                  f"（后缀不在 REVIEWABLE）—— 跳过，非失败", file=sys.stderr)
            return EXIT_OK

    ocr = find_ocr()
    if ocr is None:
        print("gate_ocr: 找不到 ocr 命令 —— 层 3 Standards 轴 fail-closed（exit 1）。"
              "\n  安装：npm install -g @alibaba-group/open-code-review"
              "\n  未装不得视为通过（AGENTS.md §6.7 第 3 条）。", file=sys.stderr)
        return EXIT_BLOCK

    cmd = [ocr, "scan" if args.scan else "review",
           "--format", "json", "--audience", "agent"]
    if args.scan and targets:
        cmd += ["--path", ",".join(targets)]
    if range_mode:
        if args.from_ref:
            cmd += ["--from", args.from_ref]
        if args.to_ref:
            cmd += ["--to", args.to_ref]
    if args.background:
        cmd += ["--background", args.background]

    if args.dry_run:
        print(f"gate_ocr(dry-run): {cmd}")
        if range_mode:
            print(f"  范围：{args.from_ref or '(未给 --from)'} .. {args.to_ref or 'HEAD'}"
                  f"（merge-base；文件清单由 ocr 的 git 逻辑决定）")
        else:
            print(f"  {'扫描' if args.scan else '送审'} {len(targets)} 个"
                  + ("（空 = 全仓）" if args.scan and not targets else "") + "：")
            for t in targets:
                print(f"    {t}")
        return EXIT_OK

    # OCR_NO_UPDATE=1：ocr CLI 自带后台自升级器（bin/ocr.js：距上次检查超过
    # OCR_UPDATE_INTERVAL 分钟就 spawn `npm i -g <pkg>@latest`）。2026-12-27 实测
    # 它把本机 `ocr` 全局安装改到一半就卡住，留下 `.ocr-<rand>` 改名件、正牌
    # `ocr.cmd` 消失 → 下一次调用直接「找不到 ocr 命令」。闸门不许边跑边换自己，
    # 版本升级走台账/pipeline 升级手册（快照→契约测试→提交）。
    env = {**os.environ, "PYTHONUTF8": "1", "OCR_NO_UPDATE": "1"}
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              encoding="utf-8", errors="replace",
                              timeout=900, env=env)
    except subprocess.TimeoutExpired:
        print(f"gate_ocr: ocr {'scan' if args.scan else 'review'} 超时"
              f"（900s）—— fail-closed（exit 1）", file=sys.stderr)
        return EXIT_BLOCK
    except OSError as e:
        print(f"gate_ocr: 启动 ocr 失败：{type(e).__name__}: {e}", file=sys.stderr)
        return EXIT_BLOCK

    err, obj, raw = parse_manifest(proc.stdout or "")
    if err is not None:
        # ocr 自己失败了（rc != 0）时，它通常把原因写到 stderr。如实带出来。
        print(f"gate_ocr: {err}", file=sys.stderr)
        if proc.returncode != 0:
            print(f"  ocr exit={proc.returncode}；stderr 前 600 字：", file=sys.stderr)
            print((proc.stderr or "")[:600], file=sys.stderr)
        elif raw:
            print(f"  stdout 前 400 字：\n{raw}", file=sys.stderr)
        return EXIT_UNDECIDABLE if proc.returncode == 0 else EXIT_BLOCK

    rc, lines = decide(obj, max_allowed)

    # ── ocr 自身失败必须压过「看输出觉得没问题」────────────────────
    # 2026-12-23 `ocr scan` 自审时报的真缺陷（high/bug，gate_ocr.py:349）：
    # 原实现只在 `rc == EXIT_BLOCK` 时打印一句「可能来自运行失败」，rc=OK 的
    # 路径**完全不看** proc.returncode。于是「ocr 崩了但 stdout 恰好还能解析成
    # complete/success 且无超阈值评论」会被报成通过 —— 正是 §6.2.1.3
    # 「把真故障压成通过」，比 SKIP 更糟。
    #
    # 处理：上游 rc != 0 且本闸门判 OK 时**降级为 exit 1**（有证据的拦，
    # 不是 exit 2 的「无法判定」—— 因为「ocr 运行失败」这件事本身是确定的，
    # 只是不确定代码有没有问题；闸门的语义是「不得放行未经完整审查的改动」）。
    # 若上游 rc != 0 且本闸门已判 BLOCK，保持 1（结论相同，但证据行说清是哪类）。
    upstream_failed = proc.returncode != 0
    if upstream_failed and rc == EXIT_OK:
        lines.append(f"上游 ocr 自身 exit={proc.returncode}，但输出解析出的结论是"
                     f"「无超阈值发现」—— 两者矛盾，按 fail-closed 判拦截")
        lines.append("  这不是代码有问题，是审查没跑完；修环境后重跑，不要当成通过")
        rc = EXIT_BLOCK

    head = {EXIT_OK: "通过", EXIT_BLOCK: "拦截", EXIT_UNDECIDABLE: "无法判定"}[rc]
    print(f"gate_ocr: {head}（exit {rc}）")
    for ln in lines:
        print(f"  {ln}")
    if upstream_failed:
        # 区分「ocr 自己失败」与「发现了问题」：两者退出码同为 1，但人需要知道
        # 该去修代码还是修环境。机器判定仍然只看退出码（不解析这句文案）。
        print(f"  注意：ocr 自身 exit={proc.returncode}；stderr 前 300 字：",
              file=sys.stderr)
        print((proc.stderr or "")[:300], file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
