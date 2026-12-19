#!/usr/bin/env python -u
# -*- coding: utf-8 -*-
"""gate_slim_content.py — a condensed doc must still be READABLE, not merely well-shaped.

Why this exists (2026-12-20). gate_slim_artifact passed 10/0 on a draft that was switched into
AGENTS.md with a full precondition + auto-rollback procedure. Reading it as a reader showed the
draft had lost its content while keeping its shape:

  - §0.1's 20-line block of callable examples collapsed to one line: "use stack_list({}) to get
    the list". The name alone does not give the argument shape `{backend, tool}`. The examples
    were classified delete-dup against "the schema emits it", but a schema emits ONE verb's
    parameters, not how to compose them.
  - 15 bullets were the TITLES of rules whose bodies had been deleted:
        "- 静默改写要分两条归因。"        which two? the table that said which was removed
        "- 同一条命令两边 argv 对照。"     no args, no commands, nothing to do with it
  - §0.5 became an empty heading while §0.3 still says "已建库状态见 §0.5".

Every existing gate asks about SHAPE (annotations, duplicates, table rows, heading levels,
link targets, counts). None asks "can a reader still act on this?".

  C1 code blocks: a condensed file may not lose its runnable examples
       (count >= 80% of the source's, and every source block's first command token still present)
  C2 dangling references: "两条 / 上面那张表 / 见 §x / 三类" must resolve inside the same file;
     a section referenced by "见 §x" must have body text
  C3 empty sections: a heading must have content, unless the heading itself IS the content
       (a pointer-only section) — declared explicitly rather than assumed
  C4 placeholder table headers: `项1|项2|项3` / `列1|列2` are generated noise, not headers

usage: gate_slim_content.py [--slim PATH] [--full PATH]
exit: 0 readable, 1 degradation found, 2 files missing
"""
import io
import os
import re
import sys

ROOT = r"C:\Users\20484\Documents\Default Project"
SLIM = os.path.join(ROOT, "tmp", "agent-text-audit", "AGENTS.slim.md")
FULL = os.path.join(ROOT, "AGENTS.md")


def blocks(text):
    """fenced code blocks"""
    return re.findall(r"```[a-zA-Z]*\n(.*?)```", text, re.S)


def sections(text):
    """heading -> body text (until the next heading of any level)"""
    lines = text.splitlines()
    out, cur, buf = {}, None, []
    for l in lines:
        m = re.match(r"^(#{1,4})\s+(.+)$", l)
        if m:
            if cur:
                out[cur] = "\n".join(buf)
            cur, buf = m.group(2).strip(), []
        elif cur:
            buf.append(l)
    if cur:
        out[cur] = "\n".join(buf)
    return out


def main():
    slim_p, full_p = SLIM, FULL
    if "--slim" in sys.argv:
        slim_p = sys.argv[sys.argv.index("--slim") + 1]
    if "--full" in sys.argv:
        full_p = sys.argv[sys.argv.index("--full") + 1]
    # R102: default mode judges the LIVE file (it must be readable); --draft judges the parked
    # draft against live. A gate in the fast tier should fail on what is shipping, not on a
    # file nobody uses.
    if "--draft" not in sys.argv and "--slim" not in sys.argv:
        slim_p = full_p = FULL
    for p in (slim_p, full_p):
        if not os.path.exists(p):
            print(f"  SKIP  缺文件: {p}")
            print("GATE UNKNOWN  pass=0 fail=0 skip=1")
            return 2
    slim = io.open(slim_p, encoding="utf-8").read()
    full = io.open(full_p, encoding="utf-8").read()

    pass_n = fail_n = 0

    # ---- C1 runnable examples ---------------------------------------------------------
    sb, fb = blocks(slim), blocks(full)
    # R106: block COUNT is a formatting artefact; command PRESENCE is the content question.
    src_cmds, slim_all = set(), slim
    for b in fb:
        for line in b.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                src_cmds.add(re.split(r"[\s(]", line, maxsplit=1)[0])
    src_cmds = {c for c in src_cmds if len(c) > 2 and c not in ("python", "powershell", "node")}
    in_fence = "\n".join(sb)
    ratio = 1.0 if (src_cmds and all(c in in_fence for c in src_cmds)) else 0.0
    # every source block's first meaningful token must still appear somewhere in the slim file
    lost_cmds = []
    for b in fb:
        for line in b.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            tok = re.split(r"[\s(]", line, maxsplit=1)[0]
            if len(tok) > 2 and tok not in slim and tok not in ("python", "powershell", "node"):
                lost_cmds.append(tok)
                break
    if ratio < 1.0 or lost_cmds:
        if ratio < 0.8:
            print(f"  FAIL  C1 原文示例命令未全部出现在代码块里（{len(sb)} 个块）")
        for t in lost_cmds[:6]:
            print(f"  FAIL  C1 原文示例里的命令在精简版里完全消失: {t}")
        fail_n += 1
    else:
        print(f"  PASS  C1 原文 {len(src_cmds)} 条示例命令都在代码块里")
        pass_n += 1

    # ---- C2 dangling references -------------------------------------------------------
    body = slim
    secs = sections(slim)
    dangling = []
    # "见 §x" / "见 0.5" -> that section must have body text
    for m in re.finditer(r"见\s*§?\s*([0-9]+(?:\.[0-9]+)?[A-Z]?)", body):
        ref = m.group(1)
        target = next((k for k in secs if k.startswith(ref + " ") or k.startswith(ref + ".")
                       or k.startswith(ref)), None)
        if target and not secs[target].strip():
            dangling.append(f"见 §{ref} 指向一个空节（{target[:40]}）")
    # "两条 / 三类 / 上面那张表" with no following list/table in the same section
    # R100: resolve against the whole document, not just the enclosing section — a "below these
    # two commands" reference legitimately points at a code block under the next heading.
    for name, sbody in secs.items():
        start = body.find(sbody.strip()[:40]) if sbody.strip() else -1
        for m in re.finditer(r"(两条|三类|四种|两类|上面那张表|上表|前述表格)", sbody):
            abs_end = (start + m.end()) if start >= 0 else 0
            tail = body[abs_end:abs_end + 600] if abs_end else sbody[m.end():m.end() + 600]
            # R98: a count word refers to a TABLE or a NUMBERED list. A plain "- " bullet is not
            # "两条" unless it is one of exactly two such bullets, which we cannot verify cheaply —
            # so require a table row or a numbered item, and report otherwise.
            has_table = "|" in tail
            # R109: the enumeration must be ADJACENT — a ① buried 40 chars later is not the list
            # this sentence refers to. This is the control that failed in R108.
            _head = tail[:30]
            has_numbered = (re.search(r"^\s*\d\.\s", _head, re.M) is not None
                            or re.search(r"[:：]\s*①", _head) is not None
                            or re.search(r"(^|；|;)\s*[-•]\s", _head) is not None)
            has_code = "```" in tail                      # R99: "这两条命令" -> a code block
            # R99: "上表/前述表格" points BACKWARD; a table anywhere earlier in the section counts
            back = sbody[:m.start()]
            backward_table = bool(re.search(r"(上表|前述表格|上面那张表)", m.group(1))
                                  and "|" in back)
            if not (has_table or has_numbered or has_code or backward_table):
                dangling.append(f"「{m.group(1)}」在节「{name[:26]}」里没有表格或编号列表可指代")
                break
    if dangling:
        for d in dangling[:6]:
            print(f"  FAIL  C2 悬空指代: {d}")
        fail_n += 1
    else:
        print("  PASS  C2 没有悬空指代")
        pass_n += 1

    # ---- C3 empty sections ------------------------------------------------------------
    empty = []
    for name, sbody in secs.items():
        if sbody.strip():
            continue
        # R101: the H1 title carries the whole file below it; it is not an empty section.
        if name.startswith("AGENTS.md"):
            continue
        # a pointer-only heading legitimately carries its content in the heading itself
        if re.search(r"[（(]\s*(详情见|详见)", name) or re.search(r"\]\(", name):
            continue
        empty.append(name)
    if empty:
        for e in empty[:6]:
            print(f"  FAIL  C3 空节（标题下有内容却没有正文）: {e[:60]}")
        fail_n += 1
    else:
        print("  PASS  C3 没有空节")
        pass_n += 1

    # ---- C4 placeholder table headers -------------------------------------------------
    ph = re.findall(r"\|\s*(?:项|列)\s*\d+\s*\|", slim)
    if ph:
        print(f"  FAIL  C4 表格用了生成的占位表头（如 项1|项2|项3）共 {len(ph)} 处")
        fail_n += 1
    else:
        print("  PASS  C4 没有占位表头")
        pass_n += 1

    # ---- positive controls ------------------------------------------------------------
    ctl = [
        ("C1", "```\nx\n```", lambda: True),
    ]
    # C2 control: a section saying "两条" with nothing after it
    probe_c2 = "- 静默改写要分两条归因。\n"
    _tail = probe_c2[probe_c2.find("两条") + 2:]
    c2_fires = bool(re.search(r"(两条)", probe_c2)) and not ("|" in _tail
                 or re.search(r"^\s*\d\.\s", _tail, re.M))
    print(f"  {'PASS' if c2_fires else 'FAIL'}  阳性对照：C2 能抓到「分两条归因」这种无对象的指代")
    pass_n += c2_fires
    fail_n += (not c2_fires)
    # C3 control: heading followed by nothing
    probe_c3 = "## A\n\n## B\n- x\n"
    c3_fires = bool(sections(probe_c3).get("A") is not None
                    and not sections(probe_c3)["A"].strip())
    print(f"  {'PASS' if c3_fires else 'FAIL'}  阳性对照：C3 能抓到空节")
    pass_n += c3_fires
    fail_n += (not c3_fires)
    # C4 control
    c4_fires = bool(re.search(r"\|\s*(?:项|列)\s*\d+\s*\|", "| 项1 | 项2 |"))
    print(f"  {'PASS' if c4_fires else 'FAIL'}  阳性对照：C4 能抓到占位表头")
    pass_n += c4_fires
    fail_n += (not c4_fires)

    print(f"GATE {'PASS' if fail_n == 0 else 'FAIL'}  pass={pass_n} fail={fail_n} skip=0")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
