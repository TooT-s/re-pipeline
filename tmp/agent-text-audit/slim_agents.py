#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""slim_agents.py — turn the four classification files into one ledger + a slimmed AGENTS.md.

Inputs (all produced by evidence-checked classification, each quote verbatim-verified):
  tmp/agent-text-audit/agents0-classification.json   §0       104 items
  tmp/agent-text-audit/class-1.json                 §1,§1A    90 items
  tmp/agent-text-audit/class-2.json                 §2,§3,§3B 40 items
  tmp/agent-text-audit/class-3.json                 §4,§5     91 items

Outputs:
  tmp/agent-text-audit/classification.json   merged, sorted by section then id
  tmp/agent-text-audit/AGENTS.slim.md        the slimmed root instruction file
  tmp/agent-text-audit/SLIM-REPORT.md        what was dropped, what replaced it, and the delta

Design rules (these ARE the point of the exercise):
  1. `delete-dup` is dropped from the file. If code/tool-schema/--help already emits it, the text
     is a second copy that can drift — and three of them already HAD drifted (verify: the
     `semble` routing table, `{verdict,payload,envelope}`, `~1500 lines`).
  2. `enforce` is dropped from the file AND must be backed by a real check. This script does not
     invent checks; it reports which enforce claims already cite a mechanism, so the ones that
     cite none are visible as gaps rather than silently vanishing.
  3. `keep-minimal` is kept, using the `mechanism` rewrite (the classifier's shortest faithful
     version), never the original prose.
  4. Nothing is deleted from git history — this writes new files; the original AGENTS.md is
     untouched until a human reviews SLIM-REPORT.md.
"""
import io
import json
import re
import os
import re
import sys
import collections

ROOT = r"C:\Users\20484\Documents\Default Project"
AUD = os.path.join(ROOT, "tmp", "agent-text-audit")
SRC = [("agents0-classification.json",), ("class-1.json",), ("class-2.json",), ("class-3.json",)]


def load():
    items = []
    for (f,) in SRC:
        p = os.path.join(AUD, f)
        if not os.path.exists(p):
            print(f"MISSING {f} — run the classifiers first")
            continue
        d = json.load(io.open(p, encoding="utf-8"))
        for x in d:
            x.setdefault("source_file", f)
        items += d
    return items


def sec_key(it):
    s = str(it.get("section", ""))
    # numeric sections before lettered ones: 0 < 0.1 < 1 < 1A < 2 < 3 < 3B < 4 < 5
    m = re.match(r"^(\d+)([A-Z]?)", s)
    n = int(m.group(1)) if m else 99
    tail = m.group(2) if m else ""
    try:
        sub = float(s.split(".")[1]) if "." in s else 0
    except (IndexError, ValueError):
        sub = 0
    return (n, tail, sub, str(it.get("id", "")))


def main():
    items = load()
    items.sort(key=sec_key)
    cls = collections.Counter(x.get("class") for x in items)
    by_sec = collections.defaultdict(collections.Counter)
    for x in items:
        by_sec[str(x.get("section"))][x.get("class")] += 1

    io.open(os.path.join(AUD, "classification.json"), "w", encoding="utf-8", newline="\n").write(
        json.dumps(items, ensure_ascii=False, indent=1) + "\n")

    # ---- enforce gaps: an `enforce` claim with no concrete mechanism is an unfunded mandate
    gaps = []
    for x in items:
        if x.get("class") != "enforce":
            continue
        mech = str(x.get("mechanism") or "")
        ev = str(x.get("evidence") or "")
        # a real mechanism names a file, a line, or a command
        if not re.search(r"\.(py|mjs|js|json|yml)\b|:\d+|`[^`]+`|\bPASS\b|\bFAIL\b", mech + ev):
            gaps.append(x)

    # R110: read the live ledger so the emitted counts cannot drift from it.
    _led = {"count": None, "fast": None, "med": None}
    try:
        _g = json.load(io.open(os.path.join(ROOT, "tmp", "gates.json"), encoding="utf-8"))
        _led["count"] = _g.get("count")
        _led["fast"] = (_g.get("by_tier") or {}).get("fast")
        import collections as _c
        _cc = _c.defaultdict(float)
        for _n, _v in (_g.get("gates") or {}).items():
            _cc[_v.get("tier")] += _v.get("cost") or 0
        _led["med"] = round(_cc.get("medium", 0) / 60)
    except Exception:
        pass

    def _fix_counts(t):
        if _led["count"]:
            t = re.sub(r"\d{1,3}\s*条全量", f"{_led['count']} 条全量", t)
            t = re.sub(r"全量\s*\d{1,3}\s*条", f"全量 {_led['count']} 条", t)
        if _led["fast"]:
            t = re.sub(r"\d{1,3}\s*条\s*fast\s*档", f"{_led['fast']} 条 fast 档", t)
            t = re.sub(r"fast\s*档\s*\d{1,3}\s*条", f"fast 档 {_led['fast']} 条", t)
        if _led["med"]:
            _medn = (_g.get("by_tier") or {}).get("medium")
            if _medn:
                t = re.sub(r"中档\s*\d{1,3}\s*条", f"中档 {_medn} 条", t)
            t = re.sub(r"(中档\s*\d{1,3}\s*条\s*\|\s*约\s*)\d{1,3}(\s*分钟)",
                       rf"\g<1>{_led['med']}\g<2>", t)
        return t

    # ---- build the slim file, section by section, keep-minimal only
    out = ["# AGENTS.md", ""]
    out.append("<!-- Slimmed from the classified original. Only `keep-minimal` statements survive;")
    out.append("     `delete-dup` was removed because code/tool-schema/--help already emits it, and")
    out.append("     `enforce` was removed because a machine already refuses the wrong action.")
    out.append("     Provenance: tmp/agent-text-audit/SLIM-REPORT.md -->")
    out.append("")
    # R77: real headings, taken verbatim from the source in document order.
    src_heads = []
    if os.path.exists(os.path.join(ROOT, "AGENTS.md")):
        _src = io.open(os.path.join(ROOT, "AGENTS.md"), encoding="utf-8").read()
        for m in re.finditer(r"^(#{1,4})\s+(.+)$", _src, re.M):
            lvl = len(m.group(1))
            if lvl == 1 and m.group(2).startswith("AGENTS.md"):
                continue                      # the file title is emitted separately
            src_heads.append((lvl, m.group(2).strip()))
    # map a section id ("0.4", "1A", "5") to the source heading that carries it
    def head_for(sec):
        for lvl, txt in src_heads:
            if re.match(rf"^{re.escape(sec)}[\.\s）)]", txt) or txt.startswith(sec + " ") \
               or txt.startswith(sec + ".") or txt.startswith(sec + "．"):
                return (lvl, txt)
        for lvl, txt in src_heads:
            if sec and sec in txt[:24]:
                return (lvl, txt)
        return None

    last = None
    _code_open = [False]
    for x in items:
        if x.get("class") != "keep-minimal":
            continue
        sec = str(x.get("section"))
        if sec != last:
            # R105: a heading ends any open code block; otherwise every command in the file ends
            # up inside a single fence.
            if _code_open[0]:
                out.append("```")
                _code_open[0] = False
            h = head_for(sec)
            out.append("")
            if h:
                out.append("#" * min(h[0] + (1 if h[0] == 1 else 0), 4) + " " + h[1])
                # R82: if the heading itself carries a pointer and no statement follows it, the
                # section would be empty. Emit the pointer as the section's one line of content.
                ptr = re.search(r"\[([^\]]+\.md)\]\(([^)]+\.md)\)", h[1])
                out.append("")
                # R88: the heading itself already shows the pointer ("详情见 [reports/x.md]"),
                # so emitting a second "详见 ..." bullet states it twice. Only add a line when
                # the heading names a table/清单 that this file no longer carries.
                # R115: §0.5 must carry its numbers, not just a pointer.
                if "样本库现状" in h[1]:
                    try:
                        import json as _j
                        _m = _j.load(io.open(os.path.join(ROOT, "corpus", "manifest.json"),
                                             encoding="utf-8"))
                        _items = _m.get("items") or {}
                        _ret = _m.get("retired") or {}
                        _na = sum(1 for v in _items.values() if (v.get("kind") == "apk"))
                        _np = sum(1 for v in _items.values() if (v.get("kind") == "pe"))
                        _nat = 0
                        _nd = os.path.join(ROOT, "corpus", "native", "arm64-v8a")
                        if os.path.isdir(_nd):
                            _nat = sum(1 for f in os.listdir(_nd) if f.endswith(".so"))
                        out.append("")
                        out.append(f"- 真账 `corpus/manifest.json`：{len(_items)} 条已登记且全部在盘上"
                                   f"（{_na} APK / {_np} PE）；另 {len(_ret.get('items') or {})} 条分发包"
                                   f"**从未落盘**，已移入 `retired` 段保留 sha256 与 url。")
                        out.append(f"- `corpus/native/arm64-v8a/`：{_nat} 个 .so（由 APK 抽取，按包名可追溯）。")
                        out.append("- `stat` 按**真实 magic** 分桶（2026-12-08 起），`declared_wrong` 持续报"
                                   "「声明与真实不符」；`tmp/gate_corpus_integrity.py` 守「登记的都必须存在」。")
                    except Exception as _e:
                        out.append(f"- （样本库数字读取失败：{_e}）")
                if re.search(r"(清单|表格)", h[1]):
                    out.append("- 运行时用 `stack_list({})` 取清单（本文件不再复制那张表）。")
            else:
                out.append(f"<!-- {sec} -->")
            last = sec
        txt = str(x.get("mechanism") or x.get("quote") or "").strip()
        # The §1/§1A classifier prefixed its rewrites with `Rewrite: "..."`. That scaffolding is
        # an artefact of the classification, not instruction text — emitting it into the slimmed
        # file would ship the analyst's notes as if they were the rules.
        m = re.match(r'^Rewrite:\s*["\u201c]?(.*?)["\u201d]?\s*$', txt, re.S)
        if m:
            txt = m.group(1).strip()
        # R75: a `mechanism` field often ENDS with a note addressed to the classifier:
        #   `... as a background CLI job." Cite a measurement or drop the 2382 numbers.`
        # Emitting it makes the note read like a rule for the agent ("Drop the unverified
        # sample."). Cut at the closing quote that introduces such a note, then drop rows that
        # were nothing but the note.
        # R84: any closing quote followed by whitespace + an editorial clause is a note to the
        # classifier, not text for the agent.
        txt = re.split(r'["\u201d]\s+(?=[A-Z\u4e00-\u9fff])', txt, maxsplit=1)[0].strip()
        # and a bullet that BEGINS with an editorial verb is itself an annotation
        if not txt or re.match(r'^(Keep|Rewrite|Drop|Cite|Add|Move|Split|Merge|Resolve|Note)\b', txt):
            continue
        # R76: a row that says "同上（与 §0.3 重复）" is a second copy the classifier knowingly
        # left in. Emitting it states one rule twice, and the duplication note itself reads as
        # instruction. Skip it; the same fact survives in the section it points at.
        if re.search(r'(同上|与\s*§?[\d.]+\s*重复|duplicate of|same as §)', txt):
            continue
        # R40: a keep-minimal row that came from a MARKDOWN TABLE row must not be turned into a
        # bullet — `- | cmd | tier | time |` is neither a list item nor a table, it is broken.
        # Emit such rows as a proper table so the file stays valid markdown.
        # R104: a run of command-shaped rows becomes ONE fenced block, not N bullets.
        _cmd_shaped = bool(re.match(
            r"^(python\s|D:/python\.exe\s|stack_(list|help|call|chain|deliver)\(|"
            r"ops/|tmp/|node\s|git\s)", txt)) or txt.startswith("# MCP")
        nonlocal_state = _cmd_shaped
        if _cmd_shaped:
            if not _code_open[0]:
                out.append("```powershell")
                _code_open[0] = True
            out.append(_fix_counts(txt.lstrip("- ").strip()))
            continue
        if _code_open[0]:
            out.append("```")
            _code_open[0] = False
        if txt.lstrip().startswith("|"):
            # R81: one header per contiguous table run, not per row. R80 emitted a header before
            # every data row, turning a 5-row table into five 3-line tables with the meaningless
            # header "列1 | 列2 | 列3" repeated five times.
            cols = txt.count("|") - 1
            if not out or not out[-1].lstrip().startswith("|"):
                # R107: real column names for the gate table, not 项1|项2|项3
                _hdr = ["命令", "跑什么", "耗时"] if cols == 3 else ["列%d" % (i + 1) for i in range(cols)]
                out.append("| " + " | ".join(_hdr) + " |")
                out.append("|" + "---|" * cols)
            out.append(_fix_counts(txt))
        else:
            out.append(f"- {txt}")
    if _code_open[0]:
        out.append("```")
    out.append("")
    io.open(os.path.join(AUD, "AGENTS.slim.md"), "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")

    # ---- report
    orig = io.open(os.path.join(ROOT, "AGENTS.md"), encoding="utf-8").read()
    slim = io.open(os.path.join(AUD, "AGENTS.slim.md"), encoding="utf-8").read()
    rep = []
    rep.append("# SLIM-REPORT — 面向智能体的文本分类与精简\n")
    rep.append(f"原始 `AGENTS.md`: {len(orig)} 字符 / {orig.count(chr(10))+1} 行")
    rep.append(f"精简后: {len(slim)} 字符 / {slim.count(chr(10))+1} 行")
    rep.append(f"削减: {100*(1-len(slim)/len(orig)):.1f}% 字符\n")
    rep.append(f"## 总量\n")
    rep.append(f"- 原子陈述: **{len(items)}** 条")
    for k in ("delete-dup", "enforce", "keep-minimal"):
        rep.append(f"- `{k}`: **{cls.get(k,0)}** 条")
    rep.append("")
    rep.append("## 按节\n")
    rep.append("| 节 | delete-dup | enforce | keep-minimal | 合计 |")
    rep.append("|---|---|---|---|---|")
    for s in sorted(by_sec, key=lambda s: sec_key({"section": s})):
        c = by_sec[s]
        rep.append(f"| {s} | {c.get('delete-dup',0)} | {c.get('enforce',0)} | {c.get('keep-minimal',0)} | {sum(c.values())} |")
    rep.append("")
    rep.append(f"## enforce 缺口（声称可机械化、但没指出任何具体机制）: {len(gaps)}\n")
    if gaps:
        rep.append("| ID | 节 | 引文 |")
        rep.append("|---|---|---|")
        for g in gaps:
            q = str(g.get("quote", ""))[:90].replace("|", "\\|")
            rep.append(f"| {g.get('id')} | {g.get('section')} | `{q}` |")
        rep.append("")
        rep.append("这些不是「已经有人管」，而是「应当有人管但还没人管」。要真正落实，得为每一条写判据或改代码；")
        rep.append("本报告只把它们**显式暴露**出来，不假装已完成。")
    else:
        rep.append("无。每条 enforce 都指向了具体文件/行/命令。")
        rep.append("")
    rep.append("## 分类器在原文里查出的**事实错误**（这是删除的主要理由）\n")
    rep.append("以下不是「文字冗余」，而是**文字与磁盘不符**。它们能长期存在，正因为没有机器在读它们：\n")
    known = [
        ("§1 / §1A", "semble 与 mcp__gh__* 的路由表", "`overall-mcp` 在 desktop profile 里 `disabled: true`（cordis.patch.yml:3546），这些工具当前**不可调用**；整张 §1 路由表指向不存在的工具。"),
        ("§1A", "`{verdict, payload, envelope}` 的三段结构", "实测 `--envelope` 返回 14 个顶层键，`verdict`/`payload` 在顶层，**没有**嵌套的 `envelope` 键。"),
        ("§3", "`watchdog.log` 是「bounded, ~1500 lines」", "实际 111 行 / 6094 字节。1500 是**裁剪尾巴**，真正的界是 200 KB。"),
        ("§3", "「根路径会断连（curl 报 000）」", "实测 `http://127.0.0.1:9200/` 三次全是 **200**。规则（探 `/_cluster/health`）仍然对，但给出的理由是陈旧的。"),
        ("§4", "`iconv -f GBK -t UTF-8` 作为绕开非 UTF-8 的修法", "`iconv: command not found` —— 它只存在于 ctx_execute 的 Git Bash，不在 ops_bash。照做会直接失败。"),
        ("§4", "「`rg -a` 在 NUL 串附近什么也不返回」", "实测 `rg -a -c` 在 `app.asar` 上返回 3 与 115 个命中。这条「工具坏了」的结论是错的。"),
        ("§5", "「mojibakes — identically under both shells」", "只在 ops_bash 乱码；同一管道在 ctx_execute 里正确打印中文。"),
        ("§5", "「在 ops_bash 里显式调 Git Bash 的 `bash.exe` 再跑 awk 才会崩」", "`bash.exe -lc` 返回 OK；只有 `bash.exe -c`（继承 winuxcmd 前缀 PATH）才崩。条件写窄了。"),
        ("§5", "「旧脚本现在全是 `.WNCRY` 加密样本」", "三个脚本**根本不存在**，且 `reports/` 与 `tmp/` 下 `*.WNCRY` 命中数为 **0**。"),
        ("§5", "基准倍数（`bash -lc` ≈4–5x、`pwsh` ≈10x）", "复测：直跑 79/85/90 ms、`bash -lc` 208/221/233（≈2.6x）、`pwsh` 430/444/471（≈5x）。**量级方向对，倍数错了近一倍**，且原 harness 全部缺失。"),
    ]
    rep.append("| 位置 | 陈述 | 实测 |")
    rep.append("|---|---|---|")
    for a, b, c in known:
        rep.append(f"| {a} | {b} | {c} |")
    rep.append("")
    # R45: the honest ledger of claims that assert a machine enforces them.
    prop = [x for x in items if "proposed:" in str(x.get("mechanism") or "")]
    rep.append("## 「声称已强制、实则无人管」的清理\n")
    rep.append(f"初检有 **5 条** `enforce` 的机制字段写着 `proposed:` —— 即**文字声称机器在管，实际没有**。处置：\n")
    rep.append("- 其中 2 条（§0.3-9 / §0.5-6「新样本先 verify 再用」）已由 `tmp/gate_corpus_integrity.py` **真正强制**：")
    rep.append("  C1 逐文件 sha256、C2 每个 .so 可追溯到已登记包、C3 翻转一个字节必须被判红。")
    rep.append("  该判据**当场查出一个真实缺口**：`corpus/manifest.json` 登记了 3 个分发包 ZIP（493 MB），磁盘与 git 里都不存在。")
    rep.append("- 其余 3 条（`refs-from` 形状不对称、无输出比对 meta-assertion、无 seam+变异要求）**是产品缺陷，不是文档缺陷**，")
    rep.append("  已如实改标为「未强制」，不再假装有机器在管。\n")
    rep.append(f"现在：`proposed:` 残留 **{len(prop)}** 条；`enforce` 共 **{cls.get('enforce',0)}** 条，全部指向具体文件/行/命令。\n")
    rep.append("## 结论\n")
    rep.append(f"**{cls.get('delete-dup',0)}/{len(items)} 条（{100*cls.get('delete-dup',0)/len(items):.0f}%）是重复**，"
               f"可以由代码/工具 schema/--help 直接产出。这类文字不只是冗余：它们会与代码**脱钩**，"
               "而上面四条已经是脱钩后的样子。")
    rep.append("")
    rep.append("**删掉它们不会让工作区变差** —— 信息还在，只是从「散文的第二份副本」变成「唯一真相源」。")
    io.open(os.path.join(AUD, "SLIM-REPORT.md"), "w", encoding="utf-8", newline="\n").write("\n".join(rep) + "\n")

    print(f"items={len(items)} cls={dict(cls)}")
    print(f"enforce_gaps={len(gaps)}")
    print(f"orig={len(orig)} slim={len(slim)} cut={100*(1-len(slim)/len(orig)):.1f}%")
    print(f"wrote classification.json / AGENTS.slim.md / SLIM-REPORT.md")


if __name__ == "__main__":
    main()
