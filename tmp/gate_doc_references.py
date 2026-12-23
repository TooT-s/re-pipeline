#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_doc_references.py — every path AGENTS.md points at must exist.

Why this gate exists: the classification pass verified AGENTS.md's claims against disk and kept
finding dead pointers, all of which had survived because no machine ever followed them:

  - §5 cites three benchmark scripts as "now all .WNCRY encrypted samples". They do not exist at
    all, and `*.WNCRY` matches zero files under reports/ and tmp/.
  - reports/shell-engine-comparison.md:24 and shell-bench.md:4 cite shell-compat-probe.sh and
    shell-quality-probe.sh as live evidence; neither file exists.

A dead reference is worse than no reference: it tells the next session "the evidence is over
there", and the session either wastes a turn or, worse, believes it. This is fully mechanical —
no experiment, no sample size, no judgement call.

Checks:
  D1 every markdown link target `[..](path)` in AGENTS.md resolves
  D2 every bare path-looking token that names a file under this repo resolves
  D3 a reference marked as GONE in a known-gone allowlist is allowed (so the check can stay green
     while the prose honestly says "these used to be here"), but an allowlisted entry that now
     EXISTS is reported — stale allowlists hide regressions.

usage: gate_doc_references.py
exit: 0 clean, 1 dead reference, 2 AGENTS.md missing
"""
import io
import os
import re
import sys

ROOT = r"C:\Users\20484\Documents\Default Project"
AGENTS = os.path.join(ROOT, "AGENTS.md")

# Paths the prose explicitly says are gone. Keeping this list short and explicit is the point:
# it is a claim about reality that the gate re-checks (D3), not a silencer.
KNOWN_GONE = {
    "reports/shell-interop-bench.ps1",
    "reports/shell-compat-probe.sh",
    "reports/shell-quality-probe.sh",
}

LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
# a bare path: contains a separator and a file extension, no spaces, not a URL
BARE = re.compile(r"(?<![\w(/])((?:[\w.-]+/)+[\w.-]+\.(?:py|mjs|js|json|yml|yaml|md|ps1|sh|txt|exe|zip|apk|so))\b")
# R119: a bare-path match must not come from INSIDE a URL. `https://bend-lang.com/install.sh`
# contains `lang.com/install.sh`, which BARE matches: the lookbehind only rejects \w, "(" and "/",
# and the character before `lang` is ".". That reported a live upstream URL as a dead repo path —
# a false positive on clean input (§6.2.1.5). Strip URLs first; replace with spaces of equal
# length so every other check keeps its byte offsets.
URL = re.compile(r"(?:https?|ftp)://[^\s)>\]]+")


def without_urls(s):
    return URL.sub(lambda m: " " * len(m.group(0)), s)


def exists(rel):
    p = os.path.join(ROOT, rel.replace("/", os.sep))
    return os.path.exists(p)


def main():
    if not os.path.exists(AGENTS):
        print(f"  SKIP  AGENTS.md 不存在: {AGENTS}")
        print("GATE UNKNOWN  pass=0 fail=0 skip=1")
        return 2
    text = io.open(AGENTS, encoding="utf-8").read()

    pass_n = fail_n = 0

    # ---- D1 markdown links ---------------------------------------------------------
    dead_links, gone_ok = [], []
    for m in LINK.finditer(text):
        tgt = m.group(1).split("#", 1)[0].strip()
        if not tgt or tgt.startswith(("http://", "https://", "mailto:")):
            continue
        if exists(tgt):
            continue
        (gone_ok if tgt in KNOWN_GONE else dead_links).append(tgt)
    if dead_links:
        for d in sorted(set(dead_links))[:10]:
            print(f"  FAIL  D1 链接指向不存在的文件: {d}")
        fail_n += 1
    else:
        print(f"  PASS  D1 所有 markdown 链接都可达（{len(gone_ok)} 条属于已知缺失，见 D3）")
        pass_n += 1

    # ---- D2 bare paths -------------------------------------------------------------
    scan = without_urls(text)
    dead_bare, bare_gone = [], []
    for m in BARE.finditer(scan):
        tgt = m.group(1)
        # R49: skip anything that is not a REPO-RELATIVE file. The first version only skipped
        # tokens STARTING with ~/C:/D:/, so `dsh/profiles/desktop/cordis.patch.yml` (the tail of
        # `~/.dsh/profiles/...`) was reported as a dead repo path — a path that legitimately lives
        # outside the repository. Anything naming an absolute/user-home location is not this
        # gate's business.
        if tgt.startswith(("www.", "C:", "D:", "/")) or tgt.startswith("~"):
            continue
        if re.search(r"(^|/)(\.dsh|\.claude|\.config|AppData|Documents|node_modules)/", tgt):
            continue
        if "profiles/" in tgt or "dsh-ops/" in tgt or "winuxcmd/" in tgt:
            continue
        if tgt in KNOWN_GONE:
            bare_gone.append(tgt)
            continue
        if exists(tgt):
            continue
        # a bare name may legitimately live under ops/ or tmp/ without a leading dir
        if any(os.path.exists(os.path.join(ROOT, d, tgt)) for d in ("ops", "tmp", "reports", "corpus")):
            continue
        dead_bare.append(tgt)
    if dead_bare:
        for d in sorted(set(dead_bare))[:10]:
            print(f"  FAIL  D2 裸路径指向不存在的文件: {d}")
        fail_n += 1
    else:
        print(f"  PASS  D2 所有裸路径引用都可达（{len(bare_gone)} 条属于已知缺失）")
        pass_n += 1

    # ---- D3 the allowlist must still be true --------------------------------------
    resurrected = [g for g in KNOWN_GONE if exists(g)]
    if resurrected:
        for r in resurrected:
            print(f"  FAIL  D3 已列入「已知缺失」但文件现在存在，白名单过期: {r}")
        fail_n += 1
    else:
        print(f"  PASS  D3 「已知缺失」白名单仍然成立（{len(KNOWN_GONE)} 条都确实不存在）")
        pass_n += 1

    # ---- positive control ----------------------------------------------------------
    # the regexes must actually fire on a dead reference, or D1/D2 measure nothing
    probe = "[x](definitely/not/here.md)"
    fired = bool(LINK.search(probe)) and not exists(LINK.search(probe).group(1))
    if fired:
        print("  PASS  阳性对照：一条死链会被 D1 抓到")
        pass_n += 1
    else:
        print("  FAIL  阳性对照未触发 —— D1 的正则匹配不到死链")
        fail_n += 1

    # R119 negative control: a path inside a URL must NOT be reported, but the same path
    # written bare must still be. Without both arms, "no dead bare paths" measures nothing.
    # Two arms, both required:
    #   raw     -> the same path appears TWICE (once inside the URL, once written bare)
    #   stripped-> it appears ONCE (only the bare one survives)
    # If the URL stripper silently stopped working, raw and stripped would both be 2; if it
    # over-stripped, both would be 0. Only 2-then-1 shows the fix discriminates.
    url_probe = "见 https://bend-lang.com/install.sh 与 lang.com/install.sh 两处"
    raw_n = len(BARE.findall(url_probe))
    stripped_n = len(BARE.findall(without_urls(url_probe)))
    if raw_n == 2 and stripped_n == 1:
        print(f"  PASS  阳性对照：URL 内的路径被剥掉、裸写的仍被抓（raw={raw_n} stripped={stripped_n}）")
        pass_n += 1
    else:
        print(f"  FAIL  R119 对照失效：raw={raw_n} stripped={stripped_n}（期望 2 -> 1）")
        fail_n += 1

    print(f"GATE {'PASS' if fail_n == 0 else 'FAIL'}  pass={pass_n} fail={fail_n} skip=0")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
