#!/usr/bin/env python3
"""Fetch the full text of specific GitHub issues through Edge (no API quota).

Usage:
    python ops/re_issue_read.py owner/repo 4107
    python ops/re_issue_read.py owner/repo 4107 826 1157
"""
from __future__ import annotations

import json
import re
import sys

sys.path.insert(0, __file__.rsplit("\\", 1)[0].rsplit("/", 1)[0])
from re_ghsurvey import Browser  # noqa: E402

JS = r"""
(() => {
  const pick = (sel) => { const e = document.querySelector(sel); return e ? (e.innerText || '').trim() : ''; };
  // 正文：React 版 issue 用 markdown-body；老版是 .comment-body
  let body = pick('[data-testid="issue-body"]') || pick('.markdown-body');
  if (!body) {
    const c = document.querySelectorAll('.comment-body, [data-testid="comment-body"]');
    body = Array.from(c).map(x => (x.innerText || '').trim()).join('\n---\n');
  }
  const title = pick('h1') || document.title;
  const state = pick('[data-testid="header-state"]') || '';
  const labels = Array.from(document.querySelectorAll('a[href*="label%3A"], a[href*="/labels/"]'))
    .map(x => (x.textContent || '').trim()).filter(Boolean);
  const times = Array.from(document.querySelectorAll('relative-time'))
    .map(t => (t.getAttribute('datetime') || t.textContent || '').trim()).filter(Boolean);
  const comments = document.querySelectorAll('[data-testid="comment"], .js-timeline-item .comment').length;
  return JSON.stringify({title, state, labels: [...new Set(labels)], times: times.slice(0, 4), comments, body});
})()
"""


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    repo, nums = argv[1], argv[2:]
    br = Browser()
    try:
        for n in nums:
            url = f"https://github.com/{repo}/issues/{n}"
            try:
                d = br.get(url, JS, wait_load=16)
            except Exception as e:
                print(f"### {repo}#{n}  ERROR {type(e).__name__}: {e}")
                continue
            body = re.sub(r"\n{3,}", "\n\n", d.get("body") or "")
            print(f"\n{'='*78}")
            print(f"### {repo}#{n}  {d.get('title','')}")
            print(f"    state={d.get('state','')}  labels={','.join(d.get('labels') or [])}")
            print(f"    times={'; '.join(d.get('times') or [])}")
            print(f"{'-'*78}")
            print(body[:3500])
            if len(body) > 3500:
                print(f"... [truncated, total {len(body)} chars]")
    finally:
        br.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
