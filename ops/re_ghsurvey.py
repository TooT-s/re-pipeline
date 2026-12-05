#!/usr/bin/env python3
"""Survey the upstream repos behind every reverse-engineering tool on this box.

Drives the local headless Edge over CDP (ops/edge_cdp.py's plumbing) and reads
GitHub's *HTML* pages, so nothing here touches api.github.com and the
60-requests-per-hour anonymous quota is never consumed.

Per repo it records:
  * latest release tag + publish date   (from /releases/latest)
  * open issue count                    (from the Issues tab counter)
  * open issues: number, title, age, labels, comment count

Output: one JSON file (ops/.re_ghsurvey.json) plus a compact TSV on stdout.

Usage:
    python ops/re_ghsurvey.py                 # all repos, incremental
    python ops/re_ghsurvey.py --only jadx,capa
    python ops/re_ghsurvey.py --refresh       # ignore cache
    python ops/re_ghsurvey.py --report        # readable digest from cache
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

import urllib.request
import websocket

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, ".re_ghsurvey.json")
CDP_PORT = int(os.environ.get("CDP_PORT", "9223"))

# tool name -> (github owner/repo, why it matters locally)
REPOS: dict[str, tuple[str, str]] = {
    "kuna":         ("Noelo-Lab/kuna", "本机 Ghidra 反编译器替代品"),
    "radare2":      ("radareorg/radare2", "r2 MCP 后端"),
    "jadx":         ("skylot/jadx", "jadx / jadx-mcp 后端"),
    "apktool":      ("iBotPeaches/Apktool", "APK 反编译/重打包"),
    "capa":         ("mandiant/capa", "能力识别"),
    "floss":        ("mandiant/flare-floss", "字符串解密"),
    "yara-x":       ("VirusTotal/yara-x", "YARA 规则引擎"),
    "die":          ("horsicq/Detect-It-Easy", "查壳/编译器识别"),
    "de4dot":       ("de4dot/de4dot", ".NET 脱壳"),
    "goresym":      ("mandiant/GoReSym", "Go 符号恢复"),
    "frida":        ("frida/frida", "动态插桩"),
    "objection":    ("sensepost/objection", "Frida 运行时工具集"),
    "uv":           ("astral-sh/uv", "Python 工具链管理器"),
    "x64dbg":       ("x64dbg/x64dbg", "Windows 调试器"),
    "ghidra":       ("NationalSecurityAgency/ghidra", "pyghidra-mcp 内核"),
    "pyghidra-mcp": ("clearbluejar/pyghidra-mcp", "Ghidra MCP 服务"),
    "semble":       ("MinishLab/semble", "代码语义检索 MCP"),
    "wireshark-mcp": ("bx33661/Wireshark-MCP", "抓包分析 MCP"),
}

# 与本机用法强相关的关键词：命中即视为高价值 issue
HOT = (
    "crash", "segfault", "hang", "freeze", "deadlock", "timeout",
    "windows", "win32", "win64", "msvc",
    "install", "upgrade", "regression", "broken", "cannot", "can't", "unable",
    "memory", "leak", "oom", "slow", "performance",
    "python 3.1", "pydantic", "import error", "modulenotfound",
)

JS_ISSUES = r"""
(() => {
  const out = [];
  const seen = new Set();
  // 2026-12 的 GitHub issue 列表是 React 渲染：每条是一个 li.listItem，
  // 标题链接带 data-testid="issue-listitem-title-link"。
  const anchors = document.querySelectorAll('[data-testid="issue-listitem-title-link"]');
  for (const a of anchors) {
    const m = (a.getAttribute('href') || '').match(/\/issues\/(\d+)/);
    if (!m) continue;
    const num = Number(m[1]);
    if (seen.has(num)) continue;
    seen.add(num);

    const li = a.closest('li') || a.parentElement;
    const title = (a.textContent || '').trim().replace(/\s+/g, ' ');

    // 时间：opened / updated 都在 relative-time 里，取第一个当 opened
    const times = Array.from((li || document).querySelectorAll('relative-time'))
      .map(t => (t.getAttribute('datetime') || t.textContent || '').trim())
      .filter(Boolean);

    // 评论数在 svg 的 aria-label，形如 "3 comments"
    let comments = 0;
    for (const svg of (li || document).querySelectorAll('svg[aria-label]')) {
      const mm = (svg.getAttribute('aria-label') || '').match(/^(\d+)\s+comments?$/i);
      if (mm) { comments = Number(mm[1]); break; }
    }

    // 标签：React 版把标签渲染成带 label 名的 pill
    let labels = Array.from((li || document).querySelectorAll('a[href*="label%3A"], a[href*="/labels/"]'))
      .map(x => (x.textContent || '').trim())
      .filter(Boolean);
    labels = [...new Set(labels)];

    out.push({num, title, labels, comments, opened: times[0] || '', updated: times[1] || ''});
  }
  return JSON.stringify(out);
})()
"""

JS_RELEASE = r"""
(() => {
  const h = document.querySelector('h1, [data-testid="release-title"]');
  const t = document.querySelector('relative-time, time-ago');
  const tag = location.pathname.split('/').pop();
  return JSON.stringify({
    tag: tag,
    heading: h ? (h.textContent || '').trim().replace(/\s+/g, ' ') : '',
    when: t ? (t.getAttribute('datetime') || t.getAttribute('title') || '').trim() : '',
    url: location.href
  });
})()
"""

JS_COUNT = r"""
(() => {
  // Issues 标签页计数器形如 "Issues\n8 (8)"
  const el = document.querySelector('#issues-repo-tab-count, [data-tab-item="i1issues-tab"] .Counter');
  const body = document.body ? document.body.innerText : '';
  const m = body.match(/Issues\s*\n?\s*(\d+)/);
  return JSON.stringify({counter: el ? el.textContent.trim() : null, fromBody: m ? Number(m[1]) : null});
})()
"""


# --------------------------------------------------------------------------
# CDP plumbing (same model as ops/edge_cdp.py, kept local so this file is
# runnable on its own)
# --------------------------------------------------------------------------
class Browser:
    def __init__(self, port: int = CDP_PORT):
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=5) as r:
            url = json.load(r)["webSocketDebuggerUrl"]
        self.ws = websocket.create_connection(url, timeout=15)
        self.n = 0

    def _send(self, method, params=None, session_id=None):
        self.n += 1
        msg = {"id": self.n, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        self.ws.send(json.dumps(msg))
        return self.n

    def _wait(self, mid, timeout=45.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.ws.settimeout(max(0.1, deadline - time.time()))
            try:
                raw = self.ws.recv()
            except websocket.WebSocketTimeoutException:
                break
            if not raw:
                continue
            d = json.loads(raw)
            if d.get("id") == mid:
                if "error" in d:
                    raise RuntimeError(str(d["error"]))
                return d.get("result", {})
        raise TimeoutError(f"cdp {mid}")

    def get(self, url: str, js: str, wait_load: float = 12.0) -> dict:
        """Open a fresh tab, navigate, evaluate js, close."""
        tid = self._wait(self._send("Target.createTarget", {"url": "about:blank"}))["targetId"]
        sid = self._wait(self._send("Target.attachToTarget", {"targetId": tid, "flatten": True}))["sessionId"]
        try:
            self._wait(self._send("Page.enable", None, sid))
            self._wait(self._send("Runtime.enable", None, sid))
            self._wait(self._send("Page.navigate", {"url": url}, sid))
            # 等 loadEventFired，最多 wait_load 秒；GitHub 有时不触发就按超时继续
            deadline = time.time() + wait_load
            while time.time() < deadline:
                self.ws.settimeout(max(0.1, deadline - time.time()))
                try:
                    raw = self.ws.recv()
                except websocket.WebSocketTimeoutException:
                    break
                if not raw:
                    continue
                d = json.loads(raw)
                if d.get("method") == "Page.loadEventFired":
                    break
            res = self._wait(
                self._send(
                    "Runtime.evaluate",
                    {"expression": js, "returnByValue": True, "awaitPromise": False},
                    sid,
                )
            )
            val = (res.get("result") or {}).get("value")
            return json.loads(val) if isinstance(val, str) and val.startswith(("{", "[")) else {"raw": val}
        finally:
            try:
                self._send("Target.closeTarget", {"targetId": tid})
            except Exception:
                pass

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass


def is_hot(title: str, labels: list[str]) -> bool:
    blob = (title + " " + " ".join(labels)).lower()
    return any(k in blob for k in HOT)


def survey_one(browser: Browser, name: str, repo: str, why: str) -> dict:
    rec: dict = {"name": name, "repo": repo, "why": why, "at": time.strftime("%Y-%m-%dT%H:%M:%S")}

    # 1) 最新 release（走 /releases/latest，302 跳到具体 tag）
    try:
        rel = browser.get(f"https://github.com/{repo}/releases/latest", JS_RELEASE)
        rec["release"] = rel
    except Exception as e:
        rec["release"] = {"error": f"{type(e).__name__}: {e}"}

    # 2) 打开的 issue（HTML 列表，按最近更新排序）
    try:
        cnt = browser.get(f"https://github.com/{repo}/issues", JS_COUNT)
        rec["issueCounter"] = cnt
    except Exception as e:
        rec["issueCounter"] = {"error": f"{type(e).__name__}: {e}"}

    try:
        issues = browser.get(
            f"https://github.com/{repo}/issues?q=is%3Aissue+is%3Aopen+sort%3Aupdated-desc",
            JS_ISSUES,
        )
        if isinstance(issues, dict):
            issues = issues.get("raw") or []
        for it in issues:
            it["hot"] = is_hot(it.get("title", ""), it.get("labels") or [])
        rec["issues"] = issues
        rec["hot"] = [i for i in issues if i.get("hot")]
    except Exception as e:
        rec["issues"] = []
        rec["hot"] = []
        rec["issuesError"] = f"{type(e).__name__}: {e}"

    return rec


def load_cache() -> dict:
    try:
        with open(CACHE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_cache(d: dict) -> None:
    tmp = CACHE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1)
    os.replace(tmp, CACHE)


def report(cache: dict) -> None:
    for name, r in cache.items():
        rel = r.get("release") or {}
        tag = rel.get("tag") or "?"
        when = (rel.get("when") or "")[:10]
        cnt = (r.get("issueCounter") or {}).get("fromBody")
        issues = r.get("issues") or []
        hot = r.get("hot") or []
        print(f"\n### {name}  ->  {r.get('repo')}")
        print(f"  latest={tag}  ({when})   open_issues={cnt}  fetched={len(issues)}  hot={len(hot)}")
        for h in hot[:12]:
            labs = ",".join(h.get("labels") or [])
            print(f"    #{h['num']:<6} {h['title'][:96]}  [{labs}]")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--report", action="store_true")
    ap.add_argument("--max-age-hours", type=float, default=12.0)
    args = ap.parse_args()

    cache = load_cache()
    if args.report:
        report(cache)
        return 0

    names = [n for n in REPOS if not args.only or n in args.only.split(",")]
    todo = []
    now = time.time()
    for n in names:
        r = cache.get(n)
        if args.refresh or not r:
            todo.append(n)
            continue
        try:
            age_h = (now - time.mktime(time.strptime(r["at"], "%Y-%m-%dT%H:%M:%S"))) / 3600
        except Exception:
            age_h = 1e9
        if age_h > args.max_age_hours:
            todo.append(n)

    print(f"# {len(names)} repos, {len(todo)} to fetch", file=sys.stderr)

    if todo:
        br = Browser()
        try:
            for i, n in enumerate(todo, 1):
                repo, why = REPOS[n]
                print(f"[{i}/{len(todo)}] {n} ({repo})", file=sys.stderr)
                try:
                    cache[n] = survey_one(br, n, repo, why)
                except Exception as e:
                    cache[n] = {"name": n, "repo": repo, "why": why,
                                "at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                                "fatal": f"{type(e).__name__}: {e}"}
                save_cache(cache)
        finally:
            br.close()

    # 紧凑 TSV 概览
    print("tool\trepo\tlatest\tpublished\topen\thot")
    for n, r in cache.items():
        if args.only and n not in args.only.split(","):
            continue
        rel = r.get("release") or {}
        print("\t".join([
            n,
            r.get("repo", ""),
            rel.get("tag") or "?",
            (rel.get("when") or "")[:10],
            str((r.get("issueCounter") or {}).get("fromBody") or "?"),
            str(len(r.get("hot") or [])),
        ]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
