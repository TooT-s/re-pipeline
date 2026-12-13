# -*- coding: utf-8 -*-
"""对 F1/F4/F5 的新断言做变异验证。

只有「把已知正确的代码改坏 → gate 必须 FAIL」才能证明新断言有判别力。
每轮：沙箱 = 完整 ops/（含 recli.py！上一轮漏它导致 48 条假 FAIL）+ 改坏的库 + gate。
"""
import io, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OPS = os.path.join(ROOT, "ops")

MUTANTS = [
    ("F1-去掉剥头handler", "gh_batch_lib.py",
     "    return _opener().open(req, timeout=timeout)",
     "    return urllib.request.urlopen(req, timeout=timeout)"),
    ("F1-only比hostname", "gh_batch_lib.py",
     "        if _origin(req.full_url) != _origin(newurl):",
     "        if ((urllib.parse.urlsplit(req.full_url).hostname or '') !=\n"
     "                (urllib.parse.urlsplit(newurl).hostname or '')):"),
    # 注：原先这里还有一个 "F1-不剥unredirected" 变异体，删掉 pop 后长期 SURVIVED。
    # 查明原因是 stdlib 的 redirect_request 从不复制 unredirected_hdrs，那两行
    # 本就是不可达代码（已删除）。变异体随之删除——留着一个改不坏的变异体，
    # 只会让人下次误以为漏了检查。
    ("F4-fetch不读ref", "gh-batch.py",
     '    ref = (getattr(args, "ref", None) or sp["ref"] or None)',
     '    ref = (sp["ref"] or None)'),
    ("F4-clone不读ref", "gh-batch.py",
     '        ref = (getattr(args, "ref", None) or sp.get("ref") or None)',
     '        ref = (sp.get("ref") or None)'),
    ("F4-clone不写回sp", "gh-batch.py",
     '        sp["ref"] = ref\n',
     ""),
    ("F5-is_rate_limit退化成只看action", "gh_batch_lib.py",
     "        if a == \"retry\":\n            return not (self.status and 500 <= int(self.status) < 600)\n        return False",
     "        if a == \"retry\":\n            return True\n        return False"),
    ("F5-stop_reason不区分5xx", "gh_batch_lib.py",
     "            if self.status and 500 <= int(self.status) < 600:\n                return \"upstream\"",
     "            if False:\n                return \"upstream\""),
    ("F5-退回子串猜测(gh-batch)", "gh-batch.py",
     "            stop_reason = exc.stop_reason",
     '            stop_reason = "quota" if "限流" in str(exc) else "invalid"'),
    ("F2-incomplete被忽略", "gh-batch.py",
     '    if stop_reason == "complete" and incomplete:\n        stop_reason = "incomplete"',
     '    if False:\n        stop_reason = "incomplete"'),
    ("F3-crawl忽略incomplete", "gh_batch_lib.py",
     '            if whole and win_incomplete:',
     '            if False:'),
    ("F5-终止集漏掉新值", "gh_batch_lib.py",
     '_TERMINAL_STOPS = ("quota", "auth", "transport", "invalid", "notfound",\n'
     '                   "retry", "fail", "secondary_limit", "upstream")',
     '_TERMINAL_STOPS = ("quota", "auth", "transport")'),
    # rate verdict 三态：每个变异体打掉一个不同的 case，证明判据不是「整体
    # verdict 碰巧不对」而是逐条有判别力。
    ("R1-rate去掉HTTP状态断言", "gh-batch.py",
     '        ev.record("HTTP \u72b6\u6001", status, 200, mode="equal")\n',
     ''),
    ("R2-rate配额断言退化成note", "gh-batch.py",
     '        ev.assert_count(rl.get("limit") or 0, 1, "search \u914d\u989d\u4e0a\u9650\u5df2\u8bfb\u5230")',
     '        ev.assert_note("search \u914d\u989d\u4e0a\u9650\u5df2\u8bfb\u5230", rl.get("limit"))'),
    ("R3-rate耗尽不判unknown", "gh-batch.py",
     '        if rl.get("remaining") == 0:\n'
     '            ev.assert_unknown("search \u914d\u989d\u53ef\u7528", "search \u914d\u989d\u5df2\u8017\u5c3d")\n',
     ''),
    ("R4-rate读不到也记成功", "gh-batch.py",
     '        ev.assert_unknown("\u8bfb\u5230\u914d\u989d", "%s: %s" % (action, msg))',
     '        ev.record("\u8bfb\u5230\u914d\u989d", msg, msg)'),
    # 文案判据的阳性对照：把两处真实的坏文案放回去，gate 必须红。
    # 这两条证明判据不是「碰巧没命中」，而是真能抓到人读的字。
    ("H1-hint退回merge动词", "gh-batch.py",
     '"hint": "\u5148\u8dd1 crawl --index-dir\uff0c\u6216\u7528 index --rows-from '
     '\u5e76\u5165\u65e2\u6709\u884c\u6587\u4ef6"',
     '"hint": "\u5148\u8dd1 crawl --index-dir / merge --rows-from"'),
    ("H2-动词表退回--dir", "gh-batch.py",
     '    index    --index-dir D       \u589e\u91cf\u7d22\u5f15',
     '    index    --dir D            \u589e\u91cf\u7d22\u5f15'),
]


def run_gate(sandbox):
    r = subprocess.run([sys.executable, os.path.join(sandbox, "tmp", "gate_gh_batch.py")],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=900)
    out = (r.stdout or "") + (r.stderr or "")
    passed = failed = -1
    for ln in out.splitlines():
        if ln.startswith("PASS ") and "FAIL" in ln:
            parts = ln.replace("=", " ").split()
            try:
                passed = int(parts[parts.index("PASS") + 1])
                failed = int(parts[parts.index("FAIL") + 1])
            except Exception:
                pass
    return passed, failed, out


def main():
    base = tempfile.mkdtemp(prefix="mut2_")
    shutil.copytree(OPS, os.path.join(base, "ops"))
    os.makedirs(os.path.join(base, "tmp"))
    shutil.copy(os.path.join(ROOT, "tmp", "gate_gh_batch.py"),
                os.path.join(base, "tmp", "gate_gh_batch.py"))

    p, f, out = run_gate(base)
    print("baseline（未变异）: PASS %d FAIL %d  %s"
          % (p, f, "OK" if (p > 0 and f == 0) else "**基线坏了，后面全无意义**"))
    if f != 0 or p <= 0:
        print(out[-3000:])
        return 2

    results = []
    for name, fname, old, new in MUTANTS:
        path = os.path.join(base, "ops", fname)
        orig = io.open(path, encoding="utf-8").read()
        if old not in orig:
            print("%-28s ANCHOR-MISSING" % name)
            results.append((name, "ANCHOR"))
            continue
        io.open(path, "w", encoding="utf-8").write(orig.replace(old, new, 1))
        try:
            p2, f2, out2 = run_gate(base)
            killed = (f2 > 0) or (p2 < 0)
            verdict = "KILLED" if killed else "SURVIVED"
            print("%-28s PASS %-4d FAIL %-3d %s" % (name, p2, f2, verdict))
            results.append((name, verdict))
        finally:
            io.open(path, "w", encoding="utf-8").write(orig)

    print()
    killed = sum(1 for _, v in results if v == "KILLED")
    print("杀死 %d/%d" % (killed, len(results)))
    for n, v in results:
        if v != "KILLED":
            print("  存活:", n, v)
    shutil.rmtree(base, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
