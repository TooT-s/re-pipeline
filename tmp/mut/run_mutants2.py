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
