# -*- coding: utf-8 -*-
"""变异测试：每个变异体都必须让 gate 变 FAIL，且沙箱未变异基线必须 0 FAIL。

关键教训（第一版写错的地方）：沙箱里只拷了 gh_batch_lib.py / gh-batch.py，
漏了 `ops/recli.py`，于是 48 条 FAIL 全是 ModuleNotFoundError —— 与变异无关。
没有「沙箱基线 0 FAIL」这个阳性对照，「5/5 全杀死」只是把崩掉当成了杀死。
"""
import os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

# CLI 依赖的同目录模块（必须一起拷，否则 gate 里所有 CLI 用例都因 import 失败而 FAIL）
CLI_DEPS = ["gh_batch_lib.py", "recli.py", "gh-batch.py"]

MUTANTS = [
    ("tar-drop-dotdot", "gh_batch_lib.py",
     '            if any(p == ".." for p in parts) or name.startswith("/") or ":" in parts[0]:',
     '            if name.startswith("/") or ":" in parts[0]:',
     "safe_extract_tar 不再拒 `..` —— 穿越闸门失效"),
    ("tar-allow-device", "gh_batch_lib.py",
     '            if not (m.isreg() or m.isdir() or m.issym()):',
     '            if False:',
     "safe_extract_tar 不再拒硬链/设备/管道"),
    ("status-403-order", "gh_batch_lib.py",
     '        if "secondary" in low or "concurrency" in low or "abuse" in low:',
     '        if False:',
     "403 丢掉二级限流判定 —— 二级限流被吞成 fail"),
    ("status-403-quota-first", "gh_batch_lib.py",
     '        if "rate limit" in low or ra:',
     '        if True:',
     "403 恒判 quota —— 非限流 403 被误报成限流"),
    ("status-422-drop-errors", "gh_batch_lib.py",
     '        errs = data.get("errors") if isinstance(data, dict) else None',
     '        errs = None',
     "422 不再读 errors[] —— 最有用那句被丢"),
    ("status-401-noauth", "gh_batch_lib.py",
     '    if status == 401:',
     '    if False:',
     "401 不再判 auth —— 过期 token 被报成 generic fail"),
    ("extract-no-inside", "gh_batch_lib.py",
     '            if not _inside(target):',
     '            if False:',
     "safe_extract_tar 不再查归一后是否越界"),
]

def sandbox():
    d = tempfile.mkdtemp(prefix="mut_", dir=HERE)
    ops = os.path.join(d, "ops"); os.makedirs(ops)
    td = os.path.join(d, "tmp"); os.makedirs(td)
    for f in CLI_DEPS:
        src = os.path.join(ROOT, "ops", f)
        if os.path.exists(src):
            shutil.copy(src, os.path.join(ops, f))
    shutil.copy(os.path.join(ROOT, "tmp", "gate_gh_batch.py"),
                os.path.join(td, "gate_gh_batch.py"))
    return d, ops, td

def run_gate(td, ops):
    env = dict(os.environ); env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run([sys.executable, os.path.join(td, "gate_gh_batch.py")],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env=env, cwd=ops)
    out = (p.stdout or "") + (p.stderr or "")
    m = re.search(r"PASS (\d+)\s+FAIL (\d+)", out)
    return p.returncode, (int(m.group(1)), int(m.group(2))) if m else (None, None), out

print("=" * 72)
# ── 阳性对照：未变异沙箱必须 0 FAIL，否则后面任何「杀死」都不算证据 ──
d, ops, td = sandbox()
rc, (gp, gf), out = run_gate(td, ops)
print("[BASELINE] rc=%s PASS=%s FAIL=%s" % (rc, gp, gf))
baseline_ok = (rc == 0 and gf == 0)
print("           基线判定:", "OK（沙箱与真机一致，0 FAIL）" if baseline_ok else "BROKEN（沙箱本身失败，变异结论无效）")
if not baseline_ok:
    bad = [l for l in out.splitlines() if l.startswith("FAIL")]
    print("           基线 FAIL 前 5 条:", bad[:5])
shutil.rmtree(d, ignore_errors=True)
if not baseline_ok:
    print("=" * 72)
    print("中止：没有可信基线就不能判变异体。")
    sys.exit(2)

print("=" * 72)
results = []
for name, fname, old, new, desc in MUTANTS:
    d, ops, td = sandbox()
    f = os.path.join(ops, fname)
    s = open(f, encoding="utf-8").read()
    if old not in s:
        print("\n[SKIP] %-24s 变异锚点不存在" % name)
        results.append((name, "SKIP"))
        shutil.rmtree(d, ignore_errors=True)
        continue
    open(f, "w", encoding="utf-8").write(s.replace(old, new, 1))
    rc, (gp, gf), out = run_gate(td, ops)
    killed = rc != 0
    # 判据干净性：变异体的 FAIL 里不得出现 import 崩溃
    crashy = "ModuleNotFoundError" in out or "Traceback (most recent call last)" in out
    tag = "KILLED" if killed else "SURVIVED"
    if killed and crashy:
        tag = "KILLED?CRASH"
    print("\n[%s] %-24s rc=%s PASS=%s FAIL=%s%s"
          % (tag, name, rc, gp, gf, "  <-- FAIL 中含崩溃" if crashy else ""))
    print("        %s" % desc)
    if not killed:
        print("        >>> 判别力缺口")
    results.append((name, tag))
    shutil.rmtree(d, ignore_errors=True)

print("\n" + "=" * 72)
k = sum(1 for _, s in results if s == "KILLED")
surv = [n for n, s in results if s == "SURVIVED"]
crash = [n for n, s in results if s == "KILLED?CRASH"]
sk = [n for n, s in results if s == "SKIP"]
print("KILLED %d   SURVIVED %d   CRASHY %d   SKIP %d   共 %d"
      % (k, len(surv), len(crash), len(sk), len(results)))
if surv:  print("存活（判别力缺口）:", ", ".join(surv))
if crash: print("含崩溃的杀死（需复核）:", ", ".join(crash))
print("=" * 72)
sys.exit(0 if not surv and not crash and not sk else 1)
