import os, subprocess, sys, tempfile, time
sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
OPS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ops")
sys.path.insert(0, OPS)
sys.argv = [sys.argv[0]]
import importlib.util
spec = importlib.util.spec_from_file_location("tb", os.path.join(OPS, "triage-batch.py"))
tb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tb)

PY = sys.executable
tmp = tempfile.mkdtemp(prefix="probe-retry-")
counter = os.path.join(tmp, "n.txt")

# 第一次：跑 4 秒后以 0xC0000005 退出；第二次：挂到超时
child = os.path.join(tmp, "child.py")
with open(child, "w", encoding="utf-8") as fh:
    fh.write(r'''
import os, sys, time
c = r"%s"
n = int(open(c).read()) if os.path.exists(c) else 0
open(c, "w").write(str(n + 1))
if n == 0:
    time.sleep(4)
    sys.exit(0xC0000005)
time.sleep(300)
''' % counter)

ev = tb.Evidence(provider="floss", provider_version="probe", operation="floss",
              subject="probe", authority="artifact")
t_ev = time.time()
run, attempts, all_runs = tb.run_with_retry([PY, child], timeout=10, retries=3)
ev.note_run(run, label="floss", runs=all_runs)
env = ev.envelope({"mode": "floss"})
print("attempts        =", attempts)
print("last exit       =", run.exit_code, "timed_out =", run.timed_out)
print("last duration   = %.2fs" % (run.duration_ms / 1000.0))
print("wall since Ev   = %.2fs" % (time.time() - t_ev))
print("timing block    =", env.get("timing"))
print("limits          =", env.get("limitations"))
gap = env["timing"]["elapsed_s"] - run.duration_ms / 1000.0
print("GAP             = %.2fs" % gap)
