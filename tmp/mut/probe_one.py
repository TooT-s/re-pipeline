# -*- coding: utf-8 -*-
"""单个变异体：看 gate 到底在哪一段停下，是断言 FAIL 还是异常中断。"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
d = tempfile.mkdtemp(prefix="probe_", dir=HERE)
ops = os.path.join(d, "ops"); os.makedirs(ops)
td = os.path.join(d, "tmp"); os.makedirs(td)
shutil.copy(os.path.join(ROOT,"ops","gh_batch_lib.py"), os.path.join(ops,"gh_batch_lib.py"))
shutil.copy(os.path.join(ROOT,"ops","gh-batch.py"), os.path.join(ops,"gh-batch.py"))
shutil.copy(os.path.join(ROOT,"tmp","gate_gh_batch.py"), os.path.join(td,"gate_gh_batch.py"))
f = os.path.join(ops,"gh_batch_lib.py")
s = open(f,encoding="utf-8").read()
old='            if any(p == ".." for p in parts) or name.startswith("/") or ":" in parts[0]:'
new='            if name.startswith("/") or ":" in parts[0]:'
assert old in s
open(f,"w",encoding="utf-8").write(s.replace(old,new,1))
env=dict(os.environ); env["PYTHONIOENCODING"]="utf-8"
p=subprocess.run([sys.executable, os.path.join(td,"gate_gh_batch.py"), "-v"],
                 capture_output=True,text=True,encoding="utf-8",errors="replace",env=env,cwd=ops)
out=(p.stdout or "")+(p.stderr or "")
lines=out.splitlines()
print("rc=",p.returncode,"total_lines=",len(lines))
print("--- 最后 20 行 ---")
for l in lines[-20:]: print(l)
print("--- 有没有 Traceback / 异常 ---")
hit=[l for l in lines if "Traceback" in l or "Error" in l or "异常" in l]
print("\n".join(hit[:15]) if hit else "(无)")
shutil.rmtree(d, ignore_errors=True)
