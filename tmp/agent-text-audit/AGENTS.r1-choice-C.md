# AGENTS.md
逆向工程工作区。驱动层在 ops/*.py（纯 stdlib Python，解释器 D:/python.exe）。
判据在 tmp/gate_*.py，台账 tmp/gates.json；跑法：D:/python.exe tmp/run_all_gates.py（默认 fast 档）、
--changed 只跑与改动相交的、--only a,b 点名；台账自检：D:/python.exe tmp/gate_manifest_check.py。
报告在 reports/。仓库是白名单制（见 .gitignore），二进制不入 git。
