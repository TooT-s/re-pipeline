# -*- coding: utf-8 -*-
"""去掉重复的 cmd_plt（第二个定义）与重复的 --plt-grep 参数。

重复的起因：patch_plt_verb.py 第一次写文件成功但随后断言失败，
重跑时整段 CMD_PLT 又被插了一次。
"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TARGET = os.path.join(ROOT, "ops", "uc-batch.py")
src = io.open(TARGET, encoding="utf-8").read()

# ── 1) 只保留第一个 cmd_plt ─────────────────────────────────────────
marker = "def cmd_plt(e, args, ev):"
first = src.find(marker)
second = src.find(marker, first + 1)
assert first != -1 and second != -1, "cmd_plt count=%d" % (
    src.count(marker))
main_at = src.find("def main(", second)
assert main_at != -1
src = src[:second] + src[main_at:]

# ── 2) 去掉重复的 --plt-grep/--at 参数块 ────────────────────────────
dup = ('    ap.add_argument("--plt-grep", dest="plt_grep", default=None,\n'
       '                    help="plt 动词：按外部符号名过滤")\n'
       '    ap.add_argument("--at", action="append", default=[],\n'
       '                    help="plt 动词：要解析的地址，可重复")')
n = src.count(dup)
if n > 1:
    # 保留第一个，删掉其余
    i = src.find(dup)
    head = src[:i + len(dup)]
    tail = src[i + len(dup):].replace(dup, "")
    src = head + tail
    print("removed %d duplicate arg blocks" % (n - 1))

io.open(TARGET, "w", encoding="utf-8", newline="\n").write(src)
compile(src, TARGET, "exec")

# ── 3) 自检 ─────────────────────────────────────────────────────────
print("cmd_plt count:", src.count(marker))
print("plt-grep count:", src.count("--plt-grep"))
print("--at count:", src.count('"--at"'))
print("VERBS:", [l.strip() for l in src.split("\n") if l.startswith("VERBS")])
print("ok")
