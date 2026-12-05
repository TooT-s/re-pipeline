# -*- coding: utf-8 -*-
"""cli-ida 从 14 → 16 verbs；audit MAP 里 IDA 两项 gap → covered。"""
import ast
import io

# ---------- 1. cli_backends.py (CRLF) ----------
SRC = "ops/cli_backends.py"
with io.open(SRC, encoding="utf-8", newline="") as fh:
    s = fh.read()
crlf = "\r\n" in s
if crlf:
    s = s.replace("\r\n", "\n")

old_note = '"jadx 1.5.6; 26 verbs;'
assert old_note in s, "jadx note 锚点缺失（先确认 jadx 已同步）"

# 找 cli-ida 的 verbs 块尾
ida_key = s.index('"cli-ida": {')
ida_end = s.index('    },\n    "cli-ghidra"', ida_key)
blk = s[ida_key:ida_end]
assert '"script"' in blk, "cli-ida verbs 里没有 script"
old_tail = '            "script":    {"needs_binary": True, "needs_script": True},'
assert old_tail in blk, "cli-ida script 行锚点缺失"
new_tail = ('            "script":    {"needs_binary": True, "needs_script": True},\n'
            '            # 官方 ida-mcp 的 list_databases / save_database\n'
            '            "dbs":       {"needs_binary": True},\n'
            '            "save":      {"needs_binary": True},')
s = s[:ida_key] + blk.replace(old_tail, new_tail, 1) + s[ida_end:]

old_ida_note = ('        "note": ("IDA 9.x headless; 14 verbs; '
                'triage 只跑 4 步验证列表身份, 不做完整分析; --envelope 用证据契约")')
if old_ida_note in s:
    s = s.replace(old_ida_note,
                  '        "note": ("IDA 9.x headless; 16 verbs; '
                  'triage 只跑 4 步验证列表身份, 不做完整分析; --envelope 用证据契约; '
                  'dbs=当前库+磁盘扫描(缓存单库无 GUI 列表), save 实测落盘 5.17 MB .i64")', 1)

if crlf:
    s = s.replace("\n", "\r\n")
ast.parse(s)
with io.open(SRC, "w", encoding="utf-8", newline="") as fh:
    fh.write(s)
print("cli_backends ok")

# ---------- 2. gui-gap-audit.py (LF) ----------
SRC2 = "ops/gui-gap-audit.py"
with io.open(SRC2, encoding="utf-8", newline="") as fh:
    s2 = fh.read()
map_start = s2.index("MAP = {")
head, tail = s2[:map_start], s2[map_start:]

PAIRS = [
    ('"list_databases":                 ("gap", ""),',
     '"list_databases":                 ("covered", "dbs"),'),
    ('"save_database":                  ("gap", ""),',
     '"save_database":                  ("covered", "save"),'),
]
n = 0
for old, new in PAIRS:
    if old in tail:
        tail = tail.replace(old, new, 1)
        n += 1
    else:
        print("WARN 未命中:", old[:44])

s2 = head + tail
ast.parse(s2)
with io.open(SRC2, "w", encoding="utf-8", newline="") as fh:
    fh.write(s2)
print("audit replaced=%d gap_left=%d" % (n, s2.count('("gap", ""')))
