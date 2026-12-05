# -*- coding: utf-8 -*-
"""dbs 的 current_exists 不该当失败判据。

headless `idat -A` 不会自动落盘 .i64，所以 current_exists=false 是正常状态。
真正的"能落盘"证明在 save 动词里。这里改成记录 + 条件断言。
"""
import ast
import io

SRC = "ops/ida-batch.py"
with io.open(SRC, encoding="utf-8", newline="") as fh:
    s = fh.read()
crlf = "\r\n" in s
if crlf:
    s = s.replace("\r\n", "\n")

old = '''    elif mode == "dbs":
        ev.assert_note("当前数据库", payload.get("current_database"))
        if payload.get("current_database"):
            ev.assert_eq(bool(payload.get("current_exists")), True,
                         "当前 idb 文件确实存在")
        ev.assert_count(payload.get("found_count") or 0, 0,
                        "磁盘扫描到的 .i64/.idb 数")
        ev.assert_note("databases 的来源",
                       "磁盘扫描 (headless 一次只挂一个库, 没有 GUI 列表)")'''
assert old in s, "dbs evaluate 锚点缺失"
new = '''    elif mode == "dbs":
        ev.assert_note("当前数据库", payload.get("current_database"))
        # headless `idat -A` 不自动落盘, current_exists=false 是**正常状态**,
        # 不是失败 —— 能不能落盘由 save 动词证明。这里只记录观测值。
        ev.assert_note("当前 idb 是否已在磁盘上", bool(payload.get("current_exists")))
        ev.assert_count(payload.get("found_count") or 0, 0,
                        "磁盘扫描到的 .i64/.idb 数")
        ev.assert_note("databases 的来源",
                       "磁盘扫描 (headless 一次只挂一个库, 没有 GUI 列表)")
        for row in (payload.get("databases") or [])[:5]:
            ev.assert_count(row.get("size") or 0, 1, "扫描到的库有字节数: %s"
                            % row.get("name"))'''
s = s.replace(old, new, 1)

if crlf:
    s = s.replace("\n", "\r\n")
ast.parse(s)
with io.open(SRC, "w", encoding="utf-8", newline="") as fh:
    fh.write(s)
print("ok")
