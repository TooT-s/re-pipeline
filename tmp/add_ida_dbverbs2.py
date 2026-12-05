# -*- coding: utf-8 -*-
"""ida-batch.py 加 dbs / save 两个动词（IDA 侧最后 2 项官方缺口）。

做法：在 `_BODY = {` 之后立刻插入两个新条目（不碰现有条目，避免引号嵌套）。
"""
import ast
import io

SRC = "ops/ida-batch.py"
with io.open(SRC, encoding="utf-8", newline="") as fh:
    s = fh.read()
crlf = "\r\n" in s
if crlf:
    s = s.replace("\r\n", "\n")

TQ = "'" * 3

# ---- 1. VERBS ----
old = ('VERBS = ("funcs", "decompile", "xrefs", "strings", "imports", "entries",\n'
       '         "segments", "batch", "microcode", "ctree", "lvars", "types", "patch",\n'
       '         "script")')
assert old in s, "VERBS 锚点缺失"
new = ('VERBS = ("funcs", "decompile", "xrefs", "strings", "imports", "entries",\n'
       '         "segments", "batch", "microcode", "ctree", "lvars", "types", "patch",\n'
       '         "script", "dbs", "save")')
s = s.replace(old, new, 1)

# ---- 2. _BODY 里插入两个新条目（紧跟 _BODY = { 之后）----
dbs_body = r'''
# headless 一次 idat 进程只挂一个库, 没有 GUI 那样的"已打开列表"。
# 真实语义 = 当前库 + 磁盘扫描; 两者都报, 别让消费方误以为是 GUI 列表。
cur = None
try:
    cur = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
except Exception:
    try:
        cur = idc.get_idb_path()
    except Exception:
        cur = None
cur_exists = bool(cur) and os.path.isfile(cur)

scan_dir = ARGS.get("scan_dir") or (os.path.dirname(cur) if cur else "")
found = []
if scan_dir and os.path.isdir(scan_dir):
    rx, lim = _rx(), _limit()
    try:
        names = sorted(os.listdir(scan_dir))
    except Exception:
        names = []
    for nm in names:
        low = nm.lower()
        if not (low.endswith(".i64") or low.endswith(".idb")):
            continue
        if rx and not rx.search(nm):
            continue
        p = os.path.join(scan_dir, nm)
        try:
            st = os.stat(p)
            size, mtime = st.st_size, int(st.st_mtime)
        except Exception:
            size, mtime = None, None
        found.append({"path": p, "name": nm, "size": size, "mtime": mtime})
        if lim and len(found) >= lim:
            break

payload = {
    "current_database": cur,
    "current_exists": cur_exists,
    "scan_dir": scan_dir,
    "found_count": len(found),
    "databases": found,
    "note": "headless 一次进程只挂一个库; databases 是磁盘扫描结果, 不是 GUI 已打开列表",
}
'''

save_body = r'''
target_path = ARGS.get("save_path") or ""
payload = {"saved": False, "path": None}
if not target_path:
    try:
        target_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    except Exception:
        target_path = ""
if not target_path:
    payload["error"] = "拿不到当前 idb 路径, 请用 --script-arg save_path=<path> 指定"
else:
    payload["path"] = target_path
    payload["existed_before"] = os.path.isfile(target_path)
    payload["size_before"] = (os.path.getsize(target_path)
                              if payload["existed_before"] else 0)
    ok = False
    err = None
    try:
        ok = bool(ida_loader.save_database(target_path, 0))
    except Exception as e1:
        try:
            ok = bool(ida_loader.save_database(target_path))
        except Exception as e2:
            err = "%s / %s" % (e1, e2)
    payload["save_return"] = ok
    payload["size_after"] = (os.path.getsize(target_path)
                             if os.path.isfile(target_path) else None)
    if err:
        payload["error"] = err
    payload["saved"] = bool(ok) and bool(payload.get("size_after"))
'''

inject = ("_BODY = {\n"
          '    "dbs": r' + TQ + dbs_body + TQ + ",\n\n"
          '    "save": r' + TQ + save_body + TQ + ",\n")
anchor = "_BODY = {\n"
assert anchor in s, "_BODY 锚点缺失"
s = s.replace(anchor, inject, 1)

# ---- 3. evaluate() 里加两个分支 ----
old_eval = '    elif mode == "script":'
assert old_eval in s, "evaluate script 分支锚点缺失"
new_eval = '''    elif mode == "dbs":
        ev.assert_note("当前数据库", payload.get("current_database"))
        if payload.get("current_database"):
            ev.assert_eq(bool(payload.get("current_exists")), True,
                         "当前 idb 文件确实存在")
        ev.assert_count(payload.get("found_count") or 0, 0,
                        "磁盘扫描到的 .i64/.idb 数")
        ev.assert_note("headless 一次只挂一个库, databases 是磁盘扫描而非 GUI 列表")

    elif mode == "save":
        ev.assert_eq(bool(payload.get("saved")), True,
                     "save_database 返回真且文件有大小")
        if payload.get("size_after") is not None:
            ev.assert_count(payload["size_after"], 1, "落盘后 idb 的字节数")

    elif mode == "script":'''
s = s.replace(old_eval, new_eval, 1)

if crlf:
    s = s.replace("\n", "\r\n")
ast.parse(s)
with io.open(SRC, "w", encoding="utf-8", newline="") as fh:
    fh.write(s)
print("ok lines=%d" % (s.count("\n") + 1))
