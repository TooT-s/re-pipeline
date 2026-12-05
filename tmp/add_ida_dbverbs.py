# -*- coding: utf-8 -*-
"""ida-batch.py 加 dbs / save 两个动词（IDA 侧最后 2 项官方缺口）。

对应官方 ida-mcp 的:
  list_databases  -> 列出当前打开的数据库 + 磁盘上的 .i64/.idb
  save_database   -> 把当前分析成果落盘成 .i64

headless 下没有"打开的数据库列表"这个概念（一次进程一个库），
所以 list_databases 的真实语义 = 当前库 + 目录扫描，要在输出里说清楚。
"""
import ast
import io

SRC = "ops/ida-batch.py"
with io.open(SRC, encoding="utf-8", newline="") as fh:
    s = fh.read()
crlf = "\r\n" in s
if crlf:
    s = s.replace("\r\n", "\n")

# ---- 1. VERBS ----
old = '''VERBS = ("funcs", "decompile", "xrefs", "strings", "imports", "entries",
         "segments", "batch", "microcode", "ctree", "lvars", "types", "patch",
         "script")'''
assert old in s, "VERBS 锚点缺失"
new = '''VERBS = ("funcs", "decompile", "xrefs", "strings", "imports", "entries",
         "segments", "batch", "microcode", "ctree", "lvars", "types", "patch",
         "script", "dbs", "save")'''
s = s.replace(old, new, 1)

# ---- 2. NEEDS_TARGET 不加 dbs/save（都不需要函数名） ----

# ---- 3. _BODY 追加两项 ----
anchor = '''    "script": r\'\'\''''
if anchor not in s:
    # 找 _BODY 的收尾：最后一项之后到 "}\n\n\n"
    idx = s.index("_BODY = {")
    print("BODY start at", idx)
    anchor = None

body_add = r'''
    "dbs": r'''
body_add = '''
    "dbs": r\'\'\'
# headless 下没有"已打开数据库列表": 一次 idat 进程只挂一个库。
# 所以真实语义 = 当前库 + 磁盘扫描, 两者都要报, 别让消费方以为是 GUI 列表。
rows = []
cur = None
try:
    cur = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
except Exception:
    try:
        cur = idc.get_idb_path()
    except Exception:
        cur = None
cur_exists = bool(cur) and os.path.isfile(cur)

# 扫描目录: 默认当前库所在目录, 可用 SCAN_DIR 覆盖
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
    "note": "headless 一次进程只挂一个库;databases 是磁盘扫描结果,不是 GUI 已打开列表",
    "ida_version": idaapi.get_kernel_version(),
}
\'\'\',

    "save": r\'\'\'
# 落盘: 默认写到 idb_path, 可用 SAVE_PATH 覆盖
target_path = ARGS.get("save_path") or ""
payload = {"saved": False, "path": None, "ida_version": idaapi.get_kernel_version()}
if not target_path:
    try:
        target_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    except Exception:
        target_path = ""
if not target_path:
    payload["error"] = "拿不到当前 idb 路径,请用 --script-arg save_path=<path> 指定"
else:
    payload["path"] = target_path
    existed = os.path.isfile(target_path)
    size_before = os.path.getsize(target_path) if existed else 0
    ok = False
    err = None
    # IDA 9.x: ida_loader.save_database(path, unload) -> bool
    try:
        ok = bool(ida_loader.save_database(target_path, 0))
    except Exception as e1:
        try:
            ok = bool(ida_loader.save_database(target_path))
        except Exception as e2:
            err = "%s / %s" % (e1, e2)
    payload["save_return"] = ok
    payload["existed_before"] = existed
    payload["size_before"] = size_before
    if os.path.isfile(target_path):
        payload["size_after"] = os.path.getsize(target_path)
    else:
        payload["size_after"] = None
    if err:
        payload["error"] = err
    payload["saved"] = bool(ok) and bool(payload.get("size_after"))
\'\'\',
'''

# 把 _BODY 的最后一项 "script" 之后插入。先定位 _BODY 里的 script 键
body_start = s.index("_BODY = {")
body_end = s.index("\n}\n", body_start)
tail = s[body_start:body_end]
assert '"script"' in tail, "_BODY 里没有 script 键"
# 找 "script": r''' 的结束（下一个 ''' 之后）
script_key = tail.index('"script": r\'\'\'')
after = tail.index("''',", script_key) + len("''',")
new_tail = tail[:after] + "\n" + body_add.strip().rstrip(",") + "," + tail[after:]
s = s[:body_start] + new_tail + s[body_end:]

# ---- 4. evaluate() 里加两个分支 ----
old_eval = '''    elif mode == "script":'''
assert old_eval in s, "evaluate script 分支锚点缺失"
new_eval = '''    elif mode == "dbs":
        cur = payload.get("current_database")
        ev.assert_note("当前数据库", cur)
        if cur:
            ev.assert_eq(bool(payload.get("current_exists")), True,
                         "当前 idb 文件确实存在")
        ev.assert_count(payload.get("found_count") or 0, 0, "磁盘扫描到的 .i64/.idb 数")
        ev.assert_note("headless 一次只挂一个库，databases 是磁盘扫描而非 GUI 列表")

    elif mode == "save":
        ev.assert_eq(bool(payload.get("saved")), True,
                     "save_database 返回真且文件有大小")
        if payload.get("size_after") is not None:
            ev.assert_count(payload["size_after"], 1, "落盘后的 idb 字节数")

    elif mode == "script":'''
s = s.replace(old_eval, new_eval, 1)

# ---- 5. --script-arg 已有，dbs 的 scan_dir / save 的 save_path 走它即可 ----

if crlf:
    s = s.replace("\n", "\r\n")
ast.parse(s)
with io.open(SRC, "w", encoding="utf-8", newline="") as fh:
    fh.write(s)
print("ok lines=%d" % (s.count("\n") + 1))
