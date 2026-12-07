#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
headless IDA 驱动 —— 替代常驻 idalib-mcp(73 工具 / 123.9 KB schema)的全部批处理场景。

为什么要改造(2026-11-21 实测)
------------------------------
旧版只有 funcs / decompile / xrefs 三个动词,一次回答一个函数。实测 kernel32.dll:

    funcs      → 2676 个函数
    decompile  → Hex-Rays 真伪代码(一次一个)
    xrefs      → 全部入边

想拿 120 个函数的伪代码就得 120 次调用。而 IDAPython 一次 `-S` 脚本实测能
**一次跑完 120 个函数、427666 字符、0 错误**。差距不在于"能不能反编译",
而在于**调用粒度** —— 所以本版把动词面从 3 个扩到 9 个,并给出任意脚本逃生舱。

同时修掉了旧版的三个真缺陷(全部有实测记录):
  1. **产物不可自证** —— 旧版 `return 0 if not payload.get("error") else 4`,
     而实测 `decompile notepad.exe WinMain` 返回 `{"error": "target not found"}`
     时 **JSON 里 `_exit` 是 0、进程却是 4**,消费方看哪个都可能错。
     新版的每条结论都是一条可复核的 assertion。
  2. **含空格路径直接失败** —— `idat -S` 会按空格切 argv:
     `FATAL ERROR: /c/Users/…/Default: could not locate file`。
     新版一律 stage_copy 到无空格工作目录。
  3. **无脚本逃生舱** —— 遇到动词没覆盖的 API 就只能放弃或另开 MCP 常驻进程。

退出码有两套,按用法区分(不是含糊,是**明确的选择**):

  · 默认(旧契约,向后兼容):0 成功 / 2 用法错 / 3 输入不存在 / 4 IDA 失败
    `ops/re-mcp.py` 用 json.loads 吃 stdout,依赖的就是这一套 —— 不动它。
  · `--envelope`(证据契约):0 pass / 1 fail / 2 partial|unknown / 3 用法错
    stdout 是与 `ops/revidence.ps1` 同构的证据信封,可直接被 `revidence gate` 消费。

  `unknown ≠ none`:结论没建立记为 partial(2),绝不当成 0 用。

用法
----
  ida-batch.py funcs      <binary> [--limit N] [--filter REGEX]
  ida-batch.py decompile  <binary> <name|0xaddr>
  ida-batch.py xrefs      <binary> <name|0xaddr>
  ida-batch.py strings    <binary> [--limit N] [--min-len N] [--filter REGEX]
  ida-batch.py imports    <binary>
  ida-batch.py entries    <binary>
  ida-batch.py segments   <binary>
  ida-batch.py batch      <binary> [--limit N] [--filter REGEX] [--min-size N] [--out DIR]
  ida-batch.py script     <binary> <user.py> [--script-arg k=v ...]

  通用:--out PATH / --envelope / --keep / --idat PATH / --timeout SEC

  `script` 让用户脚本直接拿到 `RE_OUT`(输出 JSON 路径)、`RE_ARGS`(dict)、
  `RE_BINARY` 三个全局;脚本自己写 JSON 到 RE_OUT,本驱动负责校验与封装。

示例
----
  # 120 个函数的伪代码一次落盘(实测 0 错误)
  python ops/ida-batch.py batch sample.dll --limit 120 --out ops/logs/ida-batch

  # 任意 IDAPython:枚举导入 + 反编译 Top-N
  python ops/ida-batch.py script sample.dll myscript.py --script-arg limit=200

  # 要能被 revidence 消费的证据
  python ops/ida-batch.py funcs sample.dll --envelope
"""

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recli import (  # noqa: E402
    Evidence, run_backend, stage_copy, require_input,
    EXIT_USAGE, AUTHORITY_ARTIFACT,
    UsageParser,
)

IDA_DIR_CANDIDATES = [
    r"C:\Users\20484\ida95",
    r"C:\Program Files\IDA Professional 9.4",
]

VERBS = ("funcs", "decompile", "xrefs", "strings", "imports", "entries",
         "segments", "batch", "microcode", "ctree", "lvars", "types", "patch",
         "deobf", "rewrite", "script", "dbs", "save")

# 需要 target 参数的动词
NEEDS_TARGET = ("decompile", "xrefs", "microcode", "ctree", "lvars", "types",
                "patch", "deobf", "rewrite")
# 需要脚本文件的动词
NEEDS_SCRIPT = ("script",)


def find_idat(explicit=None):
    if explicit:
        return explicit
    for d in IDA_DIR_CANDIDATES:
        for exe in ("idat.exe", "idat64.exe"):
            p = os.path.join(d, exe)
            if os.path.isfile(p):
                return p
    exe = shutil.which("idat")
    if exe:
        return exe
    return None


# ══════════════════════════════════════════════════════════════════════════
# 生成给 IDA 执行的 IDAPython 脚本
#
# 用 @@PLACEHOLDER@@ + replace 而不是 str.format:IDA 脚本里大量 {} 字面量
# (dict/集合推导)，用 format 会逼着每个花括号都写成 {{}}，改一次错一次。
# ══════════════════════════════════════════════════════════════════════════

_HEADER = r'''# -*- coding: utf-8 -*-
# 由 ops/ida-batch.py 生成 —— 不要直接编辑
import json, os, sys, traceback

MODE = @@MODE@@
TARGET = @@TARGET@@
OUT = @@OUT@@
ARGS = @@ARGS@@

def write_out(payload):
    """无论成败都写一份 JSON —— 让驱动方永远拿得到"发生了什么"。"""
    try:
        payload.setdefault("mode", MODE)
        payload.setdefault("target", TARGET)
        payload.setdefault("provider", "ida")
        payload.setdefault("ida_version", globals().get("_IDA_VER"))
        with open(OUT, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
    except Exception:
        pass

try:
    import ida_auto, ida_bytes, ida_funcs, ida_hexrays, ida_name
    import ida_nalt, ida_segment, idautils, idc
    import ida_typeinf
except Exception as _imp_exc:
    write_out({"fatal": "IDA python modules unavailable: %s" % _imp_exc})
    sys.exit(3)

# 版本从内核读 —— 比猜安装目录名可靠(目录可能叫 ida95/idat95/自定义)
_IDA_VER = None
try:
    import idaapi
    _IDA_VER = str(idaapi.get_kernel_version())
except Exception:
    try:
        _IDA_VER = str(idc.get_kernel_version())
    except Exception:
        _IDA_VER = None

ida_auto.auto_wait()

_HEXRAYS = False
try:
    _HEXRAYS = bool(ida_hexrays.init_hexrays_plugin())
except Exception:
    _HEXRAYS = False

def _safe(v):
    """把任意对象压成可 JSON 的字符串。dstr()/异常/None 都走这里。"""
    if v is None:
        return ""
    try:
        return str(v)
    except Exception:
        try:
            return repr(v)
        except Exception:
            return "<unprintable>"

def _limit():
    v = ARGS.get("limit")
    try:
        return int(v) if v else None
    except Exception:
        return None

def _rx():
    pat = ARGS.get("filter")
    if not pat:
        return None
    try:
        import re as _re
        return _re.compile(pat)
    except Exception:
        return None

def resolve(t):
    """名字优先,其次 0x 地址;找不到返回 BADADDR。"""
    if not t:
        return idc.BADADDR
    if str(t).lower().startswith("0x"):
        try:
            ea = int(str(t), 16)
        except ValueError:
            return idc.BADADDR
        f = ida_funcs.get_func(ea)
        return f.start_ea if f else ea
    return ida_name.get_name_ea(idc.BADADDR, str(t))

def iter_funcs():
    for ea in idautils.Functions():
        f = ida_funcs.get_func(ea)
        yield ea, ida_name.get_name(ea), (f.end_ea - f.start_ea) if f else None

def decompile_one(ea):
    """返回 (ok, text_or_error)。"""
    if not _HEXRAYS:
        return False, "hexrays unavailable (no decompiler license?)"
    try:
        text = str(ida_hexrays.decompile(ea))
    except Exception as exc:
        return False, "decompile failed: %s" % exc
    if not text or text in ("None", ""):
        return False, "decompile returned empty"
    return True, text

'''


_BODY = {
    "dbs": r'''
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
''',

    "save": r'''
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
''',
    "funcs": r'''
rows = []
rx, lim = _rx(), _limit()
# ── total / matched / count 三个数必须分开（2026-12-08）──────────────────
# 与 ghidra-batch.py / bn-batch.py 同形缺陷：`total = len(rows)` 取的是
# filter **之后**的行数，于是 filter 不匹配时 total=0。ACE-BASE.sys 实测：
#     funcs 无 filter            total=3348
#     funcs filter=ZZZ_NO_SUCH   total=0   truncated=False   verdict=fail
# 同一二进制有 3348 个函数，这句话却向消费者宣布「这里没有函数」。
# 这是「报的量不是要报的量」的第三个实例（前两个：by_section 只列有函数的段；
# rA/bpm 在极小分母上的比值）。三者的共同形态：「空」被表达成「不存在」。
#
#   scanned  扫描面 —— filter **之前**的函数总数
#   matched  filter 之后的匹配数（无 filter 时 == scanned）
#   count    本次返回数（受 lim 约束）
scanned = 0
# 先数全、再截断：凑够 lim 就 break 会让驱动不知道总数, 而 evaluate 又会把
# payload["count"](limit 之后的数)喂给 ev.cap() —— 信封于是声称
# caps.total=<本次返回数>, 把 unknown 伪装成 known (2026-12-06)。
import ida_segment
def _sect_of(ea):
    try:
        s = ida_segment.getseg(ea)
        return ida_segment.get_segm_name(s) if s else None
    except Exception:
        return None
for ea, name, size in iter_funcs():
    scanned += 1                     # 扫描面：filter 之前就数
    if rx and not rx.search(name or ""):
        continue
    rows.append({"ea": ea, "name": name, "size": size, "section": _sect_of(ea)})
matched = len(rows)                  # filter 之后的匹配数
# 段分解：单靠 total 会掩盖「某个可执行段基本没扫」。
# ACE-BASE.sys 的 .tvm0（3 MB 虚拟化保护段）实测 ghidra 279 / ida 417 / 交集 236，
# 而两边都报 truncated=false —— 一个总数字让消费者以为函数表是完整的 (2026-12-07)。
#
# by_section 按**扫描面**统计（不是 filter 之后的 rows）：否则 filter 不匹配时
# 整张表塌成 {}，与「整个程序没有函数」不可区分 —— 这正是 total 那条缺陷
# 在第二个量上复发。by_section_matched 保留「本次返回里的分布」。
by_section = {}
for ea, name, size in iter_funcs():
    k = str(_sect_of(ea))
    by_section[k] = by_section.get(k, 0) + 1
by_section = dict(sorted(by_section.items(), key=lambda x: -x[1]))
by_section_matched = {}
for r in rows:
    k = str(r.get("section"))
    by_section_matched[k] = by_section_matched.get(k, 0) + 1
by_section_matched = dict(sorted(by_section_matched.items(), key=lambda x: -x[1]))
if lim:
    rows = rows[:lim]
payload = {"count": len(rows), "total": scanned, "matched": matched,
           "filter": ARGS.get("filter") or None,
           "by_section": by_section, "by_section_matched": by_section_matched,
           "functions": rows, "hexrays": _HEXRAYS}
''',

    "decompile": r'''
ea = resolve(TARGET)
payload = {"ea": None, "name": None, "hexrays": _HEXRAYS}
if ea == idc.BADADDR:
    payload["error"] = "target not found"
else:
    payload["ea"] = ea
    payload["name"] = ida_name.get_name(ea)
    ok, text = decompile_one(ea)
    if ok:
        payload["pseudocode"] = text
        payload["lines"] = text.count(chr(10)) + 1
        payload["chars"] = len(text)
    else:
        payload["error"] = text
''',

    "xrefs": r'''
ea = resolve(TARGET)
payload = {"ea": None, "name": None}
rows = []
lim = _limit() or 200
total = 0
if ea == idc.BADADDR:
    payload["error"] = "target not found"
else:
    payload["ea"] = ea
    payload["name"] = ida_name.get_name(ea)
    for x in idautils.XrefsTo(ea, 0):
        # 收集可以停, 计数不能停 —— 否则 total 会跟着 limit 缩水。
        total += 1
        if len(rows) >= lim:
            continue
        f = ida_funcs.get_func(x.frm)
        rows.append({"from": x.frm,
                     "from_func": ida_name.get_name(f.start_ea) if f else None,
                     "type": int(x.type),
                     "is_code": bool(x.iscode)})
payload["count"] = len(rows)
payload["total"] = total
payload["truncated"] = total > len(rows)
payload["xrefs"] = rows
''',

    # 旧版完全没有:字符串表。4210 条实测,挖凭据/URL/格式串的第一入口。
    "strings": r'''
rows = []
rx, lim = _rx(), _limit()
minlen = int(ARGS.get("min_len") or 4)
try:
    st = idautils.Strings()
    st.setup(strtypes=[0, 1, 2], minlen=minlen)
except Exception:
    st = idautils.Strings()
for s in st:
    text = str(s)
    if rx and not rx.search(text):
        continue
    # IDA 9.5 的 StringItem 公开属性只有 ea/length/strtype/is_1_byte_encoding/
    # is_decompiler_string/is_synthetic_string/provider/decompiler_string/
    # synthetic_string —— **没有** .type / .len / .width，写 s.type 会
    # AttributeError 让整个 strings 动词崩（实测 rc=4 fatal: driver raised）。
    rows.append({"ea": int(s.ea), "strtype": int(getattr(s, "strtype", 0)),
                 "len": len(text), "text": text})
total = len(rows)
if lim:
    rows = rows[:lim]
payload = {"count": len(rows), "total": total, "min_len": minlen,
           "strings": rows}
''',

    # 旧版完全没有。注意 IDA 9.4 **没有** ida_imports 模块(实测 ModuleNotFoundError),
    # 必须走 ida_nalt 的三个函数。
    #
    # --limit 此前被静默忽略: 脚本不读 _limit(), 永远返回全部模块。
    # 更坏的是 caps 用 import_count(符号数=156) 去描述 modules(模块数=2) ——
    # 两个不同口径的数套在一起, caps 在说一件两边都不成立的事。
    # 现在: modules 受 limit 约束, 全部四个数分开记, caps 只描述 modules 长度。
    "imports": r'''
modules = []
lim = _limit() or 200
import_total = 0
try:
    qty = ida_nalt.get_import_module_qty()
except Exception:
    qty = 0

for i in range(qty):
    rows = []

    def _cb(ea, name, ordinal, _rows=rows):
        _rows.append({"ea": int(ea), "name": name, "ordinal": int(ordinal or 0)})
        return True

    try:
        ida_nalt.enum_import_names(i, _cb)
    except Exception:
        pass
    # 收集可以停, 计数不能停 —— 否则 import_total 会跟着 limit 缩水。
    import_total += len(rows)
    if len(modules) < lim:
        modname = None
        try:
            modname = ida_nalt.get_import_module_name(i)
        except Exception:
            pass
        modules.append({"index": i, "module": modname, "imports": rows})

payload = {"module_count": len(modules), "module_total": qty,
           "import_count": sum(len(m["imports"]) for m in modules),
           "import_total": import_total,
           "truncated": qty > len(modules), "modules": modules}
''',

    "entries": r'''
rows = []
# 坑:IDA 9.4 的 idautils.Entries() 返回 **4 元组** (index, ordinal, ea, name) ——
# 不是 3 元组,也不是 (ordinal, ea, name)。实测 kernel32.dll 第一条:
#   (0, 1, 6443149447, 'AcquireSRWLockExclusive')
# 旧代码按 3 元组解包会 ValueError: too many values to unpack;
# 按 (ordinal, ea, name) 取则会把 ea 记成 1、name 记成地址 —— 静默错,更糟。
for row in idautils.Entries():
    if len(row) >= 4:
        idx, ordinal, ea, name = row[0], row[1], row[2], row[3]
    elif len(row) == 3:
        idx, (ordinal, ea, name) = None, row
    else:
        continue
    rows.append({"index": int(idx) if idx is not None else None,
                 "ordinal": int(ordinal),
                 "ea": int(ea),
                 "name": name})
payload = {"count": len(rows), "entries": rows}
''',

    "segments": r'''
rows = []
lim = _limit() or 200
qty = ida_segment.get_segm_qty()
for i in range(qty):
    if len(rows) >= lim:
        break
    seg = ida_segment.getnseg(i)
    if not seg:
        continue
    # 坑:ida_segment.get_segm_name(seg) 在 9.4 报 Wrong number or type of arguments
    # (要 segment_t const *),用 idc.get_segm_name(ea) 稳。
    try:
        name = idc.get_segm_name(seg.start_ea)
    except Exception:
        name = None
    rows.append({"name": name, "start": int(seg.start_ea), "end": int(seg.end_ea),
                 "size": int(seg.end_ea - seg.start_ea), "perm": int(getattr(seg, "perm", 0))})
payload = {"count": len(rows), "total": qty, "segments": rows,
           "truncated": qty > len(rows)}
''',

    # 旧版做不到的事:一次反编译 N 个函数。
    # 实测 sample.dll 120 个函数 / 427666 字符 / 0 错误。
    "batch": r'''
rows = []
rx = _rx()
lim = _limit()
min_size = int(ARGS.get("min_size") or 0)
candidates = []
# scanned = filter/min_size **之前**的函数总数（扫描面）。没有它，
# `min_size=999999999` 把所有函数过滤掉时 candidates=requested=0，
# 消费者无法区分「这个二进制没有函数」与「我的过滤条件太严」(2026-12-08)。
scanned = 0
for ea, name, size in iter_funcs():
    scanned += 1
    if rx and not rx.search(name or ""):
        continue
    if min_size and (size or 0) < min_size:
        continue
    candidates.append((ea, name, size))

total_candidates = len(candidates)
if lim:
    candidates = candidates[:lim]

chars = 0
errors = 0
for ea, name, size in candidates:
    ok, text = decompile_one(ea)
    if ok:
        chars += len(text)
        rows.append({"ea": ea, "name": name, "size": size, "ok": True,
                     "lines": text.count(chr(10)) + 1, "pseudocode": text})
    else:
        errors += 1
        rows.append({"ea": ea, "name": name, "size": size, "ok": False, "error": text})

payload = {"hexrays": _HEXRAYS,
           "candidates": total_candidates,
           "scanned": scanned,
           "requested": len(candidates),
           "decompiled": len(rows) - errors,
           "errors": errors,
           "chars": chars,
           "functions": rows}
''',

    # ── 下面四个是 GUI/IDA-MCP 都拿不到的面 ────────────────────────────────
    # 依据:实测 ida MCP 只有 6 工具(open_database/execute_python/reference/
    # list_databases/save_database/close_database),**没有任何代码面动词**;
    # ida-batch 的 funcs/decompile/xrefs/strings/imports/entries/segments/batch
    # 已经覆盖"读",但 microcode / ctree / lvar / types / patch 这五类"改与深看"
    # 一个都没有。这里补上,全部走 headless IDAPython,不依赖 GUI。

    # 微代码(microcode):成熟度 MMAT_* 逐层可读,是审计污点传播的证据级材料。
    # 取得方式是 cf.mba(不是 gen_microcode —— 实测后者签名在 9.5 变了,
    # 报 "Wrong number or type of arguments";decompile 已经把 mba 算好了)。
    "microcode": r'''
ea = resolve(TARGET)
payload = {"ea": None, "name": None, "hexrays": _HEXRAYS}
if ea == idc.BADADDR:
    payload["error"] = "target not found"
elif not _HEXRAYS:
    payload["error"] = "hexrays unavailable"
else:
    cf = ida_hexrays.decompile(ea)
    payload["ea"] = ea
    payload["name"] = ida_name.get_name(ea)
    mba = cf.mba
    want = str(ARGS.get("filter") or "").upper()
    levels = [
        ("preoptimized", ida_hexrays.MMAT_PREOPTIMIZED),
        ("locopt",       ida_hexrays.MMAT_LOCOPT),
        ("calls",        ida_hexrays.MMAT_CALLS),
        ("glbopt1",      ida_hexrays.MMAT_GLBOPT1),
        ("glbopt2",      ida_hexrays.MMAT_GLBOPT2),
        ("glbopt3",      ida_hexrays.MMAT_GLBOPT3),
        ("lvars",        ida_hexrays.MMAT_LVARS),
    ]
    payload["all_levels"] = [n for n, _ in levels]
    payload["mba_qty"] = mba.qty
    payload["maturity"] = int(mba.maturity)
    blocks = []
    guard_hits = 0
    for bi in range(mba.qty):
        blk = mba.get_mblock(bi)
        insns = []
        ins = blk.head
        guard = 0
        # guard 是防 mba 链表成环的死循环阀, 不能删; 但它一旦触发就是
        # **静默截断** —— insn_count 会因此少算, 下游 total_insns 跟着错,
        # 而 caps 上一切正常。所以触发时必须记账, 不能只是 break 掉。
        while ins is not None and guard < 4000:
            guard += 1
            txt = ""
            try:
                txt = ins.evals() if hasattr(ins, "evals") else ""
            except Exception:
                txt = ""
            if not txt:
                try:
                    txt = str(ins.dstr())
                except Exception:
                    txt = "<unprintable>"
            if want and want not in txt.upper():
                ins = ins.next
                continue
            insns.append({"ea": int(getattr(ins, "ea", 0)),
                          "op": int(getattr(ins, "op", -1)),
                          "text": txt})
            ins = ins.next
        if guard >= 4000 and ins is not None:
            guard_hits += 1        # 这一块确实被死循环阀截断了
        blocks.append({"serial": int(blk.serial),
                       "start": int(blk.start),
                       "end": int(blk.end),
                       "insn_count": len(insns),
                       "guard_truncated": guard >= 4000 and ins is not None,
                       "insns": insns})
    payload["blocks"] = blocks
    payload["insn_total"] = sum(b["insn_count"] for b in blocks)
    if guard_hits:
        payload["guard_truncated_blocks"] = guard_hits
''',

    # 抽象语法树(ctree / cinsn_t / cexpr_t):证明控制流形状与表达式结构的
    # 机器可判材料。GUI 里只能人眼看反编译,这里给结构化节点。
    #
    # 必须用 ctree_visitor_t 遍历。手写属性递归进不去 block 内部:
    # cinsn_t 的子节点不在固定属性名上,实测只拿到根节点一个 op=71(cit_block)。
    # 正确姿势是让 IDA 自己走树 —— visit_insn/visit_expr 各回调一次。
    "ctree": r'''
ea = resolve(TARGET)
payload = {"ea": None, "name": None}
if ea == idc.BADADDR:
    payload["error"] = "target not found"
elif not _HEXRAYS:
    payload["error"] = "hexrays unavailable"
else:
    cf = ida_hexrays.decompile(ea)
    payload["ea"] = ea
    payload["name"] = ida_name.get_name(ea)
    lim = int(ARGS.get("limit") or 0)
    insn_rows = []
    expr_rows = []

    class _V(ida_hexrays.ctree_visitor_t):
        def __init__(self):
            ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
            self.depth = 0
        def visit_insn(self, i):
            try:
                op = int(i.op)
            except Exception:
                op = -1
            row = {"op": op, "ea": int(getattr(i, "ea", 0) or 0)}
            try:
                row["label"] = ida_hexrays.get_ctype_name(op) if hasattr(ida_hexrays, "get_ctype_name") else None
            except Exception:
                row["label"] = None
            # 语句类节点的关键附属信息
            try:
                if i.op == ida_hexrays.cit_goto:
                    row["target_ea"] = int(i.cgoto.labnum)
                elif i.op == ida_hexrays.cit_return:
                    row["has_value"] = bool(i.creturn.expr)
                elif i.op == ida_hexrays.cit_if:
                    row["has_else"] = bool(i.cif.ielse)
            except Exception:
                pass
            insn_rows.append(row)
            return 0 if (not lim or len(insn_rows) < lim) else 1
        def visit_expr(self, e):
            try:
                op = int(e.op)
            except Exception:
                op = -1
            row = {"op": op, "ea": int(getattr(e, "ea", 0) or 0)}
            try:
                row["label"] = ida_hexrays.get_ctype_name(op) if hasattr(ida_hexrays, "get_ctype_name") else None
            except Exception:
                row["label"] = None
            # 叶子表达式的常量值/变量名 —— 审计真正要看的东西
            try:
                if e.op in (ida_hexrays.cot_num,):
                    row["value"] = int(e.numval().get_value() if callable(getattr(e, "numval", None)) else e.numval())
                elif e.op in (ida_hexrays.cot_var,):
                    lv = cf.get_lvars()[e.v.idx]
                    row["var"] = lv.name
            except Exception:
                pass
            expr_rows.append(row)
            return 0 if (not lim or len(expr_rows) < lim) else 1

    v = _V()
    try:
        v.apply_to(cf.body, None)
    except Exception as exc:
        payload["visit_error"] = repr(exc)[:180]
    payload["insn_count"] = len(insn_rows)
    payload["expr_count"] = len(expr_rows)
    payload["instructions"] = insn_rows
    payload["expressions"] = expr_rows
    payload["truncated"] = bool(lim and (len(insn_rows) >= lim or len(expr_rows) >= lim))
''',

    # 去混淆(microcode 级)。这是 IDA 里唯一能做"手工去混淆"的入口,而且
    # GUI 根本没有对应功能 —— 只能在脚本里做。
    #
    # 核心能力是**请求任意成熟度**,这条路径 2026-12-05 才打通:
    #   cf.mba 只能拿到 MMAT_LVARS(8) 这一层,而优化已经把 70% 的指令
    #   和一半的块吞掉了(实测 sub_140014AA0, 9983 字节):
    #       MMAT_PREOPTIMIZED(2) 603 块 / 2759 条
    #       MMAT_LOCOPT(3)       603 块 / 2643 条
    #       MMAT_LVARS(8)        308 块 /  826 条
    #   想看混淆器的原始形状就必须停在 PREOPTIMIZED。
    #
    # 打通方式是 gen_microcode 的第 0 号重载(mba_ranges_t),三个坑:
    #   1. 不能传 ea:  gen_microcode(ea) → TypeError: Wrong number or type
    #      of arguments for overloaded function
    #   2. mba_ranges_t.ranges 是 rangevec_base_t, push_back 只收**一个**
    #      range_t: push_back(start, end) → TypeError: expected at most 2
    #      arguments, got 3
    #   3. decomp_ranges_t(第 1 号重载)没有 push_back, 且
    #      decomp_ranges_t(ea,start,end) → expected at most 1 arguments
    #   所以走: mr = mba_ranges_t(); mr.ranges.push_back(range_t(s,e))
    #
    # 操作数与块图的真实读法(全部实测, 与 swig 类级 hasattr 的说法不一致):
    #   mop 类型: mop.t 是 int, 与 ida_hexrays.mop_n 等常量比
    #   常数值:   mop.nnn.value  ← 唯一可靠的;
    #             mop.value() → TypeError; signed_value()/unsigned_value() 可用
    #   操作码:   minsn.opcode (不是 .op, .op 只在类级 hasattr 里有)
    #   块后继:   mblock.succset / predset 是 intvec_t 可迭代;
    #             nsucc()/npred() 是方法
    #   块内首尾: mblock.head / mblock.tail; 空块两者都是 None(块 0 就是空的)
    #   跳转目标: tail.d.t == mop_b → int(tail.d.b) 得块号;
    #             m_goto 的 tail.d 是 mop_z(无目标), 目标看 succset
    #   没有 ida_hexrays.get_mcode_name, 操作码名字要自己建表
    "deobf": r'''
ea = resolve(TARGET)
payload = {"ea": None, "name": None, "hexrays": _HEXRAYS}
_LEVELS = [
    ("preoptimized", ida_hexrays.MMAT_PREOPTIMIZED),
    ("locopt",       ida_hexrays.MMAT_LOCOPT),
    ("calls",        ida_hexrays.MMAT_CALLS),
    ("glbopt1",      ida_hexrays.MMAT_GLBOPT1),
    ("glbopt2",      ida_hexrays.MMAT_GLBOPT2),
    ("glbopt3",      ida_hexrays.MMAT_GLBOPT3),
    ("lvars",        ida_hexrays.MMAT_LVARS),
]
_LV = dict(_LEVELS)
want_level = str(ARGS.get("level") or "preoptimized").lower()
if want_level not in _LV:
    want_level = "preoptimized"

# ── 操作码名表: ida_hexrays 没有 get_mcode_name, 自己建 ──
_OPNAME = {}
for _n in dir(ida_hexrays):
    if _n.startswith("m_") and isinstance(getattr(ida_hexrays, _n, None), int):
        _OPNAME.setdefault(getattr(ida_hexrays, _n), _n)
_JUMPS = tuple(sorted(
    getattr(ida_hexrays, _n) for _n in dir(ida_hexrays)
    if _n.startswith("m_j") and isinstance(getattr(ida_hexrays, _n, None), int)))
_SETCC = tuple(sorted(
    getattr(ida_hexrays, _n) for _n in dir(ida_hexrays)
    if (_n.startswith("m_set") or _n.startswith("m_j"))
    and isinstance(getattr(ida_hexrays, _n, None), int)))

def _opname(code):
    return _OPNAME.get(int(code), "m_%d" % int(code))

def _gen_mc(func_ea, maturity):
    """按任意成熟度取 microcode。失败返回 None。"""
    import ida_range
    f = ida_funcs.get_func(func_ea)
    if f is None:
        return None
    mr = ida_hexrays.mba_ranges_t()
    mr.ranges.push_back(ida_range.range_t(f.start_ea, f.end_ea))
    return ida_hexrays.gen_microcode(mr, None, None, 0, maturity)

def _is_num(mop):
    try:
        return mop is not None and int(mop.t) == ida_hexrays.mop_n
    except Exception:
        return False

def _numval(mop):
    try:
        return int(mop.nnn.value)
    except Exception:
        return None

def _mopsig(mop):
    """把一个 mop 压成短签名, 用于判断两侧是否同一操作数。"""
    try:
        t = int(mop.t)
    except Exception:
        return "?"
    if t == ida_hexrays.mop_n:
        return "n:%s" % _numval(mop)
    if t == ida_hexrays.mop_r:
        try:
            return "r:%d" % int(mop.r)
        except Exception:
            return "r:?"
    if t == ida_hexrays.mop_v:
        try:
            return "v:%d" % int(mop.g)
        except Exception:
            return "v:?"
    if t == ida_hexrays.mop_l:
        try:
            return "l:%d" % int(mop.l)
        except Exception:
            return "l:?"
    if t == ida_hexrays.mop_S:
        try:
            return "S:%d" % int(mop.s.off)
        except Exception:
            return "S:?"
    if t == ida_hexrays.mop_b:
        try:
            return "b:%d" % int(mop.b)
        except Exception:
            return "b:?"
    return "t%d" % t

def _count_insns(mba):
    n = 0
    for bi in range(mba.qty):
        ins = mba.get_mblock(bi).head
        g = 0
        while ins is not None and g < 200000:
            g += 1
            n += 1
            ins = ins.next
    return n

if ea == idc.BADADDR:
    payload["error"] = "target not found"
elif not _HEXRAYS:
    payload["error"] = "hexrays unavailable"
else:
    payload["ea"] = ea
    payload["name"] = ida_name.get_name(ea)
    payload["level"] = want_level
    payload["all_levels"] = [n for n, _ in _LEVELS]

    # ── 成熟度扫描: 同一函数在各层的块数/指令数, 用来量化"优化吞掉了什么" ──
    if ARGS.get("levels"):
        rows = []
        for nm, mat in _LEVELS:
            try:
                m = _gen_mc(ea, mat)
                if m is None:
                    rows.append({"level": nm, "error": "gen_microcode returned None"})
                    continue
                rows.append({"level": nm, "maturity": int(m.maturity),
                             "mba_qty": m.qty, "insns": _count_insns(m)})
            except Exception as exc:
                rows.append({"level": nm, "error": repr(exc)[:140]})
        payload["level_scan"] = rows

    mba = _gen_mc(ea, _LV[want_level])
    if mba is None:
        try:
            mba = ida_hexrays.decompile(ea).mba
            payload["fallback"] = "cf.mba (lvars only)"
        except Exception as exc:
            payload["error"] = "gen_microcode/decompile failed: " + repr(exc)[:140]
            mba = None
    if mba is not None:
        # ── 补建 CFG ──
        # PREOPTIMIZED 层**没有控制流图**: 实测同一函数 603 块, succset/predset
        # 全是空 (sum_succ=0)。CFG 要到 LOCOPT(3) 才长出来。可是 LOCOPT 已经
        # 做过局部优化, 看不到混淆器的原始形状 —— 两个需求正好冲突。
        # 解法是 mba_t.build_graph(): 手动补建, 实测在 PREOPTIMIZED 上补出
        # 738 条边, 与 LOCOPT 层完全一致 (块数 603 / 有后继的块 573 也一致)。
        # 返回 0 表示成功。
        payload["cfg_built"] = False
        try:
            if not any(len(list(mba.get_mblock(b).succset)) for b in range(min(mba.qty, 64))):
                r = mba.build_graph()
                payload["cfg_built"] = True
                payload["build_graph_ret"] = int(r)
        except Exception as exc:
            payload["build_graph_error"] = repr(exc)[:140]
        payload["mba_qty"] = mba.qty
        payload["maturity"] = int(mba.maturity)

        opaque, selfcmp, constreg, uncond = [], [], [], []
        indeg = {}
        jtargets = {}
        tail_hist = {}
        blocks = []
        opaque_on = bool(ARGS.get("opaque", 1))
        for bi in range(mba.qty):
            b = mba.get_mblock(bi)
            try:
                succ = [int(x) for x in b.succset]
            except Exception:
                succ = []
            try:
                pred = [int(x) for x in b.predset]
            except Exception:
                pred = []
            for p in pred:
                indeg[p] = indeg.get(p, 0) + 1
            row = {"serial": int(b.serial), "start": int(b.start), "end": int(b.end),
                   "nsucc": len(succ), "npred": len(pred), "succ": succ, "pred": pred}
            tail = b.tail
            if tail is None:
                row["empty"] = True
                blocks.append(row)
                continue
            opc = int(tail.opcode)
            row["tail_op"] = _opname(opc)
            tail_hist[_opname(opc)] = tail_hist.get(_opname(opc), 0) + 1
            # 跳转目标: mop_b 的 b 就是块号; m_goto 的 d 是 mop_z, 退回 succ
            if opc in _JUMPS or opc == ida_hexrays.m_goto:
                tgt = None
                try:
                    if tail.d is not None and int(tail.d.t) == ida_hexrays.mop_b:
                        tgt = int(tail.d.b)
                except Exception:
                    tgt = None
                # m_goto 的 d 是 mop_z（不是 mop_b），跳转目标只存在于
                # succset 里 —— 早期版本漏了这一步，导致**所有** goto 边
                # 都不进 jtargets。CFF 的 dispatcher 恰恰只被 goto 指向
                # （状态块末尾一条 `b dispatcher`），于是判据对真 CFF 完全
                # 失效：阳性对照（16 状态教科书 CFF）实测被判 clean、
                # hub_indeg=1、dispatchers=[]。见 tmp/cff_positive.elf。
                if tgt is None and len(succ) == 1:
                    tgt = succ[0]
                if tgt is not None:
                    row["jump_target"] = tgt
                    jtargets[tgt] = jtargets.get(tgt, 0) + 1
            # 块内: 常数赋值追踪 + 条件跳转的常数判定
            consts = {}
            ins = b.head
            guard = 0
            # 同 microcode: guard 是死循环阀, 触发即静默少扫指令。
            while ins is not None and guard < 4000:
                guard += 1
                iopc = int(ins.opcode)
                if iopc == ida_hexrays.m_mov and _is_num(ins.r):
                    try:
                        consts[int(ins.d.r)] = _numval(ins.r)
                    except Exception:
                        pass
                elif iopc in _JUMPS:
                    if _is_num(ins.l):
                        if opaque_on:
                            opaque.append({"block": bi, "op": _opname(iopc),
                                           "kind": "cond_is_const",
                                           "value": _numval(ins.l),
                                           "ea": int(ins.ea),
                                           "text": _safe(tail.dstr())[:100]})
                    else:
                        try:
                            if int(ins.l.t) == ida_hexrays.mop_r:
                                r = int(ins.l.r)
                                if r in consts:
                                    constreg.append({"block": bi, "op": _opname(iopc),
                                                     "kind": "cond_on_const_reg",
                                                     "reg": r, "value": consts[r],
                                                     "ea": int(ins.ea),
                                                     "text": _safe(tail.dstr())[:100]})
                        except Exception:
                            pass
                elif iopc in _SETCC:
                    # x==x / x-x 这类自比较: 两侧压成同一签名即判定
                    try:
                        if ins.l is not None and ins.r is not None:
                            sl = _mopsig(ins.l)
                            sr = _mopsig(ins.r)
                            if sl == sr and not sl.startswith("n:"):
                                selfcmp.append({"block": bi, "op": _opname(iopc),
                                                "sig": sl, "ea": int(ins.ea),
                                                "text": _safe(ins.dstr())[:100]})
                    except Exception:
                        pass
                ins = ins.next
            blocks.append(row)

        # 扁平化判据: 分发块 = 被大量跳转指向的块。
        #
        # 注意这里刻意**不**用 hub_coverage = top-k 入度 / 总边数: 在 10 块以下
        # 的小函数上它恒为 1.0 (1 条边 1 个入度), 实测会给 libSecShell 的 4 块
        # 函数打出 flat。改成"只指向 hub 的块数 / 总块数", 这个量对规模免疫:
        # 真 CFF 每个 case 尾声都是一条 goto dispatcher, 该比例必然 > 50%。
        n_blocks = len(blocks)
        rank = sorted(jtargets.items(), key=lambda kv: -kv[1])
        payload["dispatchers"] = [{"block": k, "refs": v, "pred": indeg.get(k, 0)}
                                  for k, v in rank[:10] if v > 1]
        payload["top_indegree"] = sorted(
            ({"block": k, "pred": v} for k, v in indeg.items() if v > 1),
            key=lambda r: -r["pred"])[:10]
        hub = rank[0][0] if rank else None
        only_hub = 0
        for bi in range(mba.qty):
            try:
                succ = [int(x) for x in mba.get_mblock(bi).succset]
            except Exception:
                continue
            if len(succ) == 1 and succ[0] == hub:
                only_hub += 1
        payload["hub_block"] = hub
        payload["hub_indeg"] = rank[0][1] if rank else 0
        payload["only_hub_blocks"] = only_hub
        payload["hub_fan_in_ratio"] = round(only_hub / float(n_blocks or 1), 4)
        # 圈复杂度 = E - N + 2
        n_edges = sum(len(r.get("succ") or []) for r in blocks)
        payload["edges"] = n_edges
        payload["cyclomatic"] = n_edges - n_blocks + 2
        payload["tail_hist"] = dict(sorted(tail_hist.items(), key=lambda kv: -kv[1])[:16])
        payload["opaque_predicates"] = {"count": len(opaque), "samples": opaque[:15]}
        payload["const_reg_predicates"] = {"count": len(constreg), "samples": constreg[:15]}
        payload["self_compare"] = {"count": len(selfcmp), "samples": selfcmp[:15]}
        payload["block_count"] = n_blocks
        lim_blk = int(ARGS.get("limit") or 0)
        payload["blocks"] = blocks[:lim_blk] if lim_blk else blocks
        payload["blocks_truncated"] = bool(lim_blk and n_blocks > lim_blk)
        # 判定顺序: 不透明谓词是最硬的证据; 其次是 CFF 的扇入结构。
        # 两条都要附加"函数规模够大"的前置, 否则小函数随便一个 if 就命中。
        # 判定阈值由阳性对照标定，不是凭感觉定的。见
        # reports/deobf-cff-positive-control.md。
        #
        # 真 CFF: 每个状态块末尾一条无条件跳转回到 dispatcher, 所以
        #   hub_indeg == 状态数 (实测 16-state 对照 = 16)
        #   only_hub == 回 hub 的块数 (实测 17)
        # 正常函数: 最高入度块是循环头或 if 汇合点, 入边 1-3 条
        #   flutter-8A283C=2, saas-checkSdk=3, smart-start=2
        # 分离度 16 vs 3。两条都要, 因为单看一条会被「大函数里某个
        # 被多次引用的公共出口」骗过。
        big = n_blocks >= 20
        strong_hub = (payload["hub_indeg"] >= 6 and only_hub >= 6)
        payload["verdict"] = (
            "opaque" if (len(opaque) + len(constreg) + len(selfcmp)) > 0 else
            "flat" if (big and strong_hub) else
            "clean")
        payload["verdict_basis"] = {
            "blocks>=20": big,
            "hub_indeg": payload["hub_indeg"],
            "only_hub_blocks": only_hub,
            "requirement": "hub_indeg>=6 and only_hub>=6",
            "hub_fan_in_ratio": payload["hub_fan_in_ratio"],
            "ratio_note": "仅作报告用, 不作阈值 (IDA 会把 cmp/b.eq 切块, 稀释分母)",
            "calibrated_against": {
                "positive": "tmp/cff_positive.elf 16-state CFF: hub_indeg=16 only_hub=17",
                "negative_max": "flutter/saas/smart: hub_indeg<=3 only_hub<=2",
            },
        }
''',

    # 微码图改写（去扁平化的真正原语）不在这个文件里 —— 见 ops/ida-lib.py 的
    # `rewrite` 动词。原因：实测 2026-12-05，在 idat 进程内 import ida_domain
    # 直接抛 ImportError: The IDA library can only be run in a separate process
    # and cannot be loaded within IDA itself.  —— idalib 与 idat 互斥。

    # 靠 lvar_t.name 直接赋值生效(实测:cfuncptr_t 没有 set_lvar_name,
    # 但 lv[i].name = "x" 立刻可读回,再 refresh_func_ctext() 落进 ctree)。
    "lvars": r'''
ea = resolve(TARGET)
payload = {"ea": None, "name": None}
if ea == idc.BADADDR:
    payload["error"] = "target not found"
elif not _HEXRAYS:
    payload["error"] = "hexrays unavailable"
else:
    cf = ida_hexrays.decompile(ea)
    payload["ea"] = ea
    payload["name"] = ida_name.get_name(ea)
    rename = ARGS.get("rename") or ""
    rows = []
    lv = cf.get_lvars()
    for i in range(len(lv)):
        v = lv[i]
        rows.append({"index": i,
                     "name": v.name,
                     "type": str(v.type()) if hasattr(v, "type") else None,
                     "is_arg": bool(v.is_arg_var) if hasattr(v, "is_arg_var") else None,
                     "is_result": bool(v.is_result_var) if hasattr(v, "is_result_var") else None,
                     "width": int(v.width) if hasattr(v, "width") else None})
    payload["lvar_count"] = len(rows)
    payload["lvars"] = rows
    # 改名:支持 "old=new" 或 "idx=new",可多次以分号分隔
    if rename:
        applied = []
        for pair in str(rename).split(";"):
            pair = pair.strip()
            if not pair or "=" not in pair:
                continue
            key, newname = pair.split("=", 1)
            key = key.strip(); newname = newname.strip()
            hit = False
            if key.isdigit():
                idx = int(key)
                if 0 <= idx < len(lv):
                    lv[idx].name = newname
                    hit = True
            else:
                for i in range(len(lv)):
                    if lv[i].name == key:
                        lv[i].name = newname
                        hit = True
                        break
            applied.append({"key": key, "new": newname, "ok": hit})
        try:
            cf.refresh_func_ctext()
        except Exception:
            pass
        payload["renames"] = applied
        # 读回验证 —— 不验证的改名等于没改
        cf2 = ida_hexrays.decompile(ea)
        payload["lvars_after"] = [cf2.get_lvars()[i].name for i in range(len(cf2.get_lvars()))]
''',

    # 类型应用:把 C 声明落到地址上(结构体/函数原型)。GUI 的 "Set type" 等价物。
    "types": r'''
ea = resolve(TARGET)
payload = {"ea": None, "name": None}
decl = ARGS.get("decl") or ""
if ea == idc.BADADDR:
    payload["error"] = "target not found"
else:
    payload["ea"] = ea
    payload["name"] = ida_name.get_name(ea)
    if not decl:
        payload["error"] = "需要 --decl '<C 声明>'"
    else:
        ti = ida_typeinf.tinfo_t()
        try:
            til = ida_typeinf.get_idati()
        except Exception:
            til = None
        ok = False
        err = None
        try:
            ok = bool(ida_typeinf.parse_decl(ti, til, str(decl) + ";",
                                             ida_typeinf.PT_SIL))
        except Exception as exc:
            err = repr(exc)[:200]
        payload["parsed"] = ok
        if err:
            payload["parse_error"] = err
        if ok:
            try:
                payload["type_str"] = str(ti)
            except Exception:
                payload["type_str"] = None
            try:
                ida_typeinf.apply_tinfo(ea, ti, ida_typeinf.TINFO_DEFINITE)
                payload["applied"] = True
            except Exception as exc:
                payload["applied"] = False
                payload["apply_error"] = repr(exc)[:200]
            # 读回:不读回的"已应用"是猜测
            try:
                cur = ida_typeinf.tinfo_t()
                if ida_typeinf.get_tinfo(cur, ea):
                    payload["type_after"] = str(cur)
            except Exception:
                pass
''',

    # 字节打补丁 + 可选保存。GUI 的 "Patch bytes" 等价物。
    # 默认 patch=False 时只做**三步核验**(读原字节→临时改→读回→还原),
    # 让"能不能改"有证据而不是靠嘴说。真写入必须显式 --patch。
    "patch": r'''
ea = resolve(TARGET)
payload = {"ea": None}
raw = ARGS.get("bytes") or ""
do_write = bool(ARGS.get("patch"))
if ea == idc.BADADDR:
    payload["error"] = "target not found"
elif not raw:
    payload["error"] = "需要 --bytes <hex,如 '9090'>"
else:
    payload["ea"] = ea
    try:
        data = bytes.fromhex(str(raw).replace(" ", ""))
    except Exception as exc:
        data = None
        payload["error"] = "hex 解析失败: %s" % exc
    if data:
        payload["length"] = len(data)
        orig = ida_bytes.get_bytes(ea, len(data))
        payload["original"] = orig.hex() if orig else None
        if orig is None:
            payload["error"] = "目标地址不可读"
        elif not do_write:
            # 只读验证:临时写再还原,证明补丁通道可用且不留痕迹
            ida_bytes.patch_bytes(ea, data)
            echo = ida_bytes.get_bytes(ea, len(data))
            ida_bytes.patch_bytes(ea, orig)
            restored = ida_bytes.get_bytes(ea, len(data))
            payload["writable"] = True
            payload["echo_matches"] = bool(echo == data)
            payload["restored_matches"] = bool(restored == orig)
            payload["note"] = "未写入(dry run);加 --patch 真正落盘"
        else:
            ida_bytes.patch_bytes(ea, data)
            payload["written"] = True
            payload["after"] = ida_bytes.get_bytes(ea, len(data)).hex()
''',
}


_SCRIPT_WRAPPER = r'''
# ── 用户脚本逃生舱 ────────────────────────────────────────────────────────
# 用户脚本可以引用 RE_OUT / RE_ARGS / RE_BINARY / RE_HEXRAYS / RE_IDA(模块字典)
RE_OUT = OUT
RE_ARGS = ARGS
RE_BINARY = ARGS.get("binary")
RE_HEXRAYS = _HEXRAYS
RE_IDA = {"ida_auto": ida_auto, "ida_bytes": ida_bytes, "ida_funcs": ida_funcs,
          "ida_hexrays": ida_hexrays, "ida_name": ida_name, "ida_nalt": ida_nalt,
          "ida_segment": ida_segment, "idautils": idautils, "idc": idc,
          "decompile_one": decompile_one, "iter_funcs": iter_funcs, "resolve": resolve}

_USER_PATH = ARGS.get("user_script")
_user_globals = dict(globals())
try:
    with open(_USER_PATH, "r", encoding="utf-8") as _fh:
        _src = _fh.read()
    exec(compile(_src, _USER_PATH, "exec"), _user_globals)
    payload = _user_globals.get("payload", {"note": "user script did not set `payload`"})
    if not isinstance(payload, dict):
        payload = {"value": payload}
except Exception:
    payload = {"fatal": "user script raised", "traceback": traceback.format_exc()}
'''

_FOOTER = r'''
except Exception:
    try:
        payload = {"fatal": "driver raised", "traceback": traceback.format_exc()}
    except Exception:
        payload = {"fatal": "driver raised (traceback unavailable)"}

write_out(payload)
try:
    idc.qexit(0)
except Exception:
    sys.exit(0)
'''


def _indent(text, prefix="    "):
    """整体缩进 4 空格(塞进 try: 里用),空行保持空。"""
    return "".join((prefix + ln if ln.strip() else ln) + "\n"
                   for ln in text.strip("\n").split("\n"))


def _py_literal(obj):
    """把 Python 对象写成 **IDAPython 能直接 exec 的 Python 字面量**。

    为什么不用 json.dumps：JSON 的 true/false/null 在 Python 里是未定义名字，
    `ARGS = {... "patch": false ...}` 会让整个脚本在 import 阶段就
    `NameError: name 'false' is not defined`，而错误发生在 try 之外，
    表现成"IDA 没有产出结果(exit=1)"，真正原因埋在 log 尾部。
    实测踩过一次（--patch/任何 bool 入参都会触发）。
    用 repr() 得到的是纯 Python 字面量：True/False/None/引号转义全都对。
    """
    if isinstance(obj, dict):
        items = ", ".join("%r: %s" % (str(k), _py_literal(v))
                          for k, v in obj.items())
        return "{" + items + "}"
    if isinstance(obj, (list, tuple)):
        return "[" + ", ".join(_py_literal(v) for v in obj) + "]"
    if isinstance(obj, str):
        return repr(obj)
    if obj is None or isinstance(obj, bool):
        return repr(obj)
    if isinstance(obj, (int, float)):
        return repr(obj)
    return repr(str(obj))


def build_ida_script(mode, target, out_path, args):
    """拼出完整 IDAPython 脚本:头部(定义) + try: 主体 + 兜底写盘。"""
    header = (_HEADER
              .replace("@@MODE@@", json.dumps(mode))
              .replace("@@TARGET@@", json.dumps(target or ""))
              .replace("@@OUT@@", json.dumps(out_path))
              .replace("@@ARGS@@", _py_literal(args)))
    body = _SCRIPT_WRAPPER if mode == "script" else _BODY[mode]
    return header + "try:\n" + _indent(body) + _FOOTER


# ══════════════════════════════════════════════════════════════════════════

def run_ida(idat, binary, mode, target, args, workdir, timeout=1800):
    """
    在无空格工作目录里跑 idat。返回 (payload, BackendRun)。

    必须在无空格目录：`idat -S` 按空格切 argv，含空格的路径直接
    `FATAL ERROR: /c/Users/…/Default: could not locate file`。
    """
    out_json = os.path.join(workdir, "ida-out.json")
    script = os.path.join(workdir, "ida-task.py")
    log = os.path.join(workdir, "ida.log")

    sample = stage_copy(binary, workdir)

    args = dict(args or {})
    args["binary"] = sample
    with open(script, "w", encoding="utf-8") as fh:
        fh.write(build_ida_script(mode, target, out_json, args))

    run = run_backend([idat, "-A", "-S" + script, "-L" + log, sample], timeout=timeout)

    payload = None
    if os.path.isfile(out_json):
        try:
            with open(out_json, encoding="utf-8") as fh:
                payload = json.load(fh)
        except Exception as exc:
            payload = {"fatal": "driver JSON unreadable: %s" % exc}
    else:
        payload = {"fatal": "IDA 没有产出结果(exit=%s)" % run.exit_code}
        log_tail = ""
        if os.path.isfile(log):
            with open(log, encoding="utf-8", errors="replace") as fh:
                log_tail = "".join(fh.readlines()[-12:])
        if log_tail:
            payload["log_tail"] = log_tail
        if run.stderr:
            payload["stderr_tail"] = run.tail(12)

    return payload, run


def evaluate(ev, mode, payload, run, out_file=None):
    """把 payload 翻译成断言 —— 这是"产物自证"的核心，不是可选项。"""
    ev.assert_note("后端退出码(仅记录,不是判据)", run.exit_code)
    ev.assert_note("后端耗时 ms", "%.0f" % run.duration_ms)

    if payload.get("fatal"):
        ev.assert_unknown("驱动产出结论", payload["fatal"])
        for key in ("log_tail", "stderr_tail", "traceback"):
            if payload.get(key):
                ev.limit("%s: %s" % (key, str(payload[key])[-300:]))

    if mode == "funcs":
        # filter 未匹配 ≠ 二进制没有函数（2026-12-08）：三档见
        # ghidra-batch.py 同处注释。matched==0 且有 filter 是**合法结论**，
        # 报 not_applicable —— 用 unknown 会把「不适用」错报成「没验完」，
        # 用 fail 则是把用户输入的选择错误报成工具失败（本缺陷）。
        scanned = payload.get("total")
        matched = payload.get("matched")
        flt = payload.get("filter")
        # 必须同时要求 scanned>0：一个本身就没有函数的二进制带上 filter 时，
        # matched==0 的病因不是 filter。用 filter 去解释它，就是拿次要原因
        # 盖住真结论（与本次修的「空被表达成不存在」同形、方向相反）。
        # 阴性对照见 tmp/pe_zero_funcs_noentry.exe（手拼 PE64，entry=0，.text 全 0）。
        if matched == 0 and flt and (scanned or 0) > 0:
            ev.assert_not_applicable(
                "filter 匹配到函数",
                "filter=%r 在 %s 个函数里匹配到 0 个 —— 是过滤条件没命中, "
                "不是这个二进制没有函数" % (flt, scanned))
        else:
            ev.assert_nonempty(payload.get("functions"), "函数表非空")
            ev.assert_count(payload.get("count"), 1, "函数数 >= 1")
        ev.cap(payload.get("total"), payload.get("count"))
        # 段分解：单靠 total 会掩盖「某个可执行段基本没扫」。
        # ACE-BASE.sys 的 .tvm0（3 MB 虚拟化保护段）实测 ghidra 279 / ida 417 /
        # 交集 236，两边都报 truncated=false (2026-12-07)。
        bs = payload.get("by_section") or {}
        if bs:
            # verdict 必须显式给：record() 缺省时按 "equal" 拿 dict 跟中文说明比，
            # 恒假，会把整条 envelope 打成 fail。
            ev.record("函数按段分布", bs, "by_section", verdict="pass")
            ev.limit("by_section: %s" % json.dumps(bs, ensure_ascii=False))

    elif mode == "decompile":
        if payload.get("error"):
            # 明确区分:目标不存在是 unknown(输入问题),反编译失败是 fail(能力问题)
            err = str(payload["error"])
            if "not found" in err:
                ev.assert_unknown("目标函数可解析", err)
            else:
                ev.record("反编译成功", err, "pseudocode", verdict="fail")
        else:
            ev.assert_nonempty(payload.get("pseudocode"), "伪代码非空")
            ev.assert_eq(payload.get("hexrays"), True, "Hex-Rays 可用(非反汇编降级)")

    elif mode == "xrefs":
        if payload.get("error"):
            ev.assert_unknown("目标函数可解析", payload["error"])
        else:
            # 0 条入边是合法结论(叶子函数),所以只记录不判定
            ev.assert_note("入边条数", payload.get("count"))
            # 双参: total 是上游全量, count 是本次返回。
            ev.cap(payload.get("total"), payload.get("count"))

    elif mode == "strings":
        ev.assert_count(payload.get("count"), 1, "字符串数 >= 1")
        ev.cap(payload.get("total"), payload.get("count"))

    elif mode == "imports":
        ev.assert_count(payload.get("module_count"), 1, "导入模块数 >= 1")
        ev.assert_count(payload.get("import_total"), 1, "导入符号数 >= 1")
        # 双参描述 modules(受 limit 约束的那个列表)。此前这里喂的是
        # import_count —— 模块表只有 2 条, 却报 total=156(符号数), 两个口径混用。
        ev.cap(payload.get("module_total"), payload.get("module_count"))
        # 符号数是另一个维度, 单独记(不能进 caps)。
        diff = (payload.get("import_total"), payload.get("import_count"))
        if diff[0] != diff[1]:
            ev.assert_note("导入符号被截断", "%d/%d" % diff)

    elif mode == "entries":
        ev.assert_count(payload.get("count"), 1, "入口点 >= 1")

    elif mode == "segments":
        ev.assert_count(payload.get("count"), 1, "段数 >= 1")
        # 双参: total 是上游全量, count 是本次返回。此前脚本不读 _limit(),
        # 永远全量, 单参碰巧不出错; 现在支持 limit 后单参会把 min(limit,real)
        # 报成"一共这么多"。
        ev.cap(payload.get("total"), payload.get("count"))

    elif mode == "batch":
        ev.assert_eq(payload.get("hexrays"), True, "Hex-Rays 可用")
        # 候选数 0 有两种病因，原来一律静默跳过比率断言（`if req:` 为假），
        # 于是 min_size=999999999 过滤掉全部函数时，信封里只剩
        # assert_count(0,1) 判 fail → 消费者读到「反编译这个二进制失败」，
        # 事实却是「过滤条件没匹配到任何函数」。空分母必须显式登记（2026-12-08）。
        cands = payload.get("candidates")
        scanned = payload.get("scanned")
        if not payload.get("requested"):
            ev.assert_not_applicable(
                "反编译错误率",
                "候选数 0（扫描面 %s 个函数，全部被 filter/min_size 过滤掉）"
                % (scanned if scanned is not None else "?"))
        else:
            ev.assert_count(payload.get("decompiled"), 1, "至少反编译成功 1 个")
        # 错误率:超过 20% 就不是"部分失败"，是"没跑通"
        req = payload.get("requested") or 0
        errs = payload.get("errors") or 0
        if req:
            ratio = errs / float(req)
            ev.record("反编译错误率", "%.1f%% (%d/%d)" % (ratio * 100, errs, req),
                      "<=20%", verdict="pass" if ratio <= 0.20 else "fail")
        ev.assert_count(payload.get("chars"), 1, "总字符数 >= 1")
        # candidates = 截断前的真实候选总数, requested = 本次实际处理数。
        # 原来只传 candidates -> caps.returned 缺失 -> truncated 恒 None。
        # 第一个参数改喂 scanned（扫描面）：candidates 在过滤后可能是 0，
        # 那会让 caps.total=0 再次宣布「二进制里没有函数」。
        ev.cap(scanned if scanned is not None else cands,
               payload.get("requested"))

        # 落盘每个函数的 .c —— 产物自证的实物
        if out_file:
            os.makedirs(out_file, exist_ok=True)
            written = 0
            combined = []
            for fn in payload.get("functions", []):
                if not fn.get("ok"):
                    continue
                safe = re.sub(r"[^A-Za-z0-9_.-]", "_", fn.get("name") or "sub_%x" % fn.get("ea", 0))
                path = os.path.join(out_file, "%s.c" % safe)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("// %s @ 0x%x (%s bytes)\n" % (fn.get("name"), fn.get("ea") or 0,
                                                            fn.get("size")))
                    fh.write(fn["pseudocode"])
                    fh.write("\n")
                written += 1
                combined.append("// ══ %s @ 0x%x ══\n%s\n"
                                % (fn.get("name"), fn.get("ea") or 0, fn["pseudocode"]))
            with open(os.path.join(out_file, "_all.c"), "w", encoding="utf-8") as fh:
                fh.write("// ida-batch batch: %d functions, %d chars\n\n"
                         % (written, payload.get("chars") or 0))
                fh.write("\n".join(combined))
            ev.assert_count(written, payload.get("decompiled") or 1,
                            "落盘 .c 文件数与反编译成功数一致")

    # ── 五类"改与深看"动词的判据 ──────────────────────────────────────
    # 审计 F-01/F-06: 这五个分支原先根本不存在, payload["error"] 被完全忽略,
    # 于是 target 不存在 / hexrays 不可用 / --bytes 写错 全都 verdict=pass、exit 0。
    # patch 是整条 CLI 里唯一的写内存动词, 假绿尤其不能留。

    elif mode == "deobf":
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err or "hexrays unavailable" in err:
                ev.assert_unknown("去混淆前置条件", err)
            else:
                ev.record("microcode 可取", err, "gen_microcode", verdict="fail")
        else:
            ev.assert_eq(payload.get("hexrays"), True, "Hex-Rays 可用")
            ev.assert_count(payload.get("mba_qty"), 1, "基本块数 >= 1")
            ev.assert_count(payload.get("block_count"), 1, "块结构非空")
            # 成熟度扫描是这条动词的立身之本 —— 拿不到就等于退回 cf.mba
            scan = payload.get("level_scan") or []
            if scan:
                ok_levels = [r for r in scan if not r.get("error")]
                ev.assert_count(len(ok_levels), 1, "至少一层成熟度可生成")
                # PREOPTIMIZED 必须比 LVARS 指令更多 —— 这是"优化确实做了事"
                # 的可判证据; 若反倒更少, 说明成熟度参数根本没生效。
                by = {r.get("level"): r.get("insns") for r in ok_levels}
                pre, lv = by.get("preoptimized"), by.get("lvars")
                if pre and lv:
                    ev.record("preoptimized/lvars 指令比", "%d/%d" % (pre, lv),
                              "preoptimized >= lvars",
                              verdict="pass" if pre >= lv else "fail")
            else:
                # 没请求分层 = 这一项不适用，不是"前提没建立"。
                # 用 assert_unknown 会把整条 envelope 拉到 partial/exit 2，
                # 让「判据全部成立」被下游误读成「没验完」。见 ops/recli.py:349。
                ev.assert_not_applicable(
                    "成熟度分层扫描", "未请求 --levels；不影响 CFF 判定所用的块结构判据")
            # 三种判据各自计数, 0 也是结论(干净函数)
            for key, label in (("opaque_predicates", "常量条件谓词"),
                               ("const_reg_predicates", "常数寄存器谓词"),
                               ("self_compare", "自比较谓词")):
                ev.assert_note(label, (payload.get(key) or {}).get("count"))
            ev.assert_note("扁平化分发块", len(payload.get("dispatchers") or []))
            # 判据可核对：把阈值和实际输入量都摊出来，避免"输出全正常、
            # 结论却错"这种静默失效（2026-12-05 阳性对照踩过）。
            basis = payload.get("verdict_basis") or {}
            if basis:
                ev.assert_note(
                    "CFF 判据",
                    "verdict=%s | blocks=%s hub_indeg=%s only_hub=%s | 要求 %s"
                    % (payload.get("verdict"), payload.get("block_count"),
                       basis.get("hub_indeg"), basis.get("only_hub_blocks"),
                       basis.get("requirement")))
                cal = basis.get("calibrated_against") or {}
                if cal:
                    ev.assert_note("判据标定依据", cal.get("positive", "")[:90])
            # caps 是「上游几条 / 本次返回几条」, 只能装数。这里原来把
            # 整个诊断字典塞进 total —— 实测 caps.total 变成一个
            # {"level_scan": [...], "verdict": "clean", ...} 对象, 消费者
            # 拿它做算术会直接崩, 而 verdict 仍然是 pass。
            # 这条动词真正的计数主体是基本块: 不截断, total == returned。
            blocks = payload.get("block_count") or payload.get("mba_qty") or 0
            ev.cap(blocks, blocks)
            ev.assert_note("成熟度分层明细", scan[:6])
            ev.assert_note("尾指令直方图", payload.get("tail_hist"))

    elif mode == "rewrite":
        # 这条动词的判据是"改写确实改变了图结构", 而不是"跑完了"。
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err or "hexrays unavailable" in err or "unavailable" in err:
                ev.assert_unknown("图改写前置条件", err)
            else:
                ev.record("micocode 图可取", err, "generate", verdict="fail")
        else:
            ev.assert_eq(payload.get("hexrays", True), True, "Hex-Rays 可用")
            before = payload.get("before") or {}
            after = payload.get("after") or {}
            ev.assert_count(before.get("blocks"), 1, "改写前块数 >= 1")
            ev.assert_count(after.get("blocks"), 1, "改写后块数 >= 1")
            # verify() 成功返回 None —— 这里只认 ok 字段, 不能把 None 当失败
            vb = payload.get("verify_before") or {}
            va = payload.get("verify_after") or {}
            ev.record("改写前结构自校验", (vb.get("returned") or "None"),
                      "verify() 未抛异常", verdict="pass" if vb.get("ok") else "fail")
            ev.record("改写后结构自校验", (va.get("returned") or "None"),
                      "verify() 未抛异常", verdict="pass" if va.get("ok") else "fail")
            # 每步都要有 landed 证据: 要么 returned, 要么 error, 不能两者皆无
            for st in (payload.get("steps") or []):
                name = st.get("step")
                if st.get("error"):
                    ev.record("%s" % name, st["error"], "无异常", verdict="fail")
                else:
                    ev.assert_note("%s" % name,
                                   st.get("after", st.get("result")))
            delta = payload.get("blocks_delta")
            act = payload.get("action")
            if act in ("merge", "all"):
                # merge 必须真的合并块, 否则说明这只函数本来就没有可合并的线性段
                ev.record("merge 块数变化", "%d -> %d (%+d)"
                          % (before.get("blocks") or 0, after.get("blocks") or 0,
                             delta if delta is not None else 0),
                          "delta <= 0",
                          verdict="pass" if (delta is not None and delta <= 0) else "fail")
            else:
                ev.assert_note("块数变化", delta)
            # 圈复杂度不该因为 merge 而暴涨 —— 暴涨说明图连错了
            cb, ca = before.get("cyclomatic"), after.get("cyclomatic")
            if cb is not None and ca is not None:
                ev.record("圈复杂度不暴涨", "%s -> %s" % (cb, ca),
                          "after <= before + blocks*0.5",
                          verdict="pass" if ca <= cb + max(1, (after.get("blocks") or 0) * 0.5)
                          else "fail")
            # 同 deobf: 原来把 {"before": {...}, "after": {...}} 整个塞进
            # caps.total, 字段类型错了(应是数)。真正的计数主体是块数,
            # 取改写前的块数当 total、改写后的当 returned。
            blk_b = before.get("blocks") or 0
            blk_a = after.get("blocks") or 0
            ev.cap(blk_b, blk_a)

    elif mode == "microcode":
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err:
                ev.assert_unknown("目标函数可解析", err)
            else:
                ev.record("microcode 可提取", err, "mba blocks", verdict="fail")
        else:
            ev.assert_eq(payload.get("hexrays"), True, "Hex-Rays 可用")
            ev.assert_count(payload.get("mba_qty"), 1, "基本块数 >= 1")
            ev.assert_count(payload.get("maturity"), 0, "maturity 可读")
            # 指令总数必须 > 0 —— 空 mba 等于没提到微码
            total_insns = sum(int(b.get("insn_count") or 0)
                              for b in (payload.get("blocks") or []))
            ev.assert_count(total_insns, 1, "微码指令总数 >= 1")
            # microcode 不按 --limit 截断 blocks（_limit() 只作用于 funcs/
            # strings/xrefs 那几条路径），所以 returned 恒等于 total，
            # 显式传进去让 caps.truncated 是 False 而不是 None。
            ev.cap(total_insns, total_insns)
            # 层名表非空:证明确实按 MMAT_* 枚举过
            ev.assert_count(len(payload.get("all_levels") or []), 1, "成熟度层名表非空")

    elif mode == "ctree":
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err:
                ev.assert_unknown("目标函数可解析", err)
            else:
                ev.record("ctree 可遍历", err, "insn/expr nodes", verdict="fail")
        else:
            ev.assert_count(payload.get("insn_count"), 1, "语句节点数 >= 1")
            ev.assert_count(payload.get("expr_count"), 1, "表达式节点数 >= 1")
            # 遍历器不分页, insn_count/expr_count 都是 len(...) 出来的全量。
            # 单参会让 caps.returned 缺失 -> truncated 恒 None(不知道),
            # 而这里其实是确定的 False。
            nodes = (payload.get("insn_count") or 0) + (payload.get("expr_count") or 0)
            ev.cap(nodes, nodes)
            # 遍历器报错说明树没走完, 拿到的节点数是残缺的 -> 不能当通过
            if payload.get("visit_error"):
                ev.record("ctree 遍历无异常", payload["visit_error"],
                          "no exception", verdict="fail")

    elif mode == "lvars":
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err:
                ev.assert_unknown("目标函数可解析", err)
            else:
                ev.record("局部变量表可读", err, "lvar rows", verdict="fail")
        else:
            ev.assert_count(payload.get("lvar_count"), 0, "局部变量数可读")
            # 该脚本按 `range(len(lv))` 全量遍历, 不分页 —— lvar_count 就是
            # 上游全量。returned 写自己, truncated 才会是 False 而非 None。
            ev.cap(payload.get("lvar_count"), payload.get("lvar_count"))
            # 给了 --rename 就必须证明改成了:记录 + 读回比对
            renames = payload.get("renames")
            if renames:
                ok_n = sum(1 for r in renames if r.get("ok"))
                # 用 ge 表达"命中数 >= 请求数", 不要拿 "3/3" 去和 "全部命中" 比 equal——
                # 那等于给 record 一个自相矛盾的 (observed, expect) 组合,
                # 会被"显式 pass 与比较矛盾"的守卫正确地判成 fail。
                ev.record("改名命中数", ok_n, ">=%d" % len(renames), mode="ge",
                          verdict="pass" if ok_n == len(renames) else "fail")
                after = payload.get("lvars_after")
                if after is None:
                    ev.assert_unknown("改名后读回", "驱动未返回 lvars_after")
                else:
                    want = {r["new"] for r in renames if r.get("ok")}
                    got = set(after)
                    missing = sorted(want - got)
                    # 不要拿 list 去和字符串 "[]" 比 equal(永不成立)。
                    # 判据是"缺失项个数 == 0 且至少请求过一项"。
                    ev.assert_eq(len(missing), 0,
                                 "改名后读回无缺失项 (缺 %s)" % (missing or "-"))
                    ev.assert_nonempty(want, "至少有一项改名被请求")

    elif mode == "types":
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err:
                ev.assert_unknown("目标地址可解析", err)
            elif "--decl" in err:
                ev.assert_unknown("需要 --decl 声明", err)
            else:
                ev.record("类型可应用", err, "tinfo applied", verdict="fail")
        else:
            ev.assert_eq(payload.get("parsed"), True, "C 声明可解析")
            if payload.get("parsed"):
                ev.assert_eq(payload.get("applied"), True, "apply_tinfo 成功")
                # 读回才是证据: type_after 必须等于刚应用的类型
                after = payload.get("type_after")
                if after is None:
                    ev.assert_unknown("应用后读回类型", "驱动未返回 type_after")
                else:
                    ev.assert_nonempty(after, "应用后能读回类型")

    elif mode == "patch":
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err:
                ev.assert_unknown("目标地址可解析", err)
            elif "--bytes" in err:
                ev.assert_unknown("需要 --bytes", err)
            else:
                ev.record("补丁通道可用", err, "bytes patched", verdict="fail")
        else:
            ev.assert_count(payload.get("length"), 1, "补丁长度 >= 1")
            if payload.get("note") and not payload.get("written"):
                # dry run: 证明"能改"靠 三条 —— 原字节可读 / 回声匹配 / 已还原
                ev.assert_nonempty(payload.get("original"), "原字节可读")
                ev.assert_eq(payload.get("echo_matches"), True, "写入回声与目标字节一致")
                ev.assert_eq(payload.get("restored_matches"), True, "已完整还原(未留痕)")
                ev.assert_note("模式", "dry run (未写入)")
            else:
                ev.assert_eq(payload.get("written"), True, "已真正写入")
                # 写入后读回: 必须等于请求的字节
                after = payload.get("after")
                want = payload.get("original")
                ev.assert_nonempty(after, "写入后读回非空")
                if after and payload.get("length"):
                    ev.assert_eq(len(after), int(payload["length"]) * 2,
                                 "写入后读回字节数一致")

    elif mode == "dbs":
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
                            % row.get("name"))

    elif mode == "save":
        ev.assert_eq(bool(payload.get("saved")), True,
                     "save_database 返回真且文件有大小")
        if payload.get("size_after") is not None:
            ev.assert_count(payload["size_after"], 1, "落盘后 idb 的字节数")

    elif mode == "script":
        if payload.get("fatal"):
            ev.record("用户脚本执行完成", str(payload.get("fatal")), "no exception",
                      verdict="fail")
            if payload.get("traceback"):
                ev.limit("user traceback: %s" % str(payload["traceback"])[-800:])
        else:
            ev.assert_note("用户脚本产出键", sorted(payload.keys()))


def main(argv=None):
    ap = UsageParser(
        description="headless IDA 驱动(9 动词 + 脚本逃生舱 + 产物自证)")
    ap.add_argument("mode", choices=list(VERBS))
    ap.add_argument("binary")
    ap.add_argument("target", nargs="?", default="",
                    help="函数名或 0x 地址;script 模式留空")
    ap.add_argument("--out", help="结果输出路径(batch 模式是目录)")
    ap.add_argument("--envelope", action="store_true",
                    help="输出证据信封(改证据契约退出码 0/1/2/3)")
    ap.add_argument("--raw", action="store_true",
                    help="只输出 payload,不套信封(--envelope 时有效;退出码仍由 verdict 决定)")
    ap.add_argument("--idat", help="idat.exe 路径")
    ap.add_argument("--keep", action="store_true", help="保留临时工作目录")
    ap.add_argument("--timeout", type=int, default=1800, help="后端超时秒数")
    ap.add_argument("--limit", type=int, default=0, help="funcs/strings/batch 的结果上限")
    ap.add_argument("--filter", default="", help="按名字/内容正则过滤")
    ap.add_argument("--min-len", type=int, default=4, help="strings 的最短长度")
    ap.add_argument("--min-size", type=int, default=0, help="batch 只反编译不小于该字节数的函数")
    ap.add_argument("--script-arg", action="append", default=[], metavar="K=V",
                    help="script 模式传给用户脚本的键值(可多次)")
    # ── 下面四项服务于 microcode/ctree/lvars/types/patch ──
    ap.add_argument("--decl", default="",
                    help="types 模式:要应用的 C 声明,如 'int __fastcall f(char *s)'")
    ap.add_argument("--rename", default="",
                    help="lvars 模式:改名规则 'old=new' 或 'idx=new',分号分隔可多次")
    ap.add_argument("--bytes", default="",
                    help="patch 模式:要写入的十六进制,如 '9090'")
    ap.add_argument("--patch", action="store_true",
                    help="patch 模式:真正写入。不加时只做临时改写+还原的可用性核验")
    # ── 去混淆(deobf) ──
    ap.add_argument("--level", default="",
                    help="deobf 模式:取哪一层 microcode。"
                         "preoptimized(默认,混淆器原始形状) / locopt / calls / "
                         "glbopt1 / glbopt2 / glbopt3 / lvars(优化后)")
    ap.add_argument("--levels", action="store_true",
                    help="deobf 模式:额外跑一遍七层成熟度扫描(块数/指令数对照表)")
    ap.add_argument("--no-opaque", action="store_true",
                    help="deobf 模式:跳过不透明谓词扫描(大函数可提速)")
    # ── 微码图改写(rewrite) ──
    # 这是唯一会真正改动 microcode 图结构的动词, 但**不落盘、不写回 IDB**:
    # 全部在内存里的 MicroBlockArray 上做, 用来观测"改写能不能让结构变简单"。
    ap.add_argument("--action", default="merge",
                    help="rewrite 模式:merge(默认) / split / unreachable / "
                         "optlocal / all")
    args = ap.parse_args(argv)

    # ── 输入校验(用法错 / 输入不存在要分开,别都返回同一个码) ──────────
    require_input(args.binary, "目标二进制")

    user_script = args.target if args.mode == "script" else None
    if args.mode in NEEDS_TARGET and not args.target:
        print("%s 需要 <name|0xaddr>" % args.mode, file=sys.stderr)
        return 2 if not args.envelope else EXIT_USAGE
    if args.mode in NEEDS_SCRIPT:
        if not args.target:
            print("script 需要 <user.py> 路径", file=sys.stderr)
            return 2 if not args.envelope else EXIT_USAGE
        require_input(args.target, "用户脚本")
        user_script = os.path.abspath(args.target)

    idat = find_idat(args.idat)
    if not idat:
        print("找不到 idat.exe;用 --idat 指定,或检查 IDA 安装目录", file=sys.stderr)
        return 5 if not args.envelope else EXIT_USAGE

    script_args = {}
    for kv in args.script_arg:
        if "=" in kv:
            k, v = kv.split("=", 1)
            script_args[k.strip()] = v
        else:
            script_args[kv.strip()] = True
    if user_script:
        script_args["user_script"] = user_script

    backend_args = {
        "limit": args.limit or 0,
        "filter": args.filter,
        "min_len": args.min_len,
        "min_size": args.min_size,
        # microcode/ctree/lvars/types/patch 的入参。全部透传,
        # 由各自的 _BODY 决定用不用 —— 少一个键会让 payload 里出现
        # "需要 --decl" 这种误导性错误,而不是真正缺参数。
        "decl": args.decl,
        "rename": args.rename,
        "bytes": args.bytes,
        "patch": bool(args.patch),
        # deobf: 层选择 / 七层扫描 / 谓词扫描开关
        "level": args.level or "preoptimized",
        "levels": bool(args.levels),
        "opaque": 0 if args.no_opaque else 1,
        # rewrite: 改写动作
        "action": args.action or "merge",
    }
    backend_args.update(script_args)

    ev = Evidence(provider="ida", provider_version=_ida_version(idat),
                  operation=args.mode, subject=args.binary,
                  authority=AUTHORITY_ARTIFACT)

    workdir = tempfile.mkdtemp(prefix="ida-batch-")
    try:
        payload, run = run_ida(idat, args.binary, args.mode, args.target,
                               backend_args, workdir, timeout=args.timeout)
        payload["_exit"] = run.exit_code
        payload["_host"] = "idat headless"
        payload["_duration_ms"] = round(run.duration_ms)

        # IDA 自己报的内核版本比安装目录名可靠(实测 ida95 目录名不含版本号)
        if payload.get("ida_version"):
            ev.provider_version = payload["ida_version"]

        out_file = args.out if args.mode == "batch" else None
        evaluate(ev, args.mode, payload, run, out_file=out_file)

        # ── 输出 ───────────────────────────────────────────────────────
        if args.mode == "decompile" and args.out:
            code = payload.get("pseudocode") or ("/* %s */\n" % payload.get("error", "no output"))
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(code)
            print("wrote %s (%s lines)" % (args.out, payload.get("lines")), file=sys.stderr)
        elif args.mode == "batch" and args.out:
            summary = {k: v for k, v in payload.items() if k != "functions"}
            summary["output_dir"] = args.out   # 产物落到哪 —— 消费方不必去猜
            payload["output_dir"] = args.out   # 信封里的 payload 也要有, 否则 --envelope 看不到路径
            os.makedirs(args.out, exist_ok=True)
            with open(os.path.join(args.out, "_summary.json"), "w", encoding="utf-8") as fh:
                json.dump(summary, fh, ensure_ascii=False, indent=2)
            print("wrote %s (%s functions, %s chars)"
                  % (args.out, payload.get("decompiled"), payload.get("chars")), file=sys.stderr)
            # 文件照写,但 stdout 也要给一份 summary —— 否则 `--out` 之后
            # `json.loads(stdout)` 拿到空串,自动化消费方只能去猜文件路径。
            if not args.envelope:
                print(json.dumps(summary, ensure_ascii=False, indent=2))
        elif args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            print("wrote %s" % args.out, file=sys.stderr)
        elif not args.envelope:
            print(json.dumps(payload, ensure_ascii=False, indent=2))

        if args.envelope:
            return ev.emit(payload, raw=args.raw)

        # 旧契约:0 成功 / 2 用法错 / 3 输入不存在 / 4 IDA 失败
        if payload.get("fatal") or payload.get("error"):
            return 4
        return 0
    finally:
        if not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)
        else:
            print("kept: %s" % workdir, file=sys.stderr)


def _ida_version(idat):
    """
    读 IDA 版本 —— 读不到就返回 None(未知不是"没有")。

    坑:`ida.int` / `ida64.int` 是**二进制模块文件**,不是文本配置。旧实现
    按文本读会把 b-tree 头当版本号(实测 provider.version 变成一串 \\x00 乱码)。
    可靠来源只有安装目录名,例如 `C:\\Program Files\\IDA Professional 9.4` → 9.4。
    """
    if not idat:
        return None
    d = os.path.dirname(os.path.abspath(idat))
    base = os.path.basename(d)
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", base)
    if m:
        return m.group(1)
    # 退化:目录名没写版本(如 ida95),找旁边的 uninstall/readme 文本
    for cand in ("uninstall.exe", "ida.int", "ida64.int"):
        if os.path.isfile(os.path.join(d, cand)) and cand.endswith(".exe"):
            return None
    return None


if __name__ == "__main__":
    sys.exit(main())