# -*- coding: utf-8 -*-
"""idalib + ida_domain 全 API 抽取。输出到文件避免管道截断。"""
import json, os, sys, io, inspect

R = {}
BIN = r"C:\Users\20484\Documents\Default Project\bn_extract\plugins\windbg-installer.exe"
import idapro
idapro.enable_console_messages(False)
rc = idapro.open_database(BIN, True)
R["open_rc"] = rc
import ida_domain

def sig(o):
    try:
        return str(inspect.signature(o))[:200]
    except Exception:
        return "()"

# 1) 顶层模块函数
top = {}
for n in sorted(dir(ida_domain)):
    if n.startswith("_"): continue
    o = getattr(ida_domain, n)
    if inspect.ismodule(o):
        top[n] = "_module"
    elif inspect.isclass(o):
        top[n] = "_class"
    elif callable(o):
        top[n] = sig(o)
R["_top"] = top

# 2) 每个子模块的公开函数 + 类
SUB = ["base","bytes","comments","entries","flowchart","functions","heads",
       "imports","instructions","microcode","names","operands","pseudocode",
       "segments","strings","types","xrefs","database"]
subs = {}
for s in SUB:
    try:
        m = getattr(ida_domain, s)
    except Exception as e:
        subs[s] = {"_err": str(e)[:60]}; continue
    d = {}
    for n in sorted(dir(m)):
        if n.startswith("_"): continue
        o = getattr(m, n)
        if inspect.isclass(o):
            ms = {}
            for mn in sorted(dir(o)):
                if mn.startswith("_"): continue
                mo = getattr(o, mn)
                if callable(mo):
                    ms[mn] = sig(mo)
            d[n] = {"_class": True, "_methods": ms}
        elif callable(o):
            d[n] = {"_func": sig(o)}
    subs[s] = d
R["subs"] = subs

# 3) Database 实例真实方法
db = None
try:
    db = ida_domain.Database.open(BIN)
except Exception as e:
    R["db_open_err"] = str(e)[:150]
if db is not None:
    R["db_is_open"] = db.is_open()
    R["db_format"] = str(getattr(db, "format", None))
    R["db_sha256"] = str(getattr(db, "sha256", None))
    R["db_md5"] = str(getattr(db, "md5", None))
    R["db_filesize"] = getattr(db, "filesize", None)
    # functions 子对象
    try:
        fns = db.functions
        R["fn_get_all_n"] = len(list(fns.get_all())) if hasattr(fns, "get_all") else -1
        first = next(iter(fns.get_all()))
        R["fn_sample"] = [hex(first.start_ea) if hasattr(first,"start_ea") else str(first)[:60]]
    except Exception as e:
        R["fn_err"] = str(e)[:100]

idapro.close_database(False)
io.open(r"tmp\ida_domain_api.json","w",encoding="utf-8").write(
    json.dumps(R, indent=1, ensure_ascii=False))
print("WROTE tmp/ida_domain_api.json")
print("open_rc=", R.get("open_rc"), "db_is_open=", R.get("db_is_open"))
print("fn_get_all_n=", R.get("fn_get_all_n"))
print("subs:", {k: len(v) for k, v in list(subs.items())[:8]})
