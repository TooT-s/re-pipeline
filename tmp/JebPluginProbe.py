# -*- coding: utf-8 -*-
"""探针：找到 architecture plugin，手工把 decompiler plugin 装进 aab。

已知事实（2026-12-05）：
  aab.UK() 恒 null  -> aaf primary extension 缺失
  aab.decompile() -> NPE "return value of aab.UK() is null"
  aab.pC(INativeDecompilerPlugin) 是 public setter
  INativeDecompilerPlugin 有 getPrimaryExtension(INativeDecompilerUnit)

策略：从 ctx.getEnginesContext().getPluginManager() 里取出全部 plugin，
按类型筛 INativeDecompilerPlugin / 具体类名里带 arm / dex 的，
逐个尝试 aab.pC(plugin)，看 UK() 或 decompile 是否从此可用。
"""
import json
import traceback
from java.lang import System
from java.io import File
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.units.code import ICodeUnit


def _cname(o):
    for a, b in (("getClass", "getName"), ("getClass", "getCanonicalName")):
        try:
            return str(getattr(getattr(o, a)(), b)())
        except:
            pass
    try:
        return str(o.__class__.__name__)
    except:
        return "<unknown>"


def _last():
    try:
        ls = traceback.format_exc().strip().splitlines()
        return ls[-1] if ls else "?"
    except:
        return "?"


def _uk(dec):
    try:
        v = dec.UK()
        return _cname(v) if v is not None else None
    except:
        return "MISSING:%s" % _last()[:100]


class JebPluginProbe(IScript):
    def run(self, ctx):
        out = {"ok": False, "steps": []}
        try:
            binary = System.getenv("JEB_BINARY")
            eng = ctx.getEnginesContext()
            out["ctx_class"] = _cname(ctx)
            out["eng_class"] = _cname(eng)

            # 1) plugin manager 在哪
            pm = None
            for nm in ("getPluginManager", "getPlugins", "getManager"):
                try:
                    f = getattr(ctx, nm, None)
                    if f is None:
                        continue
                    v = f()
                    if v is not None:
                        out["pm_via"] = "ctx.%s() -> %s" % (nm, _cname(v))
                        pm = v
                        break
                except:
                    continue
            if pm is None:
                for nm in ("getPluginManager",):
                    try:
                        f = getattr(eng, nm, None)
                        if f is None:
                            continue
                        v = f()
                        if v is not None:
                            out["pm_via"] = "eng.%s() -> %s" % (nm, _cname(v))
                            pm = v
                            break
                    except:
                        continue
            if pm is None:
                out["pm_via"] = "NOT FOUND"
            else:
                # 列全部 plugin 类名
                try:
                    allp = None
                    for cls_name in (
                            "com.pnfsoftware.jeb.core.IPlugin",):
                        pass
                    from com.pnfsoftware.jeb.core import IPlugin
                    allp = pm.getPlugins(IPlugin)
                    names = []
                    for i in range(int(allp.size())):
                        try:
                            names.append(_cname(allp.get(i)))
                        except:
                            pass
                    out["plugin_count"] = len(names)
                    out["plugins"] = names[:200]
                except:
                    out["plugins"] = "FAIL:%s" % _last()[:200]

                # 找 INativeDecompilerPlugin
                try:
                    from com.pnfsoftware.jeb.core.units.code.asm import (
                        INativeDecompilerPlugin)
                    dps = pm.getPlugins(INativeDecompilerPlugin)
                    lst = []
                    for i in range(int(dps.size())):
                        try:
                            lst.append(_cname(dps.get(i)))
                        except:
                            pass
                    out["native_decompiler_plugins"] = lst
                except:
                    out["native_decompiler_plugins"] = "FAIL:%s" % _last()[:200]

            # 2) 打开 unit
            proj = eng.loadProject(binary)
            proj.processArtifact(File(binary))
            units = proj.getLiveArtifact(0).getUnits()

            def walk(u, d=0):
                if d > 4:
                    return None
                try:
                    if isinstance(u, ICodeUnit):
                        try:
                            if u.getDecompiler() is not None:
                                return u
                        except:
                            pass
                    kids = u.getChildren()
                    if kids is None:
                        return None
                    for j in range(int(kids.size())):
                        r = walk(kids.get(j), d + 1)
                        if r is not None:
                            return r
                except:
                    pass
                return None

            native = None
            for i in range(int(units.size())):
                native = walk(units.get(i))
                if native is not None:
                    break
            out["native_unit"] = _cname(native)
            try:
                if not native.isProcessed():
                    native.process()
            except:
                pass
            dec = native.getDecompiler()
            out["dec"] = _cname(dec)
            out["UK_before"] = _uk(dec)

            # 3) 逐个尝试注入
            trials = []
            try:
                from com.pnfsoftware.jeb.core.units.code.asm import (
                    INativeDecompilerPlugin)
                dps = pm.getPlugins(INativeDecompilerPlugin)
                n = int(dps.size()) if dps is not None else 0
                out["trial_count"] = n
                for i in range(min(n, 12)):
                    p = dps.get(i)
                    rec = {"plugin": _cname(p)}
                    try:
                        rec["format"] = str(p.getFormatType())
                    except:
                        pass
                    try:
                        dec.pC(p)
                        rec["pC"] = "ok"
                    except:
                        rec["pC"] = "FAIL:%s" % _last()[:140]
                    rec["UK"] = _uk(dec)
                    # 立刻检验：primary extension 是否有了
                    try:
                        ext = p.getPrimaryExtension(dec)
                        rec["primary_ext"] = (_cname(ext)
                                              if ext is not None else None)
                    except:
                        rec["primary_ext"] = "FAIL:%s" % _last()[:140]
                    # 再试 decompile
                    try:
                        m = None
                        coll = native.getMethods()
                        for k in range(int(coll.size())):
                            it = coll.get(k)
                            try:
                                if str(it.getName()) == "sub_8BB6C":
                                    m = it
                                    break
                            except:
                                continue
                        if m is not None:
                            di = dec.decompile(m)
                            rec["decompile"] = ("ok:%s" % _cname(di)
                                                if di is not None else "null")
                        else:
                            rec["decompile"] = "no-method"
                    except:
                        rec["decompile"] = "FAIL:%s" % _last()[:200]
                    trials.append(rec)
                    if rec.get("UK") or str(rec.get("decompile", "")).startswith("ok"):
                        out["winner"] = rec["plugin"]
                        break
            except:
                out["inject_fail"] = "FAIL:%s" % _last()[:300]
            out["trials"] = trials
            out["UK_after"] = _uk(dec)
            out["ok"] = True
        except:
            out["fatal"] = str(traceback.format_exc())[-2500:]
        p = System.getenv("JEB_OUT")
        if p:
            fh = open(p, "w")
            try:
                fh.write(json.dumps(out, ensure_ascii=False, indent=1))
            finally:
                fh.close()
