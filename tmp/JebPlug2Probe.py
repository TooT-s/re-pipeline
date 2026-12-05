# -*- coding: utf-8 -*-
"""用 getPlugins(IPlugin, boolean) 的第二个参数探未激活插件。"""
import json
import traceback
from java.lang import System
from java.io import File
from com.pnfsoftware.jeb.client.api import IScript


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


class JebPlug2Probe(IScript):
    def run(self, ctx):
        out = {"ok": False}
        try:
            eng = ctx.getEnginesContext()
            pm = eng.getPluginManager()
            from com.pnfsoftware.jeb.core import IPlugin
            for flag in (True, False):
                try:
                    lst = pm.getPlugins(IPlugin, flag)
                    names = []
                    for i in range(int(lst.size())):
                        try:
                            names.append(_cname(lst.get(i)))
                        except:
                            pass
                    out["getPlugins_%s" % flag] = names
                except:
                    out["getPlugins_%s" % flag] = "FAIL:%s" % _last()[:160]
            # entries with flag
            for flag in (True, False):
                try:
                    lst = pm.getPluginEntries(IPlugin, flag)
                    recs = []
                    for i in range(int(lst.size())):
                        try:
                            e = lst.get(i)
                            r = {}
                            for nm in ("getFormatType", "getPluginName",
                                       "getName"):
                                try:
                                    f = getattr(e, nm, None)
                                    if f is not None:
                                        r[nm] = str(f())
                                except:
                                    pass
                            recs.append(r)
                        except:
                            pass
                    out["entries_%s" % flag] = recs
                except:
                    out["entries_%s" % flag] = "FAIL:%s" % _last()[:160]
            # engines plugins
            try:
                eps = eng.getEnginesPlugins()
                out["engines_plugins"] = [
                    _cname(eps.get(i)) for i in range(int(eps.size()))]
            except:
                out["engines_plugins"] = "FAIL:%s" % _last()[:160]
            # 直接问 engine 有哪些 format 可以 decode
            try:
                out["code_plugins"] = []
                from com.pnfsoftware.jeb.core.units.code import ICodeUnitPlugin
                lst = pm.getPlugins(ICodeUnitPlugin, True)
                for i in range(min(int(lst.size()), 80)):
                    try:
                        out["code_plugins"].append(_cname(lst.get(i)))
                    except:
                        pass
            except:
                out["code_plugins"] = "FAIL:%s" % _last()[:160]
            out["ok"] = True
        except:
            out["fatal"] = str(traceback.format_exc())[-2000:]
        p = System.getenv("JEB_OUT")
        if p:
            fh = open(p, "w")
            try:
                fh.write(json.dumps(out, ensure_ascii=False, indent=1))
            finally:
                fh.close()
