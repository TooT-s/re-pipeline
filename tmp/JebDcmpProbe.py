# -*- coding: utf-8 -*-
"""问 engine 到底有哪些 decompiler 可用，以及能否手动装载 Arm64DecompilerPlugin。"""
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


class JebDcmpProbe(IScript):
    def run(self, ctx):
        out = {"ok": False}
        try:
            eng = ctx.getEnginesContext()
            from com.pnfsoftware.jeb.core.util import DecompilerHelper
            for nm in ("getAvailableDecompilerNames",
                       "getAvailableDecompilers",
                       "isDexDecompilerAvailable"):
                f = getattr(DecompilerHelper, nm, None)
                if f is None:
                    out[nm] = "MISSING"
                    continue
                try:
                    v = f(eng)
                    if v is None:
                        out[nm] = None
                    elif isinstance(v, basestring):
                        out[nm] = v
                    else:
                        try:
                            out[nm] = [_cname(x) for x in v]
                        except:
                            out[nm] = str(v)
                except:
                    out[nm] = "FAIL:%s" % _last()[:200]

            # 手动构造 Arm64DecompilerPlugin 并注册
            try:
                from com.pnfsoftware.jeb.corei.parsers.arm import Arm64DecompilerPlugin
                pl = Arm64DecompilerPlugin()
                out["plugin_created"] = _cname(pl)
                try:
                    out["plugin_info"] = str(pl.getPluginInformation().getName())
                except:
                    out["plugin_info"] = "FAIL:%s" % _last()[:120]
                pm = eng.getPluginManager()
                # 尝试 plugin manager 上的注册入口
                for nm in ("registerPlugin", "addPlugin", "loadPlugin",
                           "installPlugin", "add", "register"):
                    f = getattr(pm, nm, None)
                    if f is None:
                        continue
                    try:
                        r = f(pl)
                        out.setdefault("reg_try", []).append(
                            {"m": nm, "ret": str(r)[:60]})
                    except:
                        out.setdefault("reg_try", []).append(
                            {"m": nm, "ret": "FAIL:%s" % _last()[:150]})
                # 注册后再问一次
                try:
                    out["names_after"] = list(
                        DecompilerHelper.getAvailableDecompilerNames(eng))
                except:
                    out["names_after"] = "FAIL:%s" % _last()[:200]
            except:
                out["arm64_plugin"] = "FAIL:%s" % _last()[:250]
            out["pm_class"] = _cname(eng.getPluginManager())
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
