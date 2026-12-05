# -*- coding: utf-8 -*-
"""从 plugin manager 的 plugin entries 里找 dcmp_arm64，并激活它。

已确认（2026-12-05）：
  getPlugins(IPlugin)           -> 10 个（全非 decompiler plugin）
  getPlugins(INativeDecompilerPlugin) -> 0 个
  aab 的 primary extension (Kh=FZ) 已注册，但 pC/ow/Mn/... 全 null
  Arm64DecompilerPlugin 的 formatType = "dcmp_arm64"

所以走 getPluginEntries(IPlugin) 拿全部 entry（含未激活的），
按 formatType 匹配后调 entry 的激活/实例化方法。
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


class JebEntryProbe(IScript):
    def run(self, ctx):
        out = {"ok": False}
        try:
            eng = ctx.getEnginesContext()
            pm = eng.getPluginManager()
            from com.pnfsoftware.jeb.core import IPlugin
            entries = pm.getPluginEntries(IPlugin)
            n = int(entries.size()) if entries is not None else 0
            out["entry_count"] = n
            rows = []
            hit = None
            for i in range(min(n, 300)):
                try:
                    e = entries.get(i)
                    rec = {"i": i}
                    for nm in ("getFormatType", "getName", "getPluginName",
                               "getPluginInformation", "getPriority"):
                        try:
                            f = getattr(e, nm, None)
                            if f is not None:
                                rec[nm] = str(f())
                        except:
                            pass
                    for nm in ("getPlugin", "getInstance", "getObject",
                               "getPluginClass", "isLoaded", "isActivated"):
                        try:
                            f = getattr(e, nm, None)
                            if f is not None:
                                v = f()
                                rec[nm] = _cname(v) if v is not None else None
                        except:
                            pass
                    rows.append(rec)
                    ft = rec.get("getFormatType", "")
                    if "arm64" in ft or "dcmp_arm" in ft:
                        hit = (e, rec)
                except:
                    rows.append({"i": i, "err": _last()[:100]})
            out["entries"] = rows
            out["arm64_entry"] = hit[1] if hit else None
            if hit is not None:
                e = hit[0]
                # 列出 entry 上所有方法
                try:
                    out["entry_methods"] = sorted(
                        [m for m in dir(e) if not m.startswith("_")])[:120]
                except:
                    pass
                # 逐个尝试能「激活」的方法
                for nm in ("load", "activate", "instantiate", "create",
                           "getPlugin", "getInstance"):
                    try:
                        f = getattr(e, nm, None)
                        if f is None:
                            continue
                        v = f()
                        out.setdefault("activate_tries", []).append(
                            {"m": nm, "ret": _cname(v) if v is not None else None})
                    except:
                        out.setdefault("activate_tries", []).append(
                            {"m": nm, "ret": "FAIL:%s" % _last()[:140]})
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
