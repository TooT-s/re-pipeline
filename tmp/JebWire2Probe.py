# -*- coding: utf-8 -*-
"""手工装配 native decompiler 的 high-level context。

已确认：
  aab.getHighLevelContext() -> null（字段 Mn:abe 空）
  aab.UK() -> null（字段 pC:aaf 空）-> aaf.pC(item,ctx) NPE
  abe 构造只需 IWildcardTypeManager，而 gctx.getWildcardTypeManager() 可用

本探针：构造 abe -> 反射塞进 aab.Mn -> 看 element/operator/constant factory 是否就绪
-> 构造 aaf(dec) 塞进 aab.pC -> 再试 decompile。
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


def _setf(obj, name, val):
    try:
        f = obj.getClass().getDeclaredField(name)
        f.setAccessible(True)
        f.set(obj, val)
        return "ok"
    except:
        return "FAIL:%s" % _last()[:140]


def _getf(obj, name):
    try:
        f = obj.getClass().getDeclaredField(name)
        f.setAccessible(True)
        return f.get(obj)
    except:
        return "FAIL:%s" % _last()[:140]


class JebWire2Probe(IScript):
    def run(self, ctx):
        out = {"ok": False, "steps": []}
        try:
            eng = ctx.getEnginesContext()
            binary = System.getenv("JEB_BINARY")
            proj = eng.loadProject(binary)
            proj.processArtifact(File(binary))
            units = proj.getLiveArtifact(0).getUnits()
            native = None
            stack = [(units.get(i), 0) for i in range(units.size())]
            while stack:
                u, d = stack.pop(0)
                if d > 4:
                    continue
                try:
                    if isinstance(u, ICodeUnit) and u.getDecompiler() is not None:
                        native = u
                        break
                except:
                    pass
                try:
                    ch = u.getChildren()
                    if ch:
                        for i in range(ch.size()):
                            stack.append((ch.get(i), d + 1))
                except:
                    pass
            if native is None:
                out["fatal"] = "no native unit"
                raise SystemExit
            if not native.isProcessed():
                native.process()
            dec = native.getDecompiler()
            gctx = dec.getIntermediateContext()
            out["dec"] = _cname(dec)
            out["gctx"] = _cname(gctx)

            # 1) 构造 abe
            wtm = gctx.getWildcardTypeManager()
            out["wildcard_type_manager"] = _cname(wtm) if wtm is not None else None
            if wtm is None:
                out["fatal"] = "no wildcard type manager"
                raise SystemExit
            from com.pnfsoftware.jebglobal import abe
            hl = abe(wtm)
            out["hl_created"] = _cname(hl)
            for nm in ("getElementFactory", "getOperatorFactory",
                       "getConstantFactory", "getIdentifierManager",
                       "getNamingEngine"):
                try:
                    v = getattr(hl, nm)()
                    out[nm] = _cname(v) if v is not None else None
                except:
                    out[nm] = "FAIL:%s" % _last()[:150]
            out["hl_fields"] = {}
            for nm in ("pC", "ow", "Cj", "Z", "CZ", "yQ", "B", "UK", "Mn", "kE"):
                v = _getf(hl, nm)
                out["hl_fields"][nm] = (
                    _cname(v) if v is not None and not isinstance(v, basestring)
                    else v)
            out["steps"].append("abe-built")

            # 2) 塞进 aab.Mn
            out["set_Mn"] = _setf(dec, "Mn", hl)
            try:
                out["getHighLevelContext_after"] = _cname(dec.getHighLevelContext())
            except:
                out["getHighLevelContext_after"] = "FAIL:%s" % _last()[:150]
            out["steps"].append("Mn-injected")

            # 3) 构造 aaf(dec) 塞进 aab.pC
            from com.pnfsoftware.jebglobal import aaf
            tr = aaf(dec)
            out["aaf_created"] = _cname(tr)
            out["set_pC"] = _setf(dec, "pC", tr)
            try:
                out["UK_after"] = _cname(dec.UK())
                out["UK_ow"] = _cname(dec.UK().ow())
            except:
                out["UK_after"] = "FAIL:%s" % _last()[:150]
            out["steps"].append("pC-injected")

            # 4) aah (dynamic content manager) 塞进 tG
            try:
                from com.pnfsoftware.jebglobal import aah
                dc = aah(native, dec)
                out["set_tG"] = _setf(dec, "tG", dc)
                out["steps"].append("tG-injected")
            except:
                out["set_tG"] = "FAIL:%s" % _last()[:150]

            # 5) 再试 decompile
            m = native.getMethod("sub_8BB6C")
            out["method"] = _cname(m) if m is not None else None
            try:
                di = dec.decompile(m)
                out["decompile"] = _cname(di) if di is not None else "null"
            except:
                out["decompile"] = "FAIL:%s" % _last()[:200]
                try:
                    out["decompile_chain"] = _last()
                except:
                    pass
            out["steps"].append("decompile-tried")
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
