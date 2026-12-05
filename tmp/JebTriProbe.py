# -*- coding: utf-8 -*-
"""一次性把 prepare() 需要的三件套找齐：
   IUnitProcessor / IPropertyDefinitionManager / IUnitCreator
候选来源：eng(uP) / proj(IRuntimeProject) / artifact(BY) / unit 自身 / input。
找到后重试 arm64 identifier.prepare()，并检查 dec 是否装配完整。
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


GETTERS = ("getUnitProcessor", "getProcessor", "getPropertyManager",
           "getPropertyDefinitionManager", "getUnitCreator", "getCreator",
           "getParent", "getEngineContext", "getEnginesContext")


def _sweep(tag, obj, out):
    if obj is None:
        return
    r = {}
    for g in GETTERS:
        f = getattr(obj, g, None)
        if f is None:
            continue
        try:
            v = f()
            r[g] = _cname(v) if v is not None else None
        except:
            r[g] = "FAIL:%s" % _last()[:90]
    if r:
        out[tag] = r


class JebTriProbe(IScript):
    def run(self, ctx):
        out = {"ok": False, "steps": []}
        try:
            eng = ctx.getEnginesContext()
            binary = System.getenv("JEB_BINARY")
            proj = eng.loadProject(binary)
            proj.processArtifact(File(binary))
            art = proj.getLiveArtifact(0)

            out["cls"] = {"eng": _cname(eng), "proj": _cname(proj),
                          "art": _cname(art), "ctx": _cname(ctx)}
            _sweep("eng", eng, out)
            _sweep("proj", proj, out)
            _sweep("art", art, out)
            _sweep("ctx", ctx, out)
            _sweep("unitproc_via_proj_attr", getattr(proj, "getUnits", None), out)

            # 找 native unit
            units = art.getUnits()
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
            out["native_unit"] = _cname(native) if native is not None else None
            if native is not None:
                _sweep("native", native, out)
                _sweep("native_creator", native.getParent(), out)

            # 收集候选
            def pick(obj, names):
                for n in names:
                    f = getattr(obj, n, None)
                    if f is None:
                        continue
                    try:
                        v = f()
                        if v is not None:
                            return v, n
                    except:
                        pass
                return None, None

            proc, pn = pick(proj, ("getUnitProcessor", "getProcessor"))
            if proc is None:
                proc, pn = pick(eng, ("getUnitProcessor", "getProcessor"))
            pm, pmn = pick(proj, ("getPropertyManager",))
            if pm is None:
                pm, pmn = pick(eng, ("getPropertyManager",))
            creator, cn = pick(art, ("getUnitCreator", "getCreator"))
            if creator is None and native is not None:
                creator, cn = pick(native, ("getUnitCreator", "getCreator"))
            out["picked"] = {"processor": _cname(proc) if proc is not None else None,
                            "processor_via": pn,
                            "prop_mgr": _cname(pm) if pm is not None else None,
                            "prop_mgr_via": pmn,
                            "creator": _cname(creator) if creator is not None else None,
                            "creator_via": cn}
            out["steps"].append("swept")

            # 拿 arm64 identifier
            from com.pnfsoftware.jeb.core.util import DecompilerHelper
            ids = DecompilerHelper.getAvailableDecompilers(eng)
            arm = None
            for i in range(int(ids.size())):
                ident = ids.get(i)
                try:
                    pl = ident.pC()
                except:
                    continue
                if pl is not None and "Arm64" in _cname(pl):
                    arm = ident
                    break
            if arm is None:
                out["fatal"] = "no arm64 ident"
                raise SystemExit
            out["steps"].append("got-arm64-ident")

            # prepare 需要 propertyManager 而不是 processor？
            # 报错 "IUnitProcessor.getPropertyManager() because <parameter2> is null"
            # => 参数2 就是 processor，它自己提供 propertyManager
            from com.pnfsoftware.jeb.core.input import FileInput
            inp = FileInput(File(binary))
            cands = []
            if proc is not None:
                cands.append(("proc", proc))
            if pm is not None:
                cands.append(("pm", pm))
            for cname_, cobj in cands:
                for ctag, cval in (("same", cobj),):
                    try:
                        u2 = arm.prepare(binary, inp, cval, creator, {})
                        rec = {"unit": _cname(u2) if u2 is not None else None}
                        if u2 is not None:
                            try:
                                rec["fmt"] = str(u2.getFormatType())
                            except:
                                pass
                            try:
                                rec["processed"] = bool(u2.isProcessed())
                            except:
                                pass
                            try:
                                d2 = u2.getDecompiler()
                                rec["dec"] = _cname(d2) if d2 is not None else None
                                if d2 is not None:
                                    for nm in ("getHighLevelContext",
                                               "getIntermediateContext",
                                               "getTypeManager"):
                                        try:
                                            v = getattr(d2, nm)()
                                            rec[nm] = _cname(v) if v is not None else None
                                        except:
                                            rec[nm] = "FAIL"
                            except:
                                rec["dec"] = "FAIL:%s" % _last()[:120]
                        out["prepare_" + cname_] = rec
                    except:
                        out["prepare_" + cname_] = "FAIL:%s" % _last()[:220]
            out["steps"].append("prepare-tried")
            out["ok"] = True
        except SystemExit:
            pass
        except:
            out["fatal"] = str(traceback.format_exc())[-2000:]
        p = System.getenv("JEB_OUT")
        if p:
            fh = open(p, "w")
            try:
                fh.write(json.dumps(out, ensure_ascii=False, indent=1))
            finally:
                fh.close()
