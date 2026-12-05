# -*- coding: utf-8 -*-
"""用 DecompilerHelper.getDecompiler() 这个官方入口取 decompiler，
检验它拿到的对象 high-level context 是否非 null（unit.getDecompiler() 拿到的是 null）。"""
import json
import traceback
from java.lang import System
from java.io import File
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.units.code import ICodeUnit
from com.pnfsoftware.jeb.core.units.code.asm.decompiler import INativeDecompilerContext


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


def _probe(tag, dec, out):
    r = {"tag": tag, "obj": _cname(dec) if dec is not None else None}
    if dec is None:
        out[tag] = r
        return r
    for nm in ("getHighLevelContext", "getIntermediateContext", "getConverter",
               "getTypeManager", "getNativeContext", "getDecompiledItems"):
        f = getattr(dec, nm, None)
        if f is None:
            r[nm] = "MISSING"
            continue
        try:
            v = f()
            r[nm] = _cname(v) if v is not None else None
        except:
            r[nm] = "FAIL:%s" % _last()[:120]
    # high level context 详情
    try:
        hl = dec.getHighLevelContext()
        if hl is not None:
            r["hl_methodfactory"] = (
                _cname(hl.getMethodFactory())
                if getattr(hl, "getMethodFactory", None) else "MISSING")
    except:
        pass
    out[tag] = r
    return r


class JebHlProbe(IScript):
    def run(self, ctx):
        out = {"ok": False}
        try:
            eng = ctx.getEnginesContext()
            binary = System.getenv("JEB_BINARY")
            proj = eng.loadProject(binary)
            proj.processArtifact(File(binary))
            art = proj.getLiveArtifact(0)
            units = art.getUnits()

            native = None
            stack = [(u, 0) for u in [units.get(i) for i in range(units.size())]]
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
            if native is None:
                out["fatal"] = "no native code unit"
                raise SystemExit

            if not native.isProcessed():
                native.process()
            out["is_processed"] = bool(native.isProcessed())

            from com.pnfsoftware.jeb.core.util import DecompilerHelper

            # A) 原路（unit.getDecompiler）
            try:
                dA = native.getDecompiler()
                _probe("A_unit_getDecompiler", dA, out)
            except:
                out["A_unit_getDecompiler"] = "FAIL:%s" % _last()[:200]

            # B) 官方 helper
            for tag, fn in (("B_helper", lambda: DecompilerHelper.getDecompiler(native)),
                            ("C_helper_force", lambda: DecompilerHelper.getDecompiler(native, True)),
                            ("D_helper_related", lambda: DecompilerHelper.getRelatedDecompiler(native))):
                try:
                    d = fn()
                    _probe(tag, d, out)
                except:
                    out[tag] = "FAIL:%s" % _last()[:250]

            # E) hasDecompilerFor / related code unit
            try:
                out["E_hasDecompilerFor"] = bool(DecompilerHelper.hasDecompilerFor(native))
            except:
                out["E_hasDecompilerFor"] = "FAIL:%s" % _last()[:150]
            try:
                rc = DecompilerHelper.getRelatedCodeUnit(native)
                out["F_related_code_unit"] = _cname(rc) if rc is not None else None
                if rc is not None:
                    out["F_is_same"] = bool(rc is native)
                    drc = rc.getDecompiler()
                    _probe("F_related_dec", drc, out)
                    out["F_related_processed"] = bool(rc.isProcessed()) if hasattr(rc, "isProcessed") else None
            except:
                out["F_related_code_unit"] = "FAIL:%s" % _last()[:200]

            out["ok"] = True
        except:
            out["fatal"] = str(traceback.format_exc())[-3000:]
        p = System.getenv("JEB_OUT")
        if p:
            fh = open(p, "w")
            try:
                fh.write(json.dumps(out, ensure_ascii=False, indent=1))
            finally:
                fh.close()
