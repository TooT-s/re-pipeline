# -*- coding: utf-8 -*-
"""诊断 2：遍历 native unit 的 API，找 what-owns-INativeContext。

关键事实：
  gctx.getConverter().getNativeContext() == null
  -> EEmulator.createStandard 的 getNativeMemory() 直接 NPE
所以必须找到 nativeContext 的持有者，并（如果可能）setNativeContext 回去。
"""
import json
import traceback
from java.lang import System
from java.io import File
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.units.code import ICodeUnit
from com.pnfsoftware.jeb.core.units.code.asm.decompiler import (
    INativeDecompilerContext)
from com.pnfsoftware.jeb.core.units.code.asm import INativeContext


def _cname(o):
    for a, b in (("getClass", "getName"), ("getClass", "getCanonicalName")):
        try:
            return str(getattr(getattr(o, a)(), b)())
        except Exception:
            pass
    try:
        return str(o.__class__.__name__)
    except Exception:
        pass
    return "<unknown>"


class JebCtxDiag(IScript):
    def run(self, ctx):
        out = {"ok": False}
        try:
            binary = System.getenv("JEB_BINARY")
            eng = ctx.getEnginesContext()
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
                        except Exception:
                            pass
                    kids = u.getChildren()
                    if kids is None:
                        return None
                    for j in range(int(kids.size())):
                        r = walk(kids.get(j), d + 1)
                        if r is not None:
                            return r
                except Exception:
                    pass
                return None

            native = None
            for i in range(int(units.size())):
                native = walk(units.get(i))
                if native is not None:
                    break
            if native is None:
                out["error"] = "no native unit"
                self._w(out)
                return
            if not native.isProcessed():
                native.process()
            out["native_unit"] = _cname(native)

            # 1) native unit 上所有 get / is 方法，找 INativeContext
            owners = []
            for n in dir(native):
                if not (n.startswith("get") or n.startswith("is")
                        or n.startswith("create")):
                    continue
                try:
                    fn = getattr(native, n)
                except Exception:
                    continue
                try:
                    v = fn()
                except:
                    continue
                if v is None:
                    continue
                try:
                    isnc = isinstance(v, INativeContext)
                except Exception:
                    isnc = False
                if isnc:
                    owners.append({"method": n, "class": _cname(v)})
                else:
                    # 记录可能是容器的
                    cn = _cname(v)
                    if "Native" in cn or "Context" in cn:
                        owners.append({"method": n, "class": cn,
                                       "is_native_context": False})
            out["native_context_owners"] = owners

            # 2) 深一层：从这些容器再取
            deep = []
            for o in owners:
                if o.get("is_native_context") is False:
                    try:
                        holder = getattr(native, o["method"])()
                    except Exception:
                        continue
                    for n2 in dir(holder):
                        if not n2.startswith("get"):
                            continue
                        try:
                            v2 = getattr(holder, n2)()
                        except:
                            continue
                        if v2 is None:
                            continue
                        try:
                            if isinstance(v2, INativeContext):
                                deep.append({"path": "%s().%s()"
                                             % (o["method"], n2),
                                             "class": _cname(v2)})
                        except Exception:
                            pass
            out["deep_owners"] = deep

            # 3) 直接把找到的 nativeContext set 回 converter
            dec = native.getDecompiler()
            gctx = dec.getIntermediateContext()
            conv = gctx.getConverter()
            out["converter"] = _cname(conv)
            try:
                out["converter_native_context"] = (
                    _cname(conv.getNativeContext())
                    if conv.getNativeContext() else None)
            except Exception as exc:
                out["converter_native_context"] = "FAIL:%s" % str(exc)[:100]

            cand = None
            for o in owners:
                if o.get("is_native_context") is not False:
                    cand = o
                    break
            if cand is not None:
                try:
                    nc = getattr(native, cand["method"])()
                    conv.setNativeContext(nc)
                    out["setNativeContext"] = "OK via %s" % cand["method"]
                    try:
                        out["converter_nc_after"] = _cname(conv.getNativeContext())
                    except Exception as exc:
                        out["converter_nc_after"] = "FAIL:%s" % str(exc)[:100]
                except:
                    out["setNativeContext"] = "FAIL:%s" % str(
                        traceback.format_exc().strip().splitlines()[-1])[:200]
            else:
                out["setNativeContext"] = "no INativeContext candidate found"

            out["ok"] = True
        except:
            out["fatal"] = str(traceback.format_exc())[-2500:]
        self._w(out)

    def _w(self, out):
        p = System.getenv("JEB_OUT")
        if not p:
            return
        fh = open(p, "w")
        try:
            fh.write(json.dumps(out, ensure_ascii=False, indent=1))
        finally:
            fh.close()
