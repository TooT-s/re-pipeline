# -*- coding: utf-8 -*-
"""诊断：EEmulator.createStandard 需要什么前置状态。

已知报错：
  java.lang.NullPointerException: Cannot invoke
  "INativeContext.getMemory()" because the return value of
  "AbstractConverter.getNativeContext()" is null
  at com.pnfsoftware.jebglobal.ahl.getNativeMemory(SourceFile:245)
  at EEmulator.createStandard(SourceFile:274)

假设：converter 要等一次真正的反编译才 attach nativeContext。
本脚本按顺序试 4 条前置动作，每步后重试 createStandard。
"""
import json
import traceback
from java.lang import System
from java.io import File
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.units.code import ICodeUnit
from com.pnfsoftware.jeb.core.units.code.asm.decompiler import (
    INativeDecompilerContext)
from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator import EEmulator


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


class JebEmuDiag(IScript):
    def run(self, ctx):
        out = {"ok": False, "trials": []}
        try:
            binary = System.getenv("JEB_BINARY")
            target = System.getenv("JEB_TARGET")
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
            out["native_unit"] = _cname(native)
            if not native.isProcessed():
                native.process()
            out["is_processed"] = bool(native.isProcessed())

            dec = native.getDecompiler()
            out["decompiler"] = _cname(dec)
            out["is_native_dec_ctx"] = bool(isinstance(dec, INativeDecompilerContext))

            gctx = dec.getIntermediateContext()
            out["global_context"] = _cname(gctx)

            # converter 状态
            try:
                conv = gctx.getConverter()
                out["converter"] = _cname(conv)
                try:
                    nc = conv.getNativeContext()
                    out["converter_native_context"] = _cname(nc) if nc else None
                except Exception as exc:
                    out["converter_native_context"] = "FAIL:%s" % str(exc)[:120]
            except Exception as exc:
                out["converter"] = "FAIL:%s" % str(exc)[:140]

            # 找目标方法
            coll = native.getMethods()
            m = None
            for i in range(int(coll.size())):
                it = coll.get(i)
                if str(it.getName()) == str(target):
                    m = it
                    break
            out["method"] = str(m.getName()) if m else None

            def try_create(label):
                rec = {"step": label}
                try:
                    emu = EEmulator.createStandard(gctx)
                    rec["create"] = "OK:%s" % _cname(emu)
                except:
                    rec["create"] = "FAIL:%s" % str(traceback.format_exc()
                                                   .strip().splitlines()[-1])[:200]
                    out["trials"].append(rec)
                    return None
                out["trials"].append(rec)
                return emu

            # T0: 直接创建
            emu = try_create("T0-direct")
            if emu is not None:
                out["ok"] = True
                self._w(out)
                return

            # T1: 先 decompile 目标方法
            if m is not None:
                try:
                    d = dec.decompile(m)
                    out["decompile"] = "OK:%s" % (_cname(d) if d else None)
                except:
                    out["decompile"] = "FAIL:%s" % str(
                        traceback.format_exc().strip().splitlines()[-1])[:220]
                emu = try_create("T1-after-decompile")
                if emu is not None:
                    out["ok"] = True
                    self._w(out)
                    return

            # T2: 再取一次 gctx（decompile 后可能是新的）
            try:
                gctx2 = dec.getIntermediateContext()
                out["global_context_2"] = _cname(gctx2)
                try:
                    nc2 = gctx2.getConverter().getNativeContext()
                    out["nc_after_decompile"] = _cname(nc2) if nc2 else None
                except Exception as exc:
                    out["nc_after_decompile"] = "FAIL:%s" % str(exc)[:120]
            except Exception as exc:
                out["global_context_2"] = "FAIL:%s" % str(exc)[:120]

            # T3: createStandard 带第二个参数（int）
            try:
                emu = EEmulator.createStandard(gctx, 0)
                out["trials"].append({"step": "T3-int-arg",
                                      "create": "OK:%s" % _cname(emu)})
                out["ok"] = True
                self._w(out)
                return
            except:
                out["trials"].append({"step": "T3-int-arg",
                                      "create": "FAIL:%s" % str(
                                          traceback.format_exc().strip()
                                          .splitlines()[-1])[:220]})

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
