# -*- coding: utf-8 -*-
"""验证 prepare() 返回的 aab 是否装配完整，并跑 EEmulator。

已确认的装配路径：
  DecompilerHelper.getAvailableDecompilers(eng)
  -> NativeDecompilerPseudoIdentifier (plugin = Arm64DecompilerPlugin)
  -> ident.prepare(binary, FileInput, proj.getProcessor(), native_code_unit, {})
  -> 返回 com.pnfsoftware.jebglobal.aab（fmt=dcmp_arm64），它自己就是 INativeDecompilerUnit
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


class JebWire4Probe(IScript):
    def run(self, ctx):
        out = {"ok": False, "steps": []}
        try:
            eng = ctx.getEnginesContext()
            binary = System.getenv("JEB_BINARY")
            proj = eng.loadProject(binary)
            proj.processArtifact(File(binary))
            art = proj.getLiveArtifact(0)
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
            if native is None:
                out["fatal"] = "no native"
                raise SystemExit
            if not native.isProcessed():
                native.process()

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
            proc = proj.getProcessor()
            from com.pnfsoftware.jeb.core.input import FileInput
            inp = FileInput(File(binary))
            dcmp = arm.prepare(binary, inp, proc, native, {})
            out["dcmp_unit"] = _cname(dcmp)
            out["dcmp_fmt"] = str(dcmp.getFormatType())
            out["steps"].append("prepared")

            # aab 自己就是 decompiler
            probe = {}
            for nm in ("getHighLevelContext", "getIntermediateContext",
                       "getTypeManager", "getConverter", "getNativeContext",
                       "getOptions", "getWildcardTypeManager",
                       "getObjectTracker", "getExtensionsManager"):
                f = getattr(dcmp, nm, None)
                if f is None:
                    probe[nm] = "MISSING"
                    continue
                try:
                    v = f()
                    probe[nm] = _cname(v) if v is not None else None
                except:
                    probe[nm] = "FAIL:%s" % _last()[:100]
            try:
                probe["UK"] = _cname(dcmp.UK())
            except:
                probe["UK"] = "FAIL:%s" % _last()[:100]
            out["fields"] = probe
            out["steps"].append("fields-probed")

            # 用这个 dcmp 反编译
            m = native.getMethod("sub_8BB6C")
            out["method"] = _cname(m) if m is not None else None
            try:
                di = dcmp.decompile(m)
                out["decompile"] = _cname(di) if di is not None else "null"
                if di is not None:
                    try:
                        out["decompiled_text"] = str(di.getText())[:600]
                    except:
                        try:
                            out["decompiled_text"] = str(di)[:600]
                        except:
                            pass
            except:
                out["decompile"] = "FAIL:%s" % _last()[:250]
            out["steps"].append("decompiled")

            # EEmulator
            gctx = dcmp.getIntermediateContext()
            out["gctx"] = _cname(gctx) if gctx is not None else None
            if gctx is not None:
                try:
                    from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator import EEmulator
                    emu = EEmulator.createStandard(gctx)
                    out["emu"] = _cname(emu)
                    emu.setRecordMemoryWrites(True)
                    emu.setTargetRoutine(m)
                    emu.setup()
                    out["steps"].append("emu-setup")
                    try:
                        emu.run()
                        out["run"] = "ok"
                    except:
                        out["run"] = "FAIL:%s" % _last()[:250]
                    out["steps"].append("emu-run")
                    try:
                        out["iters"] = int(emu.getIterationCount())
                    except:
                        pass
                    try:
                        rv = emu.getReturnValue()
                        out["return_value"] = _cname(rv) if rv is not None else None
                    except:
                        pass
                    try:
                        mw = emu.getMemoryWrites()
                        out["writes_count"] = int(mw.getCountOfRecords())
                        out["writes_complete"] = bool(mw.isComplete())
                        agg = mw.getAggregatedWrittenBytes()
                        if agg:
                            out["writes_len"] = len(agg)
                            out["writes_hex"] = agg.encode("hex")[:600]
                        recs = []
                        for k in range(min(int(mw.getCountOfRecords()), 30)):
                            rr = mw.getRecord(k)
                            d = rr.getData()
                            recs.append({"addr": hex(rr.getAddress()),
                                         "len": len(d),
                                         "hex": d.encode("hex")[:120]})
                        out["records"] = recs
                    except:
                        out["writes"] = "FAIL:%s" % _last()[:200]
                    try:
                        emu.teardown()
                    except:
                        pass
                except:
                    out["emu"] = "FAIL:%s" % _last()[:250]
            out["ok"] = True
        except SystemExit:
            pass
        except:
            out["fatal"] = str(traceback.format_exc())[-2500:]
        p = System.getenv("JEB_OUT")
        if p:
            fh = open(p, "w")
            try:
                fh.write(json.dumps(out, ensure_ascii=False, indent=1))
            finally:
                fh.close()
