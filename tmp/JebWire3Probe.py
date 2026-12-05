# -*- coding: utf-8 -*-
"""creator 传 native code unit 本身，试装配；成功则立刻跑 EEmulator。"""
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


def _dec_fields(dec, out, tag):
    r = {}
    for nm in ("getHighLevelContext", "getIntermediateContext", "getTypeManager",
               "getConverter"):
        try:
            v = getattr(dec, nm)()
            r[nm] = _cname(v) if v is not None else None
        except:
            r[nm] = "FAIL"
    try:
        r["UK"] = _cname(dec.UK())
    except:
        r["UK"] = "FAIL:%s" % _last()[:80]
    out[tag] = r


class JebWire3Probe(IScript):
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
            elf = None
            stack = [(units.get(i), 0) for i in range(units.size())]
            allu = []
            while stack:
                u, d = stack.pop(0)
                if d > 4:
                    continue
                allu.append((u, d))
                try:
                    if isinstance(u, ICodeUnit) and u.getDecompiler() is not None:
                        native = u
                except:
                    pass
                try:
                    ch = u.getChildren()
                    if ch:
                        for i in range(ch.size()):
                            stack.append((ch.get(i), d + 1))
                except:
                    pass
            for u, d in allu:
                if u is not native:
                    elf = u
                    break
            out["native"] = _cname(native) if native is not None else None
            out["other_unit"] = _cname(elf) if elf is not None else None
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
            out["steps"].append("ready")

            cands = [("creator_native", native), ("creator_elf", elf),
                     ("creator_art", art), ("creator_proj", proj)]
            best = None
            for tag, cr in cands:
                if cr is None:
                    out[tag] = "skip"
                    continue
                try:
                    u2 = arm.prepare(binary, inp, proc, cr, {})
                except:
                    out[tag] = "FAIL:%s" % _last()[:200]
                    continue
                rec = {"unit": _cname(u2) if u2 is not None else None}
                if u2 is not None:
                    try:
                        rec["fmt"] = str(u2.getFormatType())
                    except:
                        pass
                    try:
                        rec["is_same_as_native"] = bool(u2 is native)
                    except:
                        pass
                    try:
                        d2 = u2.getDecompiler()
                        rec["dec"] = _cname(d2) if d2 is not None else None
                        if d2 is not None:
                            _dec_fields(d2, rec, "fields")
                            if rec.get("fields", {}).get("getHighLevelContext"):
                                best = (u2, d2)
                    except:
                        rec["dec"] = "FAIL:%s" % _last()[:150]
                if u2 is native:
                    rec["native_reused"] = True
                    try:
                        d3 = native.getDecompiler()
                        _dec_fields(d3, rec, "native_fields")
                        if rec.get("native_fields", {}).get("getHighLevelContext"):
                            best = (native, d3)
                    except:
                        pass
                out[tag] = rec
                if best is not None:
                    break
            out["steps"].append("prepare-done")
            out["best"] = _cname(best[1]) if best else None

            # 若装配成功，立刻跑 EEmulator
            if best is not None:
                unit, dec = best
                gctx = dec.getIntermediateContext()
                m = unit.getMethod("sub_8BB6C")
                out["method"] = _cname(m) if m is not None else None
                try:
                    di = dec.decompile(m)
                    out["decompile"] = _cname(di) if di is not None else "null"
                except:
                    out["decompile"] = "FAIL:%s" % _last()[:200]
                try:
                    from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator import EEmulator
                    emu = EEmulator.createStandard(gctx)
                    out["emu"] = _cname(emu)
                    emu.setRecordMemoryWrites(True)
                    emu.setTargetRoutine(m)
                    emu.setup()
                    try:
                        emu.run()
                        out["run"] = "ok"
                    except:
                        out["run"] = "FAIL:%s" % _last()[:200]
                    try:
                        out["iters"] = int(emu.getIterationCount())
                    except:
                        pass
                    try:
                        mw = emu.getMemoryWrites()
                        out["writes_count"] = int(mw.getCountOfRecords())
                        agg = mw.getAggregatedWrittenBytes()
                        out["writes_hex"] = agg.encode("hex")[:400] if agg else ""
                    except:
                        out["writes"] = "FAIL:%s" % _last()[:150]
                    try:
                        emu.teardown()
                    except:
                        pass
                except:
                    out["emu"] = "FAIL:%s" % _last()[:200]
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
