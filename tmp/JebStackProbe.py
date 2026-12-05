# -*- coding: utf-8 -*-
"""EEmulator 栈基址/返回地址调参：找到能让 run() 通过的组合。

已装配路径（务必照抄）：
  dcmp = arm64_ident.prepare(binary, FileInput(f), proj.getProcessor(), native_unit, {})
  gctx = dcmp.getIntermediateContext()
  emu  = EEmulator.createStandard(gctx)
报错 Cannot read IR-state memory at 0xFFFFFFFFFFFFFEC8 = -0x138 => SP 未设。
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


def _setup(eng, binary):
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
    from com.pnfsoftware.jeb.core.input import FileInput
    dcmp = arm.prepare(binary, FileInput(File(binary)), proj.getProcessor(),
                       native, {})
    return native, dcmp


class JebStackProbe(IScript):
    def run(self, ctx):
        out = {"ok": False, "trials": []}
        try:
            eng = ctx.getEnginesContext()
            binary = System.getenv("JEB_BINARY")
            native, dcmp = _setup(eng, binary)
            out["native"] = _cname(native)
            out["dcmp"] = _cname(dcmp)
            gctx = dcmp.getIntermediateContext()
            tname = System.getenv("JEB_TARGET") or "sub_8BB6C"
            m = native.getMethod(tname)
            out["method"] = _cname(m) if m is not None else None
            from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator import EEmulator

            # 先看 decompile 有没有把 SP 推断出来
            try:
                dcmp.decompile(m)
            except:
                pass

            combos = [
                ("default", None, None, None),
                ("sp_7fff0000", 0x7FFF0000, None, None),
                ("sp_7fff0000_ra", 0x7FFF0000, 0x7FFF8000, None),
                ("sp_0x7E000000_ra", 0x7E000000, 0x7E008000, None),
                ("sp_7fff0000_max200", 0x7FFF0000, 0x7FFF8000, 2000),
                ("sp_0x40000000", 0x40000000, 0x40008000, None),
            ]
            for tag, sp, ra, mx in combos:
                rec = {"tag": tag}
                emu = None
                try:
                    emu = EEmulator.createStandard(gctx)
                    if sp is not None:
                        emu.setPreferredStackBase(sp)
                    if ra is not None:
                        emu.setReturnAddress(ra)
                    if mx is not None:
                        emu.setMaxIterationCount(mx)
                    emu.setRecordMemoryWrites(True)
                    emu.setResetUnknownRegisters(True)
                    emu.setTargetRoutine(m)
                    emu.setup()
                    rec["sp_addr"] = hex(emu.getSPAddress()) if hasattr(emu, "getSPAddress") else None
                    rec["pc_addr"] = hex(emu.getPCAddress()) if hasattr(emu, "getPCAddress") else None
                    try:
                        emu.run()
                        rec["run"] = "ok"
                    except:
                        rec["run"] = "FAIL:%s" % _last()[:200]
                    try:
                        rec["iters"] = int(emu.getIterationCount())
                    except:
                        pass
                    try:
                        rv = emu.getReturnValue()
                        rec["rv"] = _cname(rv) if rv is not None else None
                        try:
                            rec["rv_str"] = str(rv)
                        except:
                            pass
                    except:
                        pass
                    try:
                        mw = emu.getMemoryWrites()
                        rec["writes"] = int(mw.getCountOfRecords())
                        agg = mw.getAggregatedWrittenBytes()
                        if agg:
                            rec["agg_len"] = len(agg)
                            rec["agg_hex"] = agg.encode("hex")[:400]
                    except:
                        pass
                    for reg in ("X0", "X1", "X29", "SP", "X8"):
                        try:
                            rec["reg_" + reg] = _cname(emu.getRegisterValue(reg))
                        except:
                            pass
                except:
                    rec["create"] = "FAIL:%s" % _last()[:200]
                finally:
                    if emu is not None:
                        try:
                            emu.teardown()
                        except:
                            pass
                out["trials"].append(rec)
                if rec.get("run") == "ok" and rec.get("writes", 0) > 0:
                    break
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
