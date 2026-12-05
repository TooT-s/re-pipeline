# -*- coding: utf-8 -*-
"""带 prototype 的模拟：先 decompile 装 prototype，再跑，抓异常全栈。
同时探明：ICodeUnit 取单条指令的正确方法、INativeRoutineContext 用法。"""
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


def _chain(ev):
    out = []
    cur = ev
    d = 0
    while cur is not None and d < 10:
        rec = {"cls": _cname(cur)}
        try:
            rec["msg"] = str(cur.getMessage())
        except:
            rec["msg"] = None
        try:
            st = cur.getStackTrace()
            rec["frames"] = [str(st[k]) for k in range(min(len(st), 8))]
        except:
            pass
        out.append(rec)
        try:
            cur = cur.getCause()
        except:
            cur = None
        if cur is ev:
            break
        d += 1
    return out


class JebRun2Probe(IScript):
    def run(self, ctx):
        out = {"ok": False}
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
            dcmp = arm.prepare(binary, FileInput(File(binary)),
                              proj.getProcessor(), native, {})
            gctx = dcmp.getIntermediateContext()

            # ICodeUnit 取指令的方法清单
            out["codeunit_insn_methods"] = sorted(
                [m for m in dir(native)
                 if "nstruction" in m or "decode" in m.lower()
                 or m.startswith("getInstr")])[:40]

            tname = System.getenv("JEB_TARGET") or "sub_5A5060"
            m = native.getMethod(tname)
            out["target"] = tname
            try:
                out["proto_before"] = _cname(m.getPrototype())
            except:
                out["proto_before"] = "FAIL:%s" % _last()[:100]

            # 关键：先 decompile，装 prototype
            try:
                di = dcmp.decompile(m)
                out["decompile"] = _cname(di) if di is not None else "null"
                try:
                    out["status"] = str(di.getStatus())
                except:
                    pass
            except:
                out["decompile"] = "FAIL:%s" % _last()[:200]
            try:
                out["proto_after"] = _cname(m.getPrototype())
            except:
                out["proto_after"] = "FAIL:%s" % _last()[:100]

            from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator import EEmulator
            emu = EEmulator.createStandard(gctx)
            emu.setRecordMemoryWrites(True)
            emu.setResetUnknownRegisters(True)
            emu.setTargetRoutine(m)
            emu.setup()
            out["steps"] = ["setup"]
            try:
                emu.run()
                out["run"] = "ok"
            except:
                out["run"] = "FAIL"
                try:
                    import sys
                    et, ev, tb = sys.exc_info()
                    out["exc_chain"] = _chain(ev)
                except:
                    out["exc_chain"] = "FAIL:%s" % _last()[:200]
            out["steps"].append("run")
            try:
                out["iters"] = int(emu.getIterationCount())
            except:
                pass
            for nm in ("getPCAddress", "getSPAddress"):
                try:
                    out[nm] = hex(long(getattr(emu, nm)()))
                except:
                    pass
            # 停机 PC 处的源码行
            try:
                pc = long(emu.getPCAddress())
                out["pc"] = hex(pc)
                try:
                    src = dcmp.getSource(pc) if hasattr(dcmp, "getSource") else None
                    out["pc_source"] = str(src)[:200] if src else None
                except:
                    pass
            except:
                pass
            try:
                mw = emu.getMemoryWrites()
                out["writes"] = int(mw.getCountOfRecords())
                agg = mw.getAggregatedWrittenBytes()
                out["agg_hex"] = agg.encode("hex") if agg else ""
                recs = []
                for k in range(min(int(mw.getCountOfRecords()), 20)):
                    rr = mw.getRecord(k)
                    recs.append({"a": hex(rr.getAddress()),
                                 "d": rr.getData().encode("hex")})
                out["records"] = recs
            except:
                out["writes"] = "FAIL:%s" % _last()[:150]
            try:
                emu.teardown()
            except:
                pass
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
