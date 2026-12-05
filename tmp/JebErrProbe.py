# -*- coding: utf-8 -*-
"""抓 EvaluationException 全栈 + 停机 PC + 周边指令。"""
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


class JebErrProbe(IScript):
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
            tname = System.getenv("JEB_TARGET") or "sub_5A5060"
            m = native.getMethod(tname)
            out["target"] = tname

            # 目标方法本身的指令
            try:
                insns = m.getInstructions()
                rows = []
                for i in range(min(int(insns.size()), 30)):
                    ins = insns.get(i)
                    rows.append({"ea": hex(ins.getAddress()),
                                 "mn": str(ins.getMnemonic()),
                                 "s": str(ins)[:120]})
                out["instructions"] = rows
            except:
                out["instructions"] = "FAIL:%s" % _last()[:150]

            from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator import EEmulator
            emu = EEmulator.createStandard(gctx)
            emu.setRecordMemoryWrites(True)
            emu.setTargetRoutine(m)
            emu.setup()
            try:
                emu.run()
                out["run"] = "ok"
            except:
                out["run"] = "FAIL"
                out["exc_chain"] = []
                try:
                    # Jython 下 traceback.format_exc 只给 Python 层
                    out["py_tb"] = str(traceback.format_exc())[-3000:]
                except:
                    pass
                try:
                    # 从 sys.exc_info 拿 Java 异常对象
                    import sys
                    et, ev, tb = sys.exc_info()
                    cur = ev
                    depth = 0
                    while cur is not None and depth < 8:
                        rec = {"cls": _cname(cur)}
                        try:
                            rec["msg"] = str(cur.getMessage())
                        except:
                            rec["msg"] = None
                        try:
                            st = cur.getStackTrace()
                            rec["frames"] = [str(st[k]) for k in range(min(len(st), 6))]
                        except:
                            pass
                        out["exc_chain"].append(rec)
                        try:
                            cur = cur.getCause()
                        except:
                            cur = None
                        depth += 1
                except:
                    out["exc_chain_err"] = _last()[:200]
            try:
                out["iters"] = int(emu.getIterationCount())
            except:
                pass
            for nm in ("getPCAddress", "getSPAddress"):
                try:
                    v = getattr(emu, nm)()
                    out[nm] = hex(long(v))
                except:
                    out[nm] = "FAIL:%s" % _last()[:100]
            # 停机处的 IR/原生指令
            try:
                pc = long(emu.getPCAddress())
                ins = native.getInstruction(pc)
                out["pc_insn"] = str(ins)[:160] if ins is not None else None
            except:
                out["pc_insn"] = "FAIL:%s" % _last()[:150]
            try:
                mw = emu.getMemoryWrites()
                out["writes"] = int(mw.getCountOfRecords())
                agg = mw.getAggregatedWrittenBytes()
                out["agg_hex"] = agg.encode("hex")[:300] if agg else ""
                recs = []
                for k in range(min(int(mw.getCountOfRecords()), 10)):
                    rr = mw.getRecord(k)
                    recs.append({"a": hex(rr.getAddress()), "d": rr.getData().encode("hex")})
                out["records"] = recs
            except:
                pass
            try:
                emu.teardown()
            except:
                pass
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
