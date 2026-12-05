# -*- coding: utf-8 -*-
"""验证假设：decompiler 必须在 code unit 的 process() 之后重新取。

如果 dec 是在 process() 之前拿到的（懒创建、未装配 primary extension），
aab.UK() 会返回 null，进而 decompile / EEmulator.createStandard 全 NPE。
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


def _uk(dec):
    """读 primary extension。aab.UK() 是 public。"""
    try:
        v = dec.UK()
        return _cname(v) if v is not None else None
    except:
        pass
    try:
        v = getattr(dec, "UK")()
        return _cname(v) if v is not None else None
    except:
        return "MISSING:%s" % _last()[:120]


class JebOrderProbe(IScript):
    def run(self, ctx):
        out = {"ok": False, "steps": []}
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
                        except:
                            pass
                    kids = u.getChildren()
                    if kids is None:
                        return None
                    for j in range(int(kids.size())):
                        r = walk(kids.get(j), d + 1)
                        if r is not None:
                            return r
                except:
                    pass
                return None

            native = None
            for i in range(int(units.size())):
                native = walk(units.get(i))
                if native is not None:
                    break
            out["native_unit"] = _cname(native)
            out["processed_before"] = bool(native.isProcessed())

            # ---- A: process() 之前取 decompiler ----
            decA = native.getDecompiler()
            out["A_dec_before_process"] = _cname(decA)
            out["A_UK"] = _uk(decA)
            out["A_gctx"] = _cname(decA.getIntermediateContext())

            # ---- B: process() ----
            try:
                out["process_ret"] = bool(native.process())
            except:
                out["process_ret"] = "FAIL:%s" % _last()[:140]
            try:
                out["processed_after"] = bool(native.isProcessed())
            except:
                out["processed_after"] = "?"

            # ---- C: process() 之后重新取 decompiler ----
            decB = native.getDecompiler()
            out["C_dec_after_process"] = _cname(decB)
            out["C_same_object"] = (decA is decB)
            out["C_UK"] = _uk(decB)
            gctxB = decB.getIntermediateContext()
            out["C_gctx"] = _cname(gctxB)

            # ---- D: converter nativeContext ----
            conv = None
            try:
                conv = gctxB.getConverter()
                out["D_converter"] = _cname(conv)
                nc = conv.getNativeContext()
                out["D_nc_before"] = _cname(nc) if nc is not None else None
                if nc is None:
                    try:
                        from com.pnfsoftware.jeb.core.units.code.asm import (
                            INativeContext)
                        if isinstance(native, INativeContext):
                            conv.setNativeContext(native)
                            out["D_bound"] = True
                        else:
                            out["D_bound"] = "native not INativeContext"
                    except:
                        out["D_bound"] = "FAIL:%s" % _last()[:140]
                out["D_nc_after"] = (_cname(conv.getNativeContext())
                                     if conv.getNativeContext() is not None
                                     else None)
            except:
                out["D_converter"] = "FAIL:%s" % _last()[:160]

            # ---- E: 现在 decompile 能成功吗 ----
            m = None
            try:
                names = ["sub_8BB6C"]
                coll = native.getMethods()
                for i in range(int(coll.size())):
                    it = coll.get(i)
                    try:
                        if str(it.getName()) == names[0]:
                            m = it
                            break
                    except:
                        continue
            except:
                out["E_list"] = "FAIL:%s" % _last()[:140]
            out["E_method"] = _cname(m) if m is not None else None
            if m is not None:
                try:
                    di = decB.decompile(m)
                    out["E_decompile"] = ("ok:%s" % _cname(di)
                                          if di is not None else "null")
                except:
                    out["E_decompile"] = "FAIL:%s" % _last()[:240]
                out["E_UK_after_decompile"] = _uk(decB)

                # ---- F: 现在造模拟器 ----
                try:
                    from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator import (
                        EEmulator)
                    emu = EEmulator.createStandard(gctxB)
                    out["F_create"] = _cname(emu)
                    try:
                        p = m.getPrototype()
                        out["F_proto"] = _cname(p) if p is not None else None
                        if p is None:
                            tm = native.getTypeManager()
                            p = tm.createPrototype(None, None)
                            m.setPrototype(p)
                            out["F_proto_injected"] = _cname(p)
                        emu.setPreferredTargetPrototype(p)
                        out["F_pref"] = "ok"
                    except:
                        out["F_pref"] = "FAIL:%s" % _last()[:180]
                    emu.setRecordMemoryWrites(True)
                    emu.setResetUnknownRegisters(True)
                    emu.setTargetRoutine(m)
                    try:
                        emu.setup()
                        out["F_setup"] = "ok"
                    except:
                        out["F_setup"] = "FAIL:%s" % _last()[:200]
                    try:
                        emu.run()
                        out["F_run"] = "ok"
                    except:
                        out["F_run"] = "FAIL:%s" % _last()[:300]
                    try:
                        out["F_iters"] = int(emu.getIterationCount())
                    except:
                        pass
                    try:
                        out["F_ret"] = str(emu.getReturnValue())
                    except:
                        out["F_ret"] = "FAIL:%s" % _last()[:160]
                    try:
                        mw = emu.getMemoryWrites()
                        if mw is not None:
                            out["F_writes"] = int(mw.getCountOfRecords())
                            out["F_complete"] = bool(mw.isComplete())
                    except:
                        out["F_writes"] = "FAIL:%s" % _last()[:160]
                    try:
                        emu.teardown()
                    except:
                        pass
                except:
                    out["F_create"] = "FAIL:%s" % _last()[:300]
            out["ok"] = True
        except:
            out["fatal"] = str(traceback.format_exc())[-2000:]
        p = System.getenv("JEB_OUT")
        if p:
            fh = open(p, "w")
            try:
                fh.write(json.dumps(out, ensure_ascii=False, indent=1))
            finally:
                fh.close()
