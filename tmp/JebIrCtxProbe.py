# -*- coding: utf-8 -*-
# 探针：拿到目标例程的 IERoutineContext / IR 语句表，
# 统计其中有多少 aip（IEUntranslatedInstruction），并打印其 native mnemonic。
# 目标：为「执行前把未翻译指令替换成常量」这条主动去混淆路径验证可行性。
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.util import DecompilerHelper
from com.pnfsoftware.jeb.core.input import FileInput
from com.pnfsoftware.jeb.core.units.code import ICodeUnit
from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir import (
    IEUntranslatedInstruction)
from java.io import File
import json
import os
import traceback

out = {"steps": [], "untranslated": []}


def _lastline():
    ls = [l for l in str(traceback.format_exc()).splitlines() if l.strip()]
    return ls[-1] if ls else ""


def _cname(o):
    for attr in ("getName", "getCanonicalName"):
        try:
            return str(getattr(o.getClass(), attr)())
        except:
            pass
    try:
        return str(o.__class__.__name__)
    except:
        return "<unknown>"


def _hexv(v):
    try:
        return "0x%x" % (int(v) & 0xffffffffffffffff)
    except:
        return str(v)


class JebIrCtxProbe(IScript):

    def _write(self, o):
        o["done"] = True
        f = open(os.environ.get("JEB_OUT", "/tmp/x.json"), "w")
        json.dump(o, f, indent=2)
        f.close()

    def run(self, ctx):
        binary = os.environ.get("JEB_BINARY", "")
        target = os.environ.get("JEB_TARGET", "")
        eng = ctx.getEnginesContext()
        proj = eng.loadProject(binary)
        proj.processArtifact(File(binary))
        units = proj.getLiveArtifact(0).getUnits()
        native = None
        queue = [(units.get(i), 0) for i in range(int(units.size()))]
        seen = 0
        while queue and seen < 500:
            u, dep = queue.pop(0)
            seen += 1
            try:
                d = u.getDecompiler()
            except:
                d = None
            if isinstance(u, ICodeUnit) and d is not None:
                native = u
                break
            if dep < 4:
                try:
                    ch = u.getChildren()
                    nc = int(ch.size())
                except:
                    nc = 0
                for j in range(nc):
                    try:
                        queue.append((ch.get(j), dep + 1))
                    except:
                        pass
        if native is None:
            out["error"] = "no native code unit"
            self._write(out)
            return
        if not native.isProcessed():
            native.process()

        ids = DecompilerHelper.getAvailableDecompilers(eng)
        ident = None
        for i in range(int(ids.size())):
            it = ids.get(i)
            try:
                pn = _cname(it.pC())
            except:
                pn = ""
            if pn.endswith("Arm64DecompilerPlugin"):
                ident = it
        if ident is None:
            out["error"] = "no arm64 identifier"
            self._write(out)
            return
        dcmp = ident.prepare(binary, FileInput(File(binary)),
                             proj.getProcessor(), native, {})
        m = native.getMethod(target)
        if m is None:
            out["error"] = "method not found"
            self._write(out)
            return
        out["method"] = str(m.getName())
        try:
            dcmp.decompile(m)
            out["decompile"] = "COMPLETED"
        except:
            out["decompile"] = "FAIL:" + _lastline()[:200]

        # 取例程上下文
        rctx = None
        for meth in ("getRoutineContext", "getIRContext", "getContext"):
            try:
                rctx = getattr(dcmp, meth)(m)
                out["rctx_via"] = meth
                break
            except:
                rctx = None
        if rctx is None:
            try:
                rc = dcmp.getIntermediateContext().getRoutineContext(0)
                rctx = rc
                out["rctx_via"] = "gctx.getRoutineContext(0)"
            except:
                out["rctx_err"] = _lastline()[:200]
        if rctx is None:
            out["error"] = "no routine context"
            self._write(out)
            return
        out["rctx"] = _cname(rctx)
        try:
            out["routine"] = str(rctx.getRoutine().getName())
        except:
            pass

        stmts = None
        try:
            stmts = rctx.getStatements()
            out["stmt_count"] = int(stmts.size()) if stmts is not None else -1
        except:
            out["stmt_err"] = _lastline()[:200]

        if stmts is not None:
            untr = 0
            total = int(stmts.size())
            for i in range(min(total, 4000)):
                try:
                    s = stmts.get(i)
                except:
                    continue
                if isinstance(s, IEUntranslatedInstruction):
                    untr += 1
                    if len(out["untranslated"]) < 60:
                        try:
                            mn = str(s.getNativeMnemonic() or "")
                        except:
                            mn = "?"
                        try:
                            na = s.getNativeAddress()
                        except:
                            na = 0
                        out["untranslated"].append(
                            {"i": i, "ea": _hexv(na), "mn": mn})
            out["untranslated_count"] = untr

        self._write(out)
