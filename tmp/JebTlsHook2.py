# -*- coding: utf-8 -*-
# JebTlsHook2：用 IEEmulatorHooks.evaluateUntranslated 在运行时翻译
# arm64 的 `mrs xN, tpidr_el0` / `msr tpidr_el0, xN`。
# 目的：验证 hook 路径是否真的能让 tbEncryptionCipher 越过序言。
from com.pnfsoftware.jeb.core.util import DecompilerHelper
from com.pnfsoftware.jeb.core.input import FileInput
from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator import (
    EEmulator, EEmuUtil)
from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.IEEmulatorHooks import (
    IEEmulatorHooks)
from com.pnfsoftware.jeb.core.units.code import ICodeUnit
from com.pnfsoftware.jeb.core.units.code.asm.decompiler import (
    INativeDecompilerContext)
from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir import IEImm
from java.io import File
import json
import os
import traceback

out = {"steps": [], "untranslated": [], "hook_calls": 0}


def _lastline():
    tb = traceback.format_exc()
    ls = [l for l in str(tb).splitlines() if l.strip()]
    return ls[-1] if ls else ""


def _env_int(n, d=0):
    try:
        return int(os.environ.get(n, str(d)))
    except:
        return d


def _hexv(v):
    try:
        return "0x%x" % (v & 0xffffffffffffffff)
    except:
        return str(v)


def _write(o):
    out["done"] = True
    f = open(os.environ.get("JEB_OUT", "/tmp/x.json"), "w")
    json.dump(o, f, indent=2)
    f.close()


class JebTlsHook2(object):
    """Jython 实现 IEEmulatorHooks —— 只覆盖 evaluateUntranslated。"""
    IEEmulatorHooks = None          # 占位，真正继承在下面

    def getPriority(self):
        return 100

    def evaluateUntranslated(self, emu, untrans, insn):
        try:
            out["hook_calls"] += 1
            mn = str(untrans.getNativeMnemonic() or "")
            ea = int(untrans.getNativeAddress())
            rec = {"ea": _hexv(ea), "mnemonic": mn}
            if len(out["untranslated"]) < 40:
                out["untranslated"].append(rec)
            if mn.lower() == "mrs":
                # 把 tpidr_el0 读出来交给 x8 —— 这里直接返回 canary 常量
                canary = _env_int("JEB_HOOK_CANARY", 0)
                try:
                    imm = emu.getState().getGlobalContext().createImm(
                        canary, 8)
                except:
                    imm = None
                if imm is not None:
                    rec["returned"] = _hexv(canary)
                    untrans.setReturnExpression(imm)
                    return True
                rec["return_err"] = _lastline()[:120]
            return None
        except:
            out.setdefault("hook_errs", []).append(_lastline()[:160])
            return None


class JebTlsHook2Script(object):
    pass


# 真正的 IScript 子类
from com.pnfsoftware.jeb.IScript import IScript


class JebTlsHook2Run(IScript):
    def run(self, ctx):
        binary = os.environ.get("JEB_BINARY", "")
        target = os.environ.get("JEB_TARGET", "tbEncryptionCipher")
        eng = ctx.getEnginesContext()
        proj = eng.loadProject(binary)
        proj.processArtifact(File(binary))
        art = proj.getLiveArtifact(0)
        units = art.getUnits()

        native = None
        decomp = None
        for i in range(int(units.size())):
            u = units.get(i)
            if isinstance(u, ICodeUnit) and u.getDecompiler() is not None:
                native = u
                decomp = u.getDecompiler()
        if native is None:
            out["error"] = "no native code unit"
            _write(out)
            return
        out["unit"] = native.getClass().getName() if hasattr(
            native, "getClass") else "?"
        if not native.isProcessed():
            native.process()

        ids = DecompilerHelper.getAvailableDecompilers(eng)
        ident = None
        for i in range(ids.size()):
            it = ids.get(i)
            if "arm64" in str(it.pC().getPluginInformation().getName()).lower():
                ident = it
                break
        if ident is None:
            out["error"] = "no arm64 identifier"
            _write(out)
            return
        out["ident"] = str(ident.pC().getPluginInformation().getName())
        dcmp = ident.prepare(binary, FileInput(File(binary)),
                             proj.getProcessor(), native, {})
        out["dcmp"] = dcmp.getClass().getName()
        gctx = dcmp.getIntermediateContext()

        m = native.getMethod(target)
        if m is None:
            out["error"] = "method not found: " + target
            _write(out)
            return
        out["method"] = str(m.getName())
        try:
            dcmp.decompile(m)
            out["decompile"] = "ok"
        except:
            out["decompile"] = "FAIL:" + _lastline()[:200]

        emu = EEmulator.createStandard(gctx)
        emu.setRecordMemoryWrites(True)
        emu.setResetUnknownRegisters(True)
        try:
            got = EEmuUtil.setupGenericThreadLocalStorageInfo(emu, 0, False)
            out["tls"] = _hexv(got) if got else "0"
        except:
            out["tls"] = "FAIL:" + _lastline()[:160]

        # 注册 hook：Jython 类必须显式继承 java 接口
        try:
            from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator import (
                IEEmulatorHooks as _IH)
            from org.python.core import PyObject
            from java.lang import Object

            class _Hook(_IH):
                def getPriority(self):
                    return 100

                def evaluateUntranslated(self, emu2, untrans, insn):
                    try:
                        out["hook_calls"] = out.get("hook_calls", 0) + 1
                        mn = str(untrans.getNativeMnemonic() or "")
                        ea = int(untrans.getNativeAddress())
                        if len(out["untranslated"]) < 40:
                            out["untranslated"].append(
                                {"ea": _hexv(ea), "mnemonic": mn})
                        if mn.lower() == "mrs":
                            canary = _env_int("JEB_HOOK_CANARY", 0)
                            imm = gctx.createImm(canary, 8)
                            untrans.setReturnExpression(imm)
                            return True
                        return None
                    except:
                        out.setdefault("hook_errs", []).append(
                            _lastline()[:160])
                        return None

            hook = _Hook()
            emu.registerHooks(hook, False)
            out["hook"] = "registered"
        except:
            out["hook"] = "FAIL:" + _lastline()[:250]

        emu.setTargetRoutine(m)
        out["setup"] = "ok"
        emu.setup()
        try:
            emu.run()
            out["run"] = "ok"
        except:
            out["run"] = "FAIL:" + _lastline()[:200]
        try:
            out["iters"] = int(emu.getIterationCount())
        except:
            out["iters"] = -1
        try:
            out["pc"] = _hexv(emu.getPCAddress())
        except:
            out["pc"] = "?"
        try:
            mw = emu.getMemoryWrites()
            out["writes"] = int(mw.getCountOfRecords())
            agg = mw.getAggregatedWrittenBytes()
            out["agg_hex"] = "".join("%02x" % (b & 0xff) for b in agg)[:2000]
        except:
            out["writes"] = -1
        try:
            emu.teardown()
        except:
            pass
        _write(out)
