# -*- coding: utf-8 -*-
# 探针：用 IEEmulatorHooks.evaluateUntranslated 在运行时翻译
# arm64 的 `mrs xN, tpidr_el0`（未翻译指令），看能否让真实 C++ 函数
# 越过序言继续执行。
# 文件名必须 = IScript 子类名。
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.util import DecompilerHelper
from com.pnfsoftware.jeb.core.input import FileInput
from com.pnfsoftware.jeb.core.units.code import ICodeUnit
from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator import (
    EEmulator, EEmuUtil, IEEmulatorHooks)
from java.io import File
import json
import os
import traceback

out = {"steps": [], "untranslated": [], "hook_calls": 0, "hook_errs": []}


def _lastline():
    ls = [l for l in str(traceback.format_exc()).splitlines() if l.strip()]
    return ls[-1] if ls else ""


def _env_int(n, d=0):
    try:
        return int(os.environ.get(n, str(d)))
    except:
        return d


def _hexv(v):
    try:
        return "0x%x" % (int(v) & 0xffffffffffffffff)
    except:
        return str(v)


def _jstr(o):
    try:
        return str(o)
    except:
        try:
            return o.encode("utf-8", "replace")
        except:
            return "?"


def _cname(o):
    """Jython 下 getClass().getName() 会报 expected 1 args; got 0。"""
    for attr in ("getName", "getCanonicalName"):
        try:
            return str(getattr(o.getClass(), attr)())
        except:
            pass
    try:
        return str(o.__class__.__name__)
    except:
        return "<unknown>"


class JebTlsHookProbe(IScript):

    def _write(self, o):
        o["done"] = True
        f = open(os.environ.get("JEB_OUT", "/tmp/x.json"), "w")
        json.dump(o, f, indent=2)
        f.close()

    def run(self, ctx):
        binary = os.environ.get("JEB_BINARY", "")
        target = os.environ.get("JEB_TARGET", "")
        canary = _env_int("JEB_HOOK_CANARY", 0x4142434445464748)
        gctx_holder = {}

        # ── 1. 打开工程与 native unit ──
        eng = ctx.getEnginesContext()
        proj = eng.loadProject(binary)
        proj.processArtifact(File(binary))
        units = proj.getLiveArtifact(0).getUnits()
        native = None
        # ELF 顶层 unit 是容器（com.pnfsoftware.jeb.corei.parsers.elf.Vt），
        # 真正的 code unit 在 getChildren() 里，必须递归找。
        queue = []
        for i in range(int(units.size())):
            queue.append((units.get(i), 0))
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
                except:
                    ch = None
                if ch is not None:
                    try:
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
        out["unit"] = _cname(native)
        if not native.isProcessed():
            native.process()

        # ── 2. 走 prepare() 装配 decompiler ──
        # 按 plugin 类名挑（getPluginInformation().getName() 在 Jython 下
        # 含非 ASCII 会抛 UnicodeEncodeError，不可用）
        ids = DecompilerHelper.getAvailableDecompilers(eng)
        ident = None
        rows = []
        for i in range(int(ids.size())):
            it = ids.get(i)
            try:
                pl = it.pC()
                pn = _cname(pl)
            except:
                pn = "?"
            rows.append({"i": i, "plugin": pn})
            if pn.endswith("Arm64DecompilerPlugin"):
                ident = it
        out["identifiers"] = rows
        if ident is None:
            out["error"] = "no Arm64DecompilerPlugin identifier"
            self._write(out)
            return
        out["ident"] = "Arm64DecompilerPlugin"
        dcmp = ident.prepare(binary, FileInput(File(binary)),
                             proj.getProcessor(), native, {})
        out["dcmp"] = _cname(dcmp)
        gctx = dcmp.getIntermediateContext()
        gctx_holder["g"] = gctx

        # ── 3. 解析目标方法 ──
        m = None
        try:
            m = native.getMethod(target)
        except:
            m = None
        if m is None:
            out["error"] = "method not found: " + target
            self._write(out)
            return
        out["method"] = _jstr(m.getName())
        try:
            out["method_addr"] = _hexv(m.getMemoryAddress())
        except:
            pass
        try:
            dcmp.decompile(m)
            out["decompile"] = "COMPLETED"
        except:
            out["decompile"] = "FAIL:" + _lastline()[:200]

        # ── 4. 建模拟器 ──
        emu = EEmulator.createStandard(gctx)
        emu.setRecordMemoryWrites(True)
        emu.setResetUnknownRegisters(True)
        try:
            t = EEmuUtil.setupGenericThreadLocalStorageInfo(emu, 0, False)
            out["tls"] = _hexv(t) if t else "0"
        except:
            out["tls"] = "FAIL:" + _lastline()[:160]

        # ── 5. 注册 hook（这是关键）──
        outer = self

        class _Hook(IEEmulatorHooks):
            def getPriority(self):
                return 100

            def evaluateUntranslated(self, emu2, untrans, insn):
                try:
                    out["hook_calls"] = out.get("hook_calls", 0) + 1
                    mn = _jstr(untrans.getNativeMnemonic() or "")
                    ea = int(untrans.getNativeAddress())
                    if len(out["untranslated"]) < 60:
                        out["untranslated"].append(
                            {"ea": _hexv(ea), "mn": mn})
                    low = mn.lower()
                    if low == "mrs":
                        g = gctx_holder["g"]
                        untrans.setReturnExpression(g.createImm(canary, 8))
                        out.setdefault("hooked", []).append(_hexv(ea))
                        return True
                    return None
                except:
                    if len(out["hook_errs"]) < 10:
                        out["hook_errs"].append(_lastline()[:200])
                    return None

        try:
            emu.registerHooks(_Hook(), True)
            out["hook"] = "registered"
        except:
            out["hook"] = "FAIL:" + _lastline()[:250]

        # ── 6. 跑 ──
        skip = _env_int("JEB_EE_SKIP", 0)
        try:
            emu.setTargetRoutine(m)
            emu.setup()
            out["setup"] = "ok"
            if skip:
                base = int(m.getMemoryAddress())
                emu.setPCAddress(base + skip)
                out["pc_set"] = _hexv(base + skip)
        except:
            out["setup"] = "FAIL:" + _lastline()[:200]
        try:
            emu.run()
            out["run"] = "ok"
        except:
            out["run"] = "FAIL:" + _lastline()[:220]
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
            out["agg_hex"] = "".join("%02x" % (b & 0xff) for b in agg)[:3000]
            recs = []
            for i in range(min(out["writes"], 40)):
                r = mw.getRecord(i)
                recs.append({"a": _hexv(r.getAddress()),
                             "h": "".join("%02x" % (b & 0xff)
                                          for b in r.getData())[:64]})
            out["write_records"] = recs
        except:
            out["writes"] = -1
        try:
            emu.teardown()
        except:
            pass
        self._write(out)
