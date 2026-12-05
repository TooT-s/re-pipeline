# -*- coding: utf-8 -*-
"""JEB EEmulator 可达性探针 v2 —— 用 Jython 直接 import 而不是 Class.forName。

v1 的教训: Class.forName(name) 全部返回 None, 因为 JEB 的类在自定义
classloader 里, 而 Class.forName 走的是 system/context loader。
Jython 的 import 语句会经过它自己的 importer 钩子, 能命中 jeb.jar。

类名必须与文件名一致: JebEeProbe2。
"""
import json
import traceback
from java.lang import System
from com.pnfsoftware.jeb.client.api import IScript


def _try_import(dotted):
    """返回 (module, cls) 或 (None, None)。dotted 形如 a.b.C。"""
    try:
        mod = __import__(dotted.rsplit(".", 1)[0], globals(), locals(), ["x"])
        return mod, getattr(mod, dotted.rsplit(".", 1)[1], None)
    except Exception:
        return None, None


def _methods(c):
    out = []
    try:
        for m in c.getMethods():
            try:
                mods = m.getModifiers()
                out.append({
                    "name": m.getName(),
                    "ret": m.getReturnType().getSimpleName(),
                    "params": [p.getSimpleName() for p in m.getParameterTypes()],
                    "static": bool(java.lang.reflect.Modifier.isStatic(mods)),
                })
            except Exception:
                pass
    except Exception:
        pass
    return out


EE_NAMES = [
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.EEmulator",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.IEEmulatorHooks",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.EState",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.LoopDetector",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.EEmuUtil",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.MemoryWrites",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.IEGlobalContext",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.INativeDecompilerUnit",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.INativeDecompilerContext",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.opt.IEOptimizer",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.opt.IEMasterOptimizer",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.opt.OptimizersPerformanceCounters",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ast.optimizer.MasterOptimizerLogCrawler",
]


class JebEeProbe2(IScript):
    def run(self, ctx):
        out = {"ok": True}
        try:
            out["out"] = System.getenv("JEB_OUT")
            out["binary"] = System.getenv("JEB_BINARY")

            # ── 1) 类可达性 ──
            res = {}
            for n in EE_NAMES:
                mod, c = _try_import(n)
                if c is None:
                    res[n] = {"present": False,
                              "import_error": str(traceback.format_exc())[-260:]}
                else:
                    res[n] = {"present": True,
                              "simple": c.__name__ if hasattr(c, "__name__") else n,
                              "methods": _methods(c)}
            out["classes"] = res

            # ── 2) 版本 ──
            for cand in ("com.pnfsoftware.jeb.G",
                         "com.pnfsoftware.jeb.client.Licensing",
                         "com.pnfsoftware.jeb.util.Version"):
                mod, c = _try_import(cand)
                if c is not None:
                    out["version_from"] = cand
                    for attr in ("getVersionString", "getVersion", "VERSION"):
                        try:
                            out["version"] = str(getattr(c, attr))
                            break
                        except Exception:
                            try:
                                out["version"] = str(getattr(c, attr)())
                                break
                            except Exception:
                                pass
                    break

            # ── 3) 打开工程拿 unit 列表 ──
            binary = System.getenv("JEB_BINARY")
            units = []
            proj = None
            try:
                eng = ctx.getEnginesContext()
                proj = eng.loadProject(binary) if binary else ctx.getMainProject()
                art = proj.getLiveArtifact(0) if proj else None
                out["artifact"] = str(art) if art else None
                if art is not None:
                    u = art.getUnits()
                    n = int(u.size())
                    out["unit_count"] = n
                    for i in range(n):
                        cu = u.get(i)
                        ent = {"i": i, "class": cu.getClass().getName(),
                               "name": str(cu.getName())}
                        try:
                            ent["has_getDecompiler"] = hasattr(cu, "getDecompiler")
                        except Exception:
                            pass
                        units.append(ent)
            except Exception:
                out["unit_probe_error"] = str(traceback.format_exc())[-800:]
            out["units"] = units

            # ── 4) 对每个带 decompiler 的 unit, 尝试走 EEmulator 链 ──
            chain = []
            for ent in units:
                if not ent.get("has_getDecompiler"):
                    continue
                cu = None
                try:
                    u = proj.getLiveArtifact(0).getUnits()
                    cu = u.get(ent["i"])
                except Exception:
                    continue
                row = {"i": ent["i"], "class": ent["class"]}
                try:
                    dec = cu.getDecompiler()
                    row["decompiler"] = dec.getClass().getName() if dec else None
                    if dec is not None:
                        row["is_native_dec_ctx"] = isinstance(
                            dec, _try_import(
                                "com.pnfsoftware.jeb.core.units.code.asm.decompiler"
                                ".INativeDecompilerContext")[1] or object)
                except Exception:
                    row["decompiler_error"] = str(traceback.format_exc())[-300:]
                chain.append(row)
            out["chain"] = chain

        except Exception:
            out["ok"] = False
            out["fatal"] = str(traceback.format_exc())[-2500:]

        p = System.getenv("JEB_OUT")
        if p:
            fh = open(p, "w")
            try:
                fh.write(json.dumps(out, ensure_ascii=False, indent=1))
            finally:
                fh.close()
