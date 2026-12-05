# -*- coding: utf-8 -*-
"""JEB EEmulator 可达性探针 —— 类名必须与文件名一致(JebEeProbe)。

目标(本文件只做形状验证, 不执行任何目标代码):
  1. INativeCodeUnit -> INativeDecompilerUnit -> INativeDecompilerContext
     -> IEGlobalContext -> EEmulator.createStandard 这条链是否真的通
  2. EEmulator 的关键方法在当前 JEB 版本是否存在
  3. 优化器性能计数器(OptimizersPerformanceCounters)是否可取
  4. IEGlobalContext 的 IR 构造器是否可调

结果写 JEB_OUT(原生 Windows 路径)。
"""
import json
import traceback
from java.lang import System
from com.pnfsoftware.jeb.client.api import IScript


def _cls(name):
    try:
        return Class.forName(name)
    except Exception:
        return None


def _methods(c, static_only=False):
    out = []
    try:
        for m in c.getMethods():
            try:
                mods = m.getModifiers()
                is_static = bool(java.lang.reflect.Modifier.isStatic(mods))
                if static_only and not is_static:
                    continue
                out.append({
                    "name": m.getName(),
                    "ret": m.getReturnType().getSimpleName(),
                    "params": [p.getSimpleName() for p in m.getParameterTypes()],
                    "static": is_static,
                })
            except Exception:
                pass
    except Exception:
        pass
    return out


class JebEeProbe(IScript):
    def run(self, ctx):
        out = {}
        try:
            outpath = System.getenv("JEB_OUT")
            binary = System.getenv("JEB_BINARY")
            out["out"] = outpath
            out["binary"] = binary

            NAMES = [
                "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.EEmulator",
                "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.IEEmulatorHooks",
                "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.IEGlobalContext",
                "com.pnfsoftware.jeb.core.units.code.asm.decompiler.INativeDecompilerUnit",
                "com.pnfsoftware.jeb.core.units.code.asm.decompiler.INativeDecompilerContext",
                "com.pnfsoftware.jeb.core.units.code.asm.decompiler.opt.IEOptimizer",
                "com.pnfsoftware.jeb.core.units.code.asm.decompiler.opt.IEMasterOptimizer",
                "com.pnfsoftware.jeb.core.units.code.asm.decompiler.opt.OptimizersPerformanceCounters",
                "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ast.optimizer.MasterOptimizerLogCrawler",
                "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.EState",
                "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.LoopDetector",
                "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.EEmuUtil",
            ]
            res = {}
            for n in NAMES:
                c = _cls(n)
                if c is None:
                    res[n] = {"present": False}
                else:
                    res[n] = {"present": True,
                              "simple": c.getSimpleName(),
                              "methods": _methods(c)}
            out["classes"] = res

            # ── 版本 ──
            try:
                from com.pnfsoftware.jeb import Client
                out["jeb_version"] = str(Client.getVersionString())
            except Exception as exc:
                out["jeb_version_error"] = repr(exc)[:160]

            # ── 打开工程, 找 native unit ──
            units_probe = []
            proj = None
            try:
                eng = ctx.getEnginesContext()
                if binary:
                    proj = eng.loadProject(binary)
                else:
                    proj = ctx.getMainProject()
                art = proj.getLiveArtifact(0) if proj else None
                out["artifact"] = str(art) if art else None
                if art is not None:
                    u = art.getUnits()
                    out["unit_count"] = int(u.size()) if hasattr(u, "size") else None
                    for i in range(int(u.size())):
                        cu = u.get(i)
                        cn = cu.getClass().getName()
                        ent = {"i": i, "class": cn, "name": str(cu.getName())}
                        try:
                            ent["decompiler"] = (
                                cu.getDecompiler() is not None
                                if hasattr(cu, "getDecompiler") else None)
                        except Exception as exc:
                            ent["decompiler_error"] = repr(exc)[:100]
                        units_probe.append(ent)
            except Exception as exc:
                out["unit_probe_error"] = repr(exc)[:300] + " | " + str(
                    traceback.format_exc())[:400]
            out["units"] = units_probe
            out["ok"] = True
        except Exception:
            out["ok"] = False
            out["fatal"] = traceback.format_exc()[:2000]

        p = out.get("out")
        if p:
            fh = open(p, "w")
            try:
                fh.write(json.dumps(out, ensure_ascii=False, indent=1))
            finally:
                fh.close()
