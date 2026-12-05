# -*- coding: utf-8 -*-
"""JEB 类空间探针 —— 为什么 import 拿不到 EEmulator，但 javap 能看到。

假设: JEB 内部有多个 classloader, 核心引擎类由**非 context** loader 持有,
Jython 的 importer 只看得到其中一部分。要找到"能拿到它们的那个 loader"。

类名必须与文件名一致: JebLoaderProbe。
"""
import json
import traceback
from java.lang import System, Thread
from com.pnfsoftware.jeb.client.api import IScript

TARGETS = [
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.EEmulator",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.IEGlobalContext",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.EState",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.INativeDecompilerContext",
    "com.pnfsoftware.jeb.core.units.code.android.IDexDecompilerUnit",
    "com.pnfsoftware.jeb.core.units.code.ICodeUnit",
]


class JebLoaderProbe(IScript):
    def run(self, ctx):
        out = {"ok": True}
        try:
            # ── 1) 当前线程的 classloader ──
            loaders = []
            try:
                tl = Thread.currentThread().getContextClassLoader()
                loaders.append(("thread.context", tl))
            except Exception:
                pass
            try:
                loaders.append(("script.class", self.getClass().getClassLoader()))
            except Exception:
                loaders.append(("script.class", self.__class__))
            try:
                from com.pnfsoftware.jeb.core.units.code import ICodeUnit  # noqa
                loaders.append(("ICodeUnit.loader", ICodeUnit.getClassLoader()))
            except Exception:
                pass
            try:
                loaders.append(("system", ClassLoader.getSystemClassLoader()))
            except Exception:
                pass

            out["loaders"] = [{"name": n, "repr": str(l)[:160]} for n, l in loaders]

            # ── 2) 对每个 loader 逐个 forName ──
            trials = {}
            for t in TARGETS:
                row = {}
                for name, l in loaders:
                    if l is None:
                        row[name] = "loader-none"
                        continue
                    try:
                        c = l.loadClass(t)
                        row[name] = "OK" if c is not None else "null"
                    except Exception as exc:
                        row[name] = "%s: %s" % (type(exc).__name__,
                                                str(exc).split("\n")[0][:80])
                trials[t.split(".")[-1]] = row
            out["forName_trials"] = trials

            # ── 3) Jython 的 import 走的是什么? 试几种写法 ──
            imports = {}
            for mod, attr in (
                ("com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator", "EEmulator"),
                ("com.pnfsoftware.jeb.core.units.code.asm.decompiler", "IEGlobalContext"),
                ("com.pnfsoftware.jeb.core.units.code.android", "IDexDecompilerUnit"),
                ("com.pnfsoftware.jeb.core.units.code", "ICodeUnit"),
            ):
                key = mod.split(".")[-1] + "." + attr
                try:
                    m = __import__(mod, globals(), locals(), [attr])
                    imports[key] = "OK" if getattr(m, attr, None) is not None else "attr-None"
                except Exception as exc:
                    imports[key] = "%s: %s" % (type(exc).__name__,
                                               str(exc).split("\n")[0][:80])
            out["jython_imports"] = imports

            # ── 4) 从已知可用的类反推其 loader 能否 load EEmulator ──
            try:
                cu = ICodeUnit  # noqa: F821  (若上一步 import 成功)
                l = cu.getClassLoader()
                out["ICodeUnit_loader_loads_EE"] = bool(
                    l.loadClass(TARGETS[0]))
            except Exception:
                out["ICodeUnit_loader_loads_EE"] = str(traceback.format_exc())[-300:]

        except Exception:
            out["ok"] = False
            out["fatal"] = str(traceback.format_exc())[-2000:]

        p = System.getenv("JEB_OUT")
        if p:
            fh = open(p, "w")
            try:
                fh.write(json.dumps(out, ensure_ascii=False, indent=1))
            finally:
                fh.close()
