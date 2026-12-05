# -*- coding: utf-8 -*-
import json, os
from java.io import File
from java.lang import System
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.units.code import DecompilationContext, DecompilationOptions


class EvByteProbe2(IScript):
    def run(self, ctx):
        res = {"probes": [], "err": None}
        try:
            binary = System.getenv("JEB_BINARY") or ""
            eng = ctx.getEnginesContext()
            proj = eng.loadProject(binary)
            proj.processArtifact(File(binary))
            units = proj.getLiveArtifact(0).getUnits()
            from com.pnfsoftware.jeb.core.units.code import ICodeUnit

            def find_cu(u, depth=0):
                if depth > 4:
                    return None
                try:
                    if isinstance(u, ICodeUnit):
                        return u
                except Exception:
                    pass
                try:
                    kids = u.getChildren()
                except Exception:
                    return None
                if not kids:
                    return None
                for i in range(len(kids)):
                    r = find_cu(kids[i], depth + 1)
                    if r is not None:
                        return r
                return None

            cu = None
            for u in units:
                cu = find_cu(u)
                if cu is not None:
                    break
            dec = None
            for m in ("getDecompiler", "getDecompilerUnit"):
                try:
                    d = getattr(cu, m)()
                    if d is not None:
                        dec = d
                        break
                except Exception:
                    pass
            dctx = DecompilationContext(
                DecompilationOptions.Builder.newInstance().flags(315).build())
            dec.decompileAllMethods(dctx)
            evs = list(dec.getGlobalDecompilationEvents() or [])
            n = 0
            for e in evs:
                try:
                    t = e.getType().name()
                except Exception:
                    t = "?"
                if t != "DECRYPTED_BYTES":
                    continue
                n += 1
                rec = {"addr": str(e.getAddress())}
                for lab, fn in [
                    ("fmtTT", lambda: e.format(True, True)),
                    ("fmtTF", lambda: e.format(True, False)),
                    ("fmtFT", lambda: e.format(False, True)),
                    ("tostring", lambda: str(e)),
                    ("cls", lambda: e.__class__.__name__),
                    ("fields", lambda: _fields(e)),
                ]:
                    try:
                        rec[lab] = str(fn())[:400]
                    except Exception as ex:
                        rec[lab] = "ERR " + str(ex)[:160]
                res["probes"].append(rec)
                if n >= 6:
                    break
        except Exception:
            import traceback
            res["err"] = traceback.format_exc()[-1200:]
        fh = open(os.environ["JEB_OUT"], "w")
        fh.write(json.dumps(res, ensure_ascii=False, indent=1))
        fh.close()


def _fields(o):
    out = {}
    c = o.__class__
    while c is not None and c.__name__ != "Object":
        try:
            for f in c.getDeclaredFields():
                try:
                    f.setAccessible(True)
                    v = f.get(o)
                    out[str(f.getName())] = repr(v)[:120]
                except Exception as ex:
                    out[str(f.getName())] = "ERR " + str(ex)[:60]
        except Exception:
            pass
        try:
            c = c.getSuperclass()
        except Exception:
            break
    return out
