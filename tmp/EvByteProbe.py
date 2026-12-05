# -*- coding: utf-8 -*-
import json, os
from java.io import File
from java.lang import System
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.units.code import DecompilationContext, DecompilationOptions


class EvByteProbe(IScript):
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
            for e in evs:
                try:
                    t = e.getType().name()
                except Exception:
                    t = "?"
                if t != "DECRYPTED_BYTES":
                    continue
                d = e.getData()
                rec = {"type": t, "addr": str(e.getAddress())}
                for lab, fn in [
                    ("len", lambda: len(d)),
                    ("repr", lambda: repr(d)[:200]),
                    ("cls", lambda: d.__class__.__name__),
                    ("typecode", lambda: d.typecode),
                    ("tolist", lambda: repr(d.tolist())[:200]),
                    ("tostring", lambda: repr(d.tostring())[:200]),
                    ("join", lambda: "".join(chr(b & 0xFF) for b in d)[:80]),
                ]:
                    try:
                        rec[lab] = str(fn())
                    except Exception as ex:
                        rec[lab] = "ERR " + str(ex)[:120]
                res["probes"].append(rec)
                if len(res["probes"]) >= 5:
                    break
        except Exception:
            import traceback
            res["err"] = traceback.format_exc()[-1200:]
        fh = open(os.environ["JEB_OUT"], "w")
        fh.write(json.dumps(res, ensure_ascii=False, indent=1))
        fh.close()
