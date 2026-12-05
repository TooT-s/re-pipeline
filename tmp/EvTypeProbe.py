import json, os
from java.io import File
from java.lang import System
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.units.code import DecompilationContext, DecompilationOptions


class EvTypeProbe(IScript):
    def run(self, ctx):
        res = {"n": 0, "samples": [], "err": None, "hist": {}}
        try:
            binary = System.getenv("JEB_BINARY") or ""
            eng = ctx.getEnginesContext()
            proj = eng.loadProject(binary)
            proj.processArtifact(File(binary))
            units = proj.getLiveArtifact(0).getUnits()
            def find_cu(u, depth=0):
                if depth > 4:
                    return None
                try:
                    from com.pnfsoftware.jeb.core.units.code import ICodeUnit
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
            evs = dec.getGlobalDecompilationEvents() or []
            res["n"] = len(evs)
            evlist = list(evs)
            res["n"] = len(evlist)
            for e in evlist:
                for f in (lambda: e.getType().name(),
                          lambda: e.getType().toString(),
                          lambda: str(e.getType())):
                    try:
                        t = f()
                        if t:
                            break
                    except Exception:
                        t = "?"
                res["hist"][str(t)] = res["hist"].get(str(t), 0) + 1
            for e in evlist[:8]:
                rec = {}
                probes = [
                    ("type_repr", lambda: repr(e.getType())),
                    ("type_str", lambda: str(e.getType())),
                    ("type_tostring", lambda: e.getType().toString()),
                    ("type_name", lambda: e.getType().name()),
                    ("type_ordinal", lambda: e.getType().ordinal()),
                    ("addr", lambda: e.getAddress()),
                    ("fmt_TT", lambda: e.format(True, True)),
                    ("fmt_FF", lambda: e.format(False, False)),
                    ("data_repr", lambda: repr(e.getData())),
                    ("data_cls", lambda: e.getData().__class__.__name__
                        if e.getData() is not None else None),
                    ("tostring", lambda: str(e)),
                ]
                for label, fn in probes:
                    try:
                        rec[label] = str(fn())[:300]
                    except Exception as ex:
                        rec[label] = "ERR " + str(ex)[:160]
                res["samples"].append(rec)
        except Exception as ex:
            import traceback
            res["err"] = traceback.format_exc()[-1500:]
        fh = open(os.environ["JEB_OUT"], "w")
        fh.write(json.dumps(res, ensure_ascii=False, indent=1))
        fh.close()
