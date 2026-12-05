import json, os
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.units.code import DecompilationContext, DecompilationOptions


class EvTypeProbe(IScript):
    def run(self, ctx):
        res = {"n": 0, "samples": [], "err": None}
        try:
            prj = ctx.getMainProject()
            units = list(prj.getArtifacts().get(0).getUnits())
            cu = None
            for u in units:
                try:
                    c = u.getCodeUnit()
                    if c is not None:
                        cu = c
                        break
                except Exception:
                    pass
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
            for i in range(min(6, len(evs))):
                e = evs[i]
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
        with open(os.environ["JEB_OUT"], "w") as fh:
            fh.write(json.dumps(res, ensure_ascii=False, indent=1))
