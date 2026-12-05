# -*- coding: utf-8 -*-
import json as _j
_r = {}
try:
    import ida_domain as _idd
    _r["import"] = "OK"
    _r["top"] = [a for a in dir(_idd) if not a.startswith("_")]
    _subs = {}
    for _s in ("functions", "names", "types", "strings", "xrefs",
               "instructions", "operands", "comments", "segments", "entries",
               "imports", "bytes", "heads", "microcode", "pseudocode",
               "flowchart", "database", "base"):
        try:
            _m = getattr(_idd, _s)
            _subs[_s] = sorted(a for a in dir(_m) if not a.startswith("_"))[:10]
        except Exception as _e:
            _subs[_s] = "ERR " + str(_e)[:40]
    _r["subs"] = _subs
except Exception as _e:
    _r["import"] = "ERR " + type(_e).__name__ + ": " + str(_e)[:150]

payload = {"domain_probe": _r}
