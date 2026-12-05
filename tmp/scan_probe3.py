# -*- coding: utf-8 -*-
"""找出每个 verb 在 JebProbe.py 里的处理行，以及 if 链尾部结构。"""
import io
import re

s = io.open(r"ops\jebdriver\JebProbe.py", encoding="utf-8").read()
lines = s.split("\n")

verbs = ["version", "info", "units", "classes", "manifest", "decompile", "strings",
         "apk", "script", "xrefs", "comments", "set-comment", "rename", "hierarchy",
         "fields", "types", "packages", "disasm", "method-info", "overrides",
         "create-package", "move-to-package", "add-dex", "bulk-auto-rename",
         "rename-pseudo-vars", "decompiler-events", "unpack", "analysis", "input",
         "save", "emulate", "find-dynamic-library", "dynamic", "dynlib"]

for v in verbs:
    pat = '"%s"' % v
    locs = [i for i, l in enumerate(lines, 1) if pat in l]
    print("%-22s %s" % (v, locs[:8] if locs else "MISSING"))
