import os, io, json, re, collections
roots = [r"C:\Users\20484\ida95\python", r"D:\Lib\site-packages\ida_domain"]
KW = ("flatten","deobf","unflat","obfusc","opaque","mba_ranges","build_graph",
      "compute_domin","dominator","state_var","dispatcher","simplify")
hits = collections.defaultdict(list)
for root in roots:
    for dp, dn, fn in os.walk(root):
        for f in fn:
            if not f.endswith((".py",".pyi")): continue
            p = os.path.join(dp, f)
            try:
                txt = io.open(p, encoding="utf-8", errors="replace").read()
            except Exception:
                continue
            low = txt.lower()
            for k in KW:
                if k in low:
                    for m in re.finditer(r"^[^\n]*%s[^\n]*$" % re.escape(k), txt, re.I|re.M):
                        line = m.group(0).strip()
                        if len(line) > 160: line = line[:160]
                        if len(hits[k]) < 14:
                            hits[k].append({"file": os.path.relpath(p, root), "line": line})
out = {k: v for k, v in hits.items()}
io.open("tmp/ida_deobf_kw.json","w",encoding="utf-8").write(json.dumps(out, indent=2, ensure_ascii=False))
for k in sorted(out):
    print("### %s (%d)" % (k, len(out[k])))
    for r in out[k][:9]:
        print("   %-52s %s" % (r["file"][:52], r["line"][:96]))
