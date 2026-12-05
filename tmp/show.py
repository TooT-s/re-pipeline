import io, json
d = json.load(io.open("tmp/jeb_classes.json", encoding="utf-8"))
print("keys:", list(d.keys()))
for k, v in d.items():
    print("\n== %s (%d) ==" % (k, len(v)))
    for n in v: print("  ", n)
