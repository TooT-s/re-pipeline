import io
p = "tmp/ProbeVars.java"
s = io.open(p, encoding="utf-8").read()
s = s.replace(' + " name=" + v.getName() + " type=" + v.getType());',
              ' + " name=" + v.getName() + " arg=" + v.isArg());')
io.open(p, "w", encoding="utf-8", newline="\n").write(s)
print("patched", "getType" in s)
