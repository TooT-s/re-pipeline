import io

P = "ops/cli_backends.py"
raw = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in raw
lines = raw.split("\r\n") if crlf else raw.split("\n")

# 1) 找 cli-jeb 块
bi = next(i for i, ln in enumerate(lines) if ln.strip() == '"cli-jeb": {')
vi = next(i for i in range(bi, bi + 20) if '"verbs": {' in lines[i])

depth = 0
end = None
for i in range(vi, len(lines)):
    depth += lines[i].count("{") - lines[i].count("}")
    if depth == 0:
        end = i
        break
if end is None or end == vi:
    raise SystemExit("cli-jeb verbs block not found/structure unexpected")

indent = " " * (len(lines[vi]) - len(lines[vi].lstrip()))
inner = indent + "    "

JEB = [
    ("version", 0), ("info", 0), ("units", 1), ("classes", 1), ("manifest", 1),
    ("decompile", 1), ("strings", 1), ("apk", 1), ("script", 1),
    ("xrefs", 1), ("comments", 1), ("set-comment", 1), ("rename", 1),
    ("hierarchy", 1), ("fields", 1), ("types", 1), ("packages", 1),
    ("disasm", 1), ("method-info", 1), ("overrides", 1),
    ("create-package", 1), ("move-to-package", 1),
]

block = [indent + '"verbs": {']
for name, tgt in JEB:
    pad = " " * max(1, 18 - len(name))
    t = ', "needs_target": True' if tgt else ""
    block.append('%s"%s":%s{"needs_binary": True%s},' % (inner, name, pad, t))
block.append(indent + "},")
lines[vi:end + 1] = block

# 2) note: 9 -> 23 verbs
for i in range(bi, bi + 12):
    if "cli-jeb" in "".join(lines[bi:i + 1]) and "9 verbs" in lines[i]:
        lines[i] = lines[i].replace("9 verbs", "23 verbs")
        break

out = ("\r\n" if crlf else "\n").join(lines)
io.open(P, "w", encoding="utf-8", newline="").write(out)
print("crlf=%s jeb verbs=%d" % (crlf, len(JEB)))
