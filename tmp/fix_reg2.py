import io, re

P = "ops/cli_backends.py"
raw = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in raw
lines = raw.split("\r\n") if crlf else raw.split("\n")

# 1) note: 单行子串替换，不碰换行
for i, ln in enumerate(lines):
    if "Binary Ninja headless; 14 verbs;" in ln:
        lines[i] = ln.replace("Binary Ninja headless; 14 verbs;",
                              "Binary Ninja headless; 30 verbs;")
        break
else:
    raise SystemExit("note line not found")

# 2) 定位 cli-bn 块里的 "verbs": {
bi = next(i for i, ln in enumerate(lines) if '"cli-bn": {' in ln)
vi = next(i for i in range(bi, bi + 20) if '"verbs": {' in lines[i])
# 深度计数找闭合
depth = 0
end = None
for i in range(vi, len(lines)):
    depth += lines[i].count("{") - lines[i].count("}")
    if depth == 0 and i > vi:
        end = i
        break
    if depth == 0 and i == vi:
        # 单行闭合
        end = i
        break
if end is None:
    raise SystemExit("verbs block end not found")

indent = " " * (len(lines[vi]) - len(lines[vi].lstrip()))
inner = indent + "    "

def row(name, target=False):
    pad = " " * max(1, 14 - len(name))
    t = ', "needs_target": True' if target else ""
    return '%s"%s":%s{"needs_binary": True%s},' % (inner, name, pad, t)

new_block = [indent + '"verbs": {']
for name, tgt in [
    ("info", 0), ("funcs", 0), ("decompile", 1), ("batch", 0), ("strings", 0),
    ("data", 0), ("types", 0), ("ssa", 1), ("mlil", 1), ("report", 1),
    ("script", 1), ("xrefs", 1), ("callers", 1), ("callees", 1),
    ("comment", 0), ("symbol", 0), ("type-edit", 0), ("variable", 1),
    ("section", 0), ("data-edit", 0), ("relocs", 0), ("segments", 0),
    ("sections", 0), ("mem-read", 1), ("stack-layout", 1), ("complexity", 1),
    ("calling-conv", 0), ("prototype", 1), ("project", 0),
]:
    new_block.append(row(name, bool(tgt)))
new_block.append(indent + "},")

lines[vi:end + 1] = new_block

# 3) flags 加 --script-arg
for i, ln in enumerate(lines):
    if '"--envelope", "--raw"),' in ln and i > 0 and "cli-bn" in "".join(lines[i - 3:i + 1]):
        lines[i] = ln.replace('"--envelope", "--raw"),',
                              '"--envelope", "--raw", "--script-arg"),')
        break

out = ("\r\n" if crlf else "\n").join(lines)
io.open(P, "w", encoding="utf-8", newline="").write(out)
print("crlf=", crlf, "lines:", len(lines))
