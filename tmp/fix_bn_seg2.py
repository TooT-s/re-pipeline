import io

P = "ops/bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()

# section verb 的 segments 分支（缩进 24 空格）
old1 = '''                    for name, seg in _pairs(bv.segments):
                        out.append({"name": str(name), "start": seg.start,
                                    "end": seg.end,
                                    "readable": bool(getattr(seg, "readable", False)),
                                    "writable": bool(getattr(seg, "writable", False)),
                                    "executable": bool(getattr(seg, "executable", False))})'''
new1 = '''                    for name, seg in _pairs(bv.segments):
                        out.append({"name": str(name), "start": seg.start,
                                    "end": seg.end,
                                    "start_hex": "0x%x" % seg.start,
                                    "size": seg.end - seg.start,
                                    "readable": bool(getattr(seg, "readable", False)),
                                    "writable": bool(getattr(seg, "writable", False)),
                                    "executable": bool(getattr(seg, "executable", False))})'''
assert old1 in s, "section-mode segments not found"
s = s.replace(old1, new1, 1)

io.open(P, "w", encoding="utf-8", newline="").write(s)
print("ok lines:", s.count("\n") + 1)
