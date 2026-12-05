import io

P = "ops/bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()

# Segment 没有 .name（实测 AttributeError）—— 只能用 _pairs 给的标签名。
old1 = '''            for name, seg in _pairs(bv.segments):
                out.append({"name": str(name), "start": seg.start,
                            "end": seg.end,
                            "readable": bool(getattr(seg, "readable", False)),
                            "writable": bool(getattr(seg, "writable", False)),
                            "executable": bool(getattr(seg, "executable", False))})'''
new1 = '''            for name, seg in _pairs(bv.segments):
                out.append({"name": str(name), "start": seg.start,
                            "end": seg.end,
                            "start_hex": "0x%x" % seg.start,
                            "size": seg.end - seg.start,
                            "readable": bool(getattr(seg, "readable", False)),
                            "writable": bool(getattr(seg, "writable", False)),
                            "executable": bool(getattr(seg, "executable", False))})'''
assert old1 in s, "section-mode segments not found"
s = s.replace(old1, new1, 1)

# segments 主分支：去掉 seg.name 依赖（Segment 无 name 属性）
old2 = '''        for name, seg in _pairs(bv.segments):
            out.append({"name": str(name), "start": seg.start, "end": seg.end,'''
new2 = '''        for name, seg in _pairs(bv.segments):
            # Segment 没有 .name 属性（实测 AttributeError）——
            # 名字只能来自 _pairs 的标签（str(seg) 形如
            # "<segment: 0x140000000-0x140001000, r-->"）。
            out.append({"name": str(name), "start": seg.start, "end": seg.end,'''
assert old2 in s, "main segments not found"
s = s.replace(old2, new2, 1)

# mem-read 里 get_segment_at 同样不能取 .name
old3 = '''                seg = bv.get_segment_at(ea)
                payload["segment"] = str(seg.name) if seg else None'''
new3 = '''                seg = bv.get_segment_at(ea)
                payload["segment"] = str(seg) if seg else None'''
if old3 in s:
    s = s.replace(old3, new3, 1)

io.open(P, "w", encoding="utf-8", newline="").write(s)
print("ok lines:", s.count("\n") + 1)
