import io

P = "ops/bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()

# ── 1) 新增 _iter_segments / _iter_sections 兼容两种形状 ──
helper = '''def _pairs(obj, key="name"):
    """把 BN 里"可能是 dict 也可能是 list"的容器统一成 (name, item) 序列。

    实测坑（BN 6.0.10601）：
      bv.sections  -> dict  {name: Section}
      bv.segments  -> list  [Segment]   ← 不是 dict！写 .items() 直接
                      AttributeError: 'list' object has no attribute 'items'
    两处都按同一种写法处理会踩这个坑，所以统一走这里。
    """
    try:
        if hasattr(obj, "items"):
            return list(obj.items())
    except Exception:
        pass
    out = []
    try:
        for it in obj:
            nm = None
            try:
                nm = getattr(it, key, None)
            except Exception:
                nm = None
            if nm is None:
                try:
                    nm = str(it)
                except Exception:
                    nm = "?"
            out.append((str(nm), it))
    except Exception:
        pass
    return out


def _items(args):'''

anchor = "def _items(args):"
assert anchor in s
s = s.replace(anchor, helper, 1)

# ── 2) 三处遍历改成 _pairs ──
reps = [
    ("            for name, seg in bv.segments.items():",
     "            for name, seg in _pairs(bv.segments):"),
    ("        for name, seg in bv.segments.items():",
     "        for name, seg in _pairs(bv.segments):"),
    ("                    for name, sec in bv.sections.items():",
     "                    for name, sec in _pairs(bv.sections):"),
    ("                    for name, sec in bv.sections.items():\n                        out.append({\"name\": str(name), \"start\": sec.start,",
     "                    for name, sec in _pairs(bv.sections):\n                        out.append({\"name\": str(name), \"start\": sec.start,"),
    ("        for name, sec in bv.sections.items():",
     "        for name, sec in _pairs(bv.sections):"),
]
for a, b in reps:
    if a in s:
        s = s.replace(a, b)

assert "for name, seg in bv.segments.items()" not in s, "segments.items left"
assert "for name, sec in bv.sections.items()" not in s, "sections.items left"

io.open(P, "w", encoding="utf-8", newline="").write(s)
print("ok lines:", s.count("\n") + 1)
