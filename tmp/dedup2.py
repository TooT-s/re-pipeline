# -*- coding: utf-8 -*-
"""删重复旧块（从唯一的 elif add-dex 起到 elif save: pass）并补 helper。"""
import io

P = "ops/jebdriver/JebProbe.py"
raw = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in raw
s = raw.replace("\r\n", "\n") if crlf else raw
lines = s.split("\n")

idx = [i for i, l in enumerate(lines) if l.strip() == 'elif verb == "add-dex":']
print("elif add-dex count:", len(idx))
start = idx[0]
end = None
for i in range(start, len(lines)):
    if lines[i].strip() == 'elif verb == "save":':
        for k in range(i, min(i + 6, len(lines))):
            if lines[k].strip() == "pass":
                end = k + 1
                break
        break
assert end is not None, "end not found"
print("deleting lines %d..%d" % (start + 1, end))
print("first:", lines[start].strip())
print("last :", lines[end - 1].strip())
del lines[start:end]

s = "\n".join(lines)
if "def _get_decompiler(" not in s:
    s = s.rstrip("\n") + '''


def _cls(o):
    """防御式取类名：getClass().getName() 在部分 IUnit 上会抛 TypeError。"""
    for p0, p1 in (("getClass", "getName"), ("getClass", "getCanonicalName")):
        try:
            return _safe(getattr(getattr(o, p0)(), p1)())
        except Exception:
            pass
    try:
        return _safe(type(o).__name__)
    except Exception:
        pass
    return "<unknown-class>"


def _get_decompiler(cu):
    """ICodeUnit -> IDecompilerUnit（DEX 反编译器）。"""
    for m in ("getDecompiler", "getDecompilerUnit"):
        try:
            if hasattr(cu, m):
                d = getattr(cu, m)()
                if d is not None:
                    return d
        except Exception:
            pass
    return None


def _unpack_counts(up):
    """IGenericUnpacker 的 recovered 计数。"""
    out = {}
    for m in ("getRecoveredDexHashes", "getRecoveredSoHashes",
              "getRecoveredArscHashes", "getRecoveredAssetHashes"):
        try:
            out[m.replace("getRecovered", "").replace("Hashes", "").lower()] = \\
                len(getattr(up, m)() or [])
        except Exception:
            out[m] = None
    return out
'''

out = s.replace("\n", "\r\n") if crlf else s
io.open(P, "w", encoding="utf-8", newline="").write(out)
print("done lines=%d" % out.count("\n"))
