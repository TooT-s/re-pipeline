# -*- coding: utf-8 -*-
"""删 1007..1129 的重复旧块 + 补 _cls/_get_decompiler/_unpack_counts helper。"""
import io

P = "ops/jebdriver/JebProbe.py"
raw = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in raw
s = raw.replace("\r\n", "\n") if crlf else raw
lines = s.split("\n")

# 找旧块起止：从 "                    elif verb == \"add-dex\":" 第二次出现 到 "                    elif verb == \"save\":" 段的 pass 之后
idx = [i for i, l in enumerate(lines) if l.strip() == 'elif verb == "add-dex":']
assert len(idx) == 2, "expect 2 add-dex, got %d" % len(idx)
start = idx[1]            # 1-based 1008 -> index 1007
# 结束：找到老的 "elif verb == \"save\":" 之后的第一行 '"                        pass"'
end = None
for i in range(start, len(lines)):
    if lines[i].strip() == 'elif verb == "save":':
        # 往下找 pass
        for k in range(i, min(i + 6, len(lines))):
            if lines[k].strip() == "pass":
                end = k + 1
                break
        break
assert end is not None, "end not found"
print("deleting lines %d..%d" % (start + 1, end))
del lines[start:end]

s = "\n".join(lines)

# 补 helper（放在 _has_attr 之后）
anchor = '''def _has_attr(o, a):'''
assert anchor in s
if "def _get_decompiler(" not in s:
    # 在文件末尾追加更安全
    s = s.rstrip("\n") + '''


def _cls(o):
    """防御式取类名：getClass().getName() 在部分 IUnit 上会抛 TypeError。"""
    for path in (("getClass", "getName"), ("getClass", "getCanonicalName")):
        try:
            p0, p1 = path
            return _safe(getattr(getattr(o, p0)(), p1)())
        except Exception:
            pass
    try:
        return _safe(type(o).__name__)
    except Exception:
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
