# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
helper = '''def _as_int(v):
    """纯字面量转 int（0x 十六进制 / 十进制 / int 直通），**不做符号解析**。

    与 _addr(bv, v) 的分工：需要 bv 去查符号时用 _addr；只想要个字面地址时用
    这个 —— 新加的 expr / refs-from / tags 三个动词都只需要字面量，而
    _addr 会先把 "notepad+0x10" 当符号名去查，反而不对。
    """
    if v is None:
        return None
    if isinstance(v, int):
        return v
    t = str(v).strip()
    if not t:
        return None
    try:
        return int(t, 16) if t.lower().startswith("0x") else int(t)
    except ValueError:
        return None


'''
anchor = "def _resolve(bv, target):"
a = anchor.replace("\n", nl)
if a not in s:
    print("!! MISS"); sys.exit(1)
s = s.replace(a, helper.replace("\n", nl) + a, 1)
try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK _as_int")
