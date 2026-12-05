# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\jebdriver\JebProbe.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
helper = '''def _ev_payload(d):
    """DexDecompilerEvent.getData() -> 可序列化载荷。

    实测 17sui/target.apk 的载荷有两种: Jython `str`(unicode) 与
    `array('b')`(Jython 的 byte[])。旧代码写 `bytes(...).hex()`, 而
    Python 2 的 bytes 没有 .hex() —— AttributeError 被 except 吞掉后
    退回 str(d), 于是 296 条 DECRYPTED_BYTES 全变成字面量 "array('b')",
    字节级反混淆情报直接丢失。
    """
    if d is None:
        return None
    if isinstance(d, str):
        return d
    try:
        import binascii
        return binascii.hexlify("".join(chr(b & 0xFF) for b in d))
    except Exception:
        pass
    try:
        return _safe(d)
    except Exception:
        return None


'''
anchor = "def _ev_type_name(e):"
a = anchor.replace("\n", nl)
if a not in s:
    print("!! MISS anchor"); sys.exit(1)
s = s.replace(a, helper.replace("\n", nl) + a, 1)
# 把 decompiler-events 里的内联转换换成 helper
old = '''                                    try:
                                        d = e.getData()
                                        if d is not None:
                                            raw = _cls(d)
                                            if isinstance(d, str):
                                                data = d
                                            else:
                                                # byte[] -> hex, 其余走 toString
                                                try:
                                                    data = bytes(
                                                        (b & 0xFF) for b in d
                                                    ).hex()
                                                except Exception:
                                                    data = _safe(d)
                                    except Exception:
                                        pass'''
new = '''                                    try:
                                        d = e.getData()
                                        if d is not None:
                                            raw = _cls(d)
                                            data = _ev_payload(d)
                                    except Exception:
                                        pass'''
o = old.replace("\n", nl); n = new.replace("\n", nl)
if o in s:
    s = s.replace(o, n, 1); print("OK swap to _ev_payload")
else:
    print("!! MISS inline block (maybe already swapped)")
try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("written")
