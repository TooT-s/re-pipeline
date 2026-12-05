# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\jebdriver\JebProbe.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
def rep(old, new, tag):
    global s
    o = old.replace("\n", nl); n = new.replace("\n", nl)
    if o not in s:
        print("!! MISS", tag); return False
    s = s.replace(o, n, 1); print("OK", tag); return True

ok = True
ok &= rep(
'''                                    try:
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
                                        pass''',
'''                                    try:
                                        d = e.getData()
                                        if d is not None:
                                            raw = _cls(d)
                                            data = _ev_payload(d)
                                    except Exception:
                                        pass''',
"decompiler-events: use _ev_payload")

# analysis 分支也补 payload 样本（便于一眼看到反混淆战果）
ok &= rep(
'''                                evs = dec.getGlobalDecompilationEvents() or []
                                p["events_after"] = len(evs)''',
'''                                evs = list(
                                    dec.getGlobalDecompilationEvents() or [])
                                p["events_after"] = len(evs)''',
"analysis: list() the set")

ok &= rep(
'''                            try:
                                evs = dec.getGlobalDecompilationEvents() or []
                                p["events_after"] = len(evs)
                                p["event_types"] = _ev_type_histogram(evs)''',
'''                            try:
                                evs = list(
                                    dec.getGlobalDecompilationEvents() or [])
                                p["events_after"] = len(evs)
                                p["event_types"] = _ev_type_histogram(evs)''',
"analysis: histogram on list")

helper = '''def _ev_payload(d):
    """DexDecompilerEvent.getData() -> 可序列化载荷。

    实测 17sui/target.apk 的载荷有 Jython `str`(unicode) 与
    `array('b')`(Jython 的 byte[]) 两种。旧代码写 `bytes(...).hex()`,
    而 Python 2 的 bytes 没有 .hex() —— AttributeError 被 except 吞掉后
    退回 str(d), 于是 DECRYPTED_BYTES 全变成字面量 "array('b')",
    296 条字节级反混淆情报直接丢失。
    """
    import binascii
    if d is None:
        return None
    if isinstance(d, str):
        return d
    # array('b') / bytearray / list[int] / bytes 统一走这里
    try:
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
    print("!! MISS anchor"); ok = False
else:
    s = s.replace(a, helper.replace("\n", nl) + a, 1)
    print("OK _ev_payload helper")

if ok:
    try: ast.parse(s)
    except SyntaxError as e:
        print("!! SYNTAX", e); sys.exit(1)
    io.open(P, "w", encoding="utf-8", newline="").write(s)
    print("written")
sys.exit(0 if ok else 1)
