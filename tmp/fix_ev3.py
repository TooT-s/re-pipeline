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
# 1) evs[i] -> 迭代 list(); getType().toString() -> _ev_type_name
ok &= rep(
'''                            p["applicable"] = True
                            evs = dec.getGlobalDecompilationEvents() or []
                            out = []
                            for i in range(len(evs)):
                                try:
                                    e = evs[i]
                                    tname = _safe(e.getType().toString())''',
'''                            p["applicable"] = True
                            # getGlobalDecompilationEvents() 返回
                            # java.util.LinkedHashSet, 不可下标 —— 旧写法 evs[i] 抛
                            # TypeError: 'java.util.LinkedHashSet' object is
                            # unsubscriptable, 被外层 except: pass 吞成 "0 条事件"。
                            # 实测 17sui/target.apk 有 1629 条事件全被静默丢弃。
                            evs = list(dec.getGlobalDecompilationEvents() or [])
                            out = []
                            for e in evs:
                                try:
                                    tname = _ev_type_name(e)''',
"events iteration + type name")

# 2) histogram 也修
ok &= rep(
'''    out = {}
    try:
        for i in range(len(evs)):
            try:
                t = _safe(evs[i].getType().toString()) or "?"
            except Exception:
                t = "?"
            out[t] = out.get(t, 0) + 1
    except Exception:
        pass
    return out''',
'''    out = {}
    try:
        for e in list(evs):
            t = _ev_type_name(e)
            out[t] = out.get(t, 0) + 1
    except Exception:
        pass
    return out''',
"histogram iteration")

# 3) 新增 _ev_type_name
helper = '''def _ev_type_name(e):
    """DexDecompilerEvent -> 类型名。

    Jython 下 `str(enum)` 返回 "?"(实测把 1629 条事件全统计成 ?),
    而 `.name()` 与 `.toString()` 都能正常返回 DECRYPTED_STRING 这类常量名。
    按可靠性排序逐个试, 全失败才退回 "?"。
    """
    try:
        t = e.getType()
    except Exception:
        return "?"
    for f in ("name", "toString"):
        try:
            v = getattr(t, f)()
            if v:
                return _safe(v)
        except Exception:
            pass
    try:
        return _safe(t)
    except Exception:
        return "?"


'''
anchor = "def _ev_type_histogram(evs):"
a = anchor.replace("\n", nl)
if a not in s:
    print("!! MISS histogram anchor"); ok = False
else:
    s = s.replace(a, helper.replace("\n", nl) + a, 1)
    print("OK _ev_type_name")

if ok:
    try: ast.parse(s)
    except SyntaxError as e:
        print("!! SYNTAX", e); sys.exit(1)
    io.open(P, "w", encoding="utf-8", newline="").write(s)
    print("written", len(s))
sys.exit(0 if ok else 1)
