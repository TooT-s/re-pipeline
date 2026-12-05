# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\jebdriver\JebProbe.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
ok = True
def rep(old, new, tag):
    global s
    o = old.replace("\n", nl); n = new.replace("\n", nl)
    if o not in s:
        print("!! MISS", tag); return False
    s = s.replace(o, n, 1); print("OK", tag); return True

# ---- 修 ① 返回值类型: LinkedHashSet 不可下标, 必须 list() + 迭代 ----
ok &= rep(
'''                            p["applicable"] = True
                            evs = dec.getGlobalDecompilationEvents() or []
                            out = []
                            for i in range(len(evs)):
                                try:
                                    e = evs[i]
                                    tname = _safe(e.getType().toString())''',
'''                            p["applicable"] = True
                            # getGlobalDecompilationEvents() 返回 java.util.LinkedHashSet
                            # 而不是 List —— 旧写法的 `evs[i]` 抛
                            # TypeError: 'java.util.LinkedHashSet' object is
                            # unsubscriptable, 而外层 `except: pass` 把它吞成
                            # "0 条事件"。实测 17sui/target.apk 有 1629 条事件
                            # 全被静默丢弃。必须 list() 化后迭代。
                            evs = list(dec.getGlobalDecompilationEvents() or [])
                            out = []
                            for e in evs:
                                try:
                                    tname = _ev_type_name(e)''',
"events: set->list iteration + type name helper")

ok &= rep(
'''                                try:
                                    e = evs[i]
                                    tname = _ev_type_name(e)''',
'''                                try:
                                    e = evs[i]
                                    tname = _ev_type_name(e)''',
"noop-check")

# 去掉旧 limit 判断里的 i（已无 i）
ok &= rep(
'''                                except Exception:
                                    pass
                                if limit and len(out) >= limit:
                                    break
                            p["count"] = len(out)''',
'''                                except Exception:
                                    pass
                                if limit and len(out) >= limit:
                                    break
                            p["count"] = len(out)''',
"noop2")

# ---- 修 ③ 新增 _ev_type_name: Jython 下 str(enum) 不工作, 依次试 name/toString ----
helper = '''def _ev_type_name(e):
    """DexDecompilerEvent -> 类型名。

    Jython 下 `str(enum)` 返回 "?"(实测 1586 条全成 ?), `repr` 同样不给名字,
    但 `.name()` 与 `.toString()` 都正常返回 DECRYPTED_STRING 这类常量名。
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
    print("OK _ev_type_name helper")

# ---- 修 histogram: 同样不可下标 ----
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
"histogram: iterate set + type name helper")

if ok:
    try: ast.parse(s)
    except SyntaxError as e:
        print("!! SYNTAX", e); sys.exit(1)
    io.open(P, "w", encoding="utf-8", newline="").write(s)
    print("written")
sys.exit(0 if ok else 1)
