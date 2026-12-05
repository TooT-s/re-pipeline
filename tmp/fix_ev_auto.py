# -*- coding: utf-8 -*-
"""decompiler-events 自触发: 事件只在 decompileAllMethods 时产生, 单独调用恒空。"""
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
# 在取事件之前先跑一遍全局反编译（仅当当前为空且调用方没关掉）
ok &= rep(
'''                            evs = list(dec.getGlobalDecompilationEvents() or [])
                            out = []''',
'''                            evs = list(dec.getGlobalDecompilationEvents() or [])
                            # 事件只在 decompileAllMethods 执行时才会被记录 ——
                            # 刚打开的 unit 事件集恒空。旧实现直接读, 于是
                            # `decompiler-events` 单独调用永远是 0 条, 而
                            # `analysis` 能报 1568 条: 同一个 API 两种结果,
                            # 差别只在谁先跑了反编译。这里补上触发, 并如实记录
                            # 是"自触发得到"还是"沿用已有"。
                            p["events_pre"] = len(evs)
                            p["triggered"] = False
                            if not evs and os.getenv("JEB_NO_TRIGGER") != "1":
                                try:
                                    _dctx = DecompilationContext(
                                        DecompilationOptions.Builder
                                        .newInstance().flags(315).build())
                                    p["trigger_ok"] = bool(
                                        dec.decompileAllMethods(_dctx))
                                    evs = list(
                                        dec.getGlobalDecompilationEvents() or [])
                                    p["triggered"] = True
                                except Exception as _ex:
                                    p["trigger_error"] = str(_ex)[:200]
                            p["events_total"] = len(evs)
                            out = []''',
"auto-trigger decompileAllMethods")

if ok:
    try: ast.parse(s)
    except SyntaxError as e:
        print("!! SYNTAX", e); sys.exit(1)
    io.open(P, "w", encoding="utf-8", newline="").write(s)
    print("written")
sys.exit(0 if ok else 1)
