# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\jebdriver\JebProbe.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
old = '''                    elif verb == "analysis":
                        dec = _get_decompiler(cu)
                        if dec is None:
                            raise ValueError(u"没有可用的 decompiler")
                        if not _has_attr(dec, "getGlobalDecompilationEvents"):
                            p["applicable"] = False
                            p["reason"] = (u"analysis 需要 DEX 反编译器"
                                           u"(IDexDecompilerUnit)；当前是 %s"
                                           % _cls(dec))
                            p["ok"] = True
                            limit = 0
                        dctx = DecompilationContext(
                            DecompilationOptions.Builder.newInstance()
                            .flags(315).build())
                        try:
                            p["events_before"] = len(
                                dec.getGlobalDecompilationEvents() or [])
                        except Exception:
                            p["events_before"] = 0
                        okr = dec.decompileAllMethods(dctx)
                        p["decompile_all_ok"] = bool(okr)
                        try:
                            p["events_after"] = len(
                                dec.getGlobalDecompilationEvents() or [])
                        except Exception:
                            p["events_after"] = 0
                        p["ok"] = True'''
new = '''                    elif verb == "analysis":
                        dec = _get_decompiler(cu)
                        if dec is None:
                            raise ValueError(u"没有可用的 decompiler")
                        # 能力边界同上: 事件集合是 DEX 专有。这里是**提前返回**,
                        # 不能只置 applicable=False 就往下走 —— 旧写法会让
                        # decompileAllMethods 接着抛异常, 边界判断等于没做。
                        if not _has_attr(dec, "getGlobalDecompilationEvents"):
                            p["applicable"] = False
                            p["reason"] = (u"analysis 需要 DEX 反编译器"
                                           u"(IDexDecompilerUnit)；当前是 %s"
                                           % _cls(dec))
                            p["ok"] = True
                        else:
                            p["applicable"] = True
                            dctx = DecompilationContext(
                                DecompilationOptions.Builder.newInstance()
                                .flags(315).build())
                            try:
                                p["events_before"] = len(
                                    dec.getGlobalDecompilationEvents() or [])
                            except Exception:
                                p["events_before"] = 0
                            okr = dec.decompileAllMethods(dctx)
                            p["decompile_all_ok"] = bool(okr)
                            try:
                                evs = dec.getGlobalDecompilationEvents() or []
                                p["events_after"] = len(evs)
                                p["event_types"] = _ev_type_histogram(evs)
                            except Exception:
                                p["events_after"] = 0
                            p["ok"] = True'''
o = old.replace("\n", nl); n = new.replace("\n", nl)
if o not in s:
    print("!! MISS analysis block"); sys.exit(1)
s = s.replace(o, n, 1)

# 追加 _ev_type_histogram helper（放在 _get_decompiler 之前）
helper = '''def _ev_type_histogram(evs):
    """DexDecompilerEvent 列表 -> {type: count}。反混淆战果的一眼概览。"""
    out = {}
    try:
        for i in range(len(evs)):
            try:
                t = _safe(evs[i].getType().toString()) or "?"
            except Exception:
                t = "?"
            out[t] = out.get(t, 0) + 1
    except Exception:
        pass
    return out


'''
anchor = "def _get_decompiler(cu):"
a = anchor.replace("\n", nl)
if a not in s:
    print("!! MISS anchor"); sys.exit(1)
s = s.replace(a, helper.replace("\n", nl) + a, 1)

try:
    ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK analysis block + _ev_type_histogram")
