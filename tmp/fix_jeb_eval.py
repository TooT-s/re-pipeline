# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\jeb-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
old = '''        if args.verb == "decompiler-events" and payload.get("ok"):
            ev.assert_note("事件数", str(payload.get("count")))
            if not payload.get("count"):
                ev.assert_unknown("getGlobalDecompilationEvents",
                                  "0 条事件：该 unit 未做全局反编译，属合法空集")

        if args.verb == "analysis" and payload.get("ok"):
            ev.assert_eq(bool(bool(payload.get("decompile_all_ok"))), True, "decompileAllMethods 返回 True")
            eb = payload.get("events_before") or 0
            ea = payload.get("events_after") or 0
            ev.assert_eq(bool(ea >= eb), True, "事件数未减少（%s -> %s）" % (eb, ea))'''
new = '''        if args.verb == "decompiler-events" and payload.get("ok"):
            # 能力边界: 非 DEX 单元记 not-applicable, 不能记 pass ——
            # PE/ELF 上拿到空事件集不是"验证通过", 是这个能力不适用。
            if payload.get("applicable") is False:
                ev.assert_not_applicable("decompiler-events 适用性",
                                         payload.get("reason"))
            else:
                ev.assert_note("事件数", str(payload.get("count")))
                if not payload.get("count"):
                    ev.assert_unknown("getGlobalDecompilationEvents",
                                      "0 条事件：该 unit 未做全局反编译，属合法空集")
                else:
                    ev.assert_count(payload.get("count"), 1, "至少 1 条反编译事件")

        if args.verb == "analysis" and payload.get("ok"):
            if payload.get("applicable") is False:
                ev.assert_not_applicable("analysis 适用性", payload.get("reason"))
            else:
                ev.assert_eq(bool(bool(payload.get("decompile_all_ok"))), True,
                             "decompileAllMethods 返回 True")
                eb = payload.get("events_before") or 0
                ea = payload.get("events_after") or 0
                ev.assert_eq(bool(ea >= eb), True,
                             "事件数未减少（%s -> %s）" % (eb, ea))'''
o = old.replace("\n", nl); n = new.replace("\n", nl)
if o not in s:
    print("!! MISS"); sys.exit(1)
s = s.replace(o, n, 1)
try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK jeb-batch evaluate")
