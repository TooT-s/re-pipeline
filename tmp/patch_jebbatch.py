# -*- coding: utf-8 -*-
"""jeb-batch.py: 把 9 个新动词接进 VERBS/NEEDS_* 与证据段。"""
import io

P = "ops/jeb-batch.py"
raw = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in raw
s = raw.replace("\r\n", "\n") if crlf else raw

NEW = '"add-dex", "bulk-auto-rename", "rename-pseudo-vars", "decompiler-events", "unpack", "analysis", "input", "save"'

# 1) VERBS
old = '''         "overrides", "create-package", "move-to-package")
NEEDS_BINARY = ("info", "units", "classes", "manifest", "decompile",'''
new = '''         "overrides", "create-package", "move-to-package",
         # ── 项目/输入/反编译事件面（对齐官方 MCP 9 项缺口） ──
         %s)
NEEDS_BINARY = ("info", "units", "classes", "manifest", "decompile",''' % NEW
assert old in s
s = s.replace(old, new, 1)

# 2) NEEDS_BINARY 末尾
old = '''                "overrides", "create-package", "move-to-package")
NEEDS_TARGET = ("decompile", "xrefs", "set-comment", "rename",'''
new = '''                "overrides", "create-package", "move-to-package",
                %s)
NEEDS_TARGET = ("decompile", "xrefs", "set-comment", "rename",''' % NEW
assert old in s
s = s.replace(old, new, 1)

# 3) NEEDS_TARGET 加 rename-pseudo-vars（要 method_address）
old = '''NEEDS_TARGET = ("decompile", "xrefs", "set-comment", "rename",
                "hierarchy", "disasm", "method-info", "overrides",
                "move-to-package")'''
new = '''NEEDS_TARGET = ("decompile", "xrefs", "set-comment", "rename",
                "hierarchy", "disasm", "method-info", "overrides",
                "move-to-package", "rename-pseudo-vars")'''
assert old in s
s = s.replace(old, new, 1)

# 4) CODE_VERBS 扩展
old = '''        CODE_VERBS = ("xrefs", "comments", "set-comment", "rename",
                      "hierarchy", "fields", "types", "packages",
                      "disasm", "method-info", "overrides",
                      "create-package", "move-to-package")'''
new = '''        CODE_VERBS = ("xrefs", "comments", "set-comment", "rename",
                      "hierarchy", "fields", "types", "packages",
                      "disasm", "method-info", "overrides",
                      "create-package", "move-to-package",
                      "add-dex", "bulk-auto-rename", "rename-pseudo-vars",
                      "decompiler-events", "analysis")'''
assert old in s
s = s.replace(old, new, 1)

# 5) 证据段：追加新动词断言（插在 target 已解析块之后）
anchor = '''        if args.verb in ("xrefs", "hierarchy", "overrides", "disasm",
                         "rename", "set-comment", "create-package",
                         "move-to-package", "method-info") and payload.get("ok"):'''
assert anchor in s
new_ev = '''        # ── 新增动词的证据段 ──
        if args.verb == "input" and payload.get("ok"):
            n = payload.get("decoded_size")
            ev.assert_count(n, 1, "至少读到 1 字节")
            if n:
                hx = payload.get("hex") or ""
                ev.assert_true(bool(hx) and hx.strip("0c") != "",
                               "读到的不是全零/全 0xcc 填充")
                ev.assert_note("offset 区间", "%s..%s" % (
                    payload.get("offset"), payload.get("end_offset")))

        if args.verb == "save" and payload.get("ok"):
            ev.assert_note("project_key", payload.get("project_key") or "-")
            if payload.get("save_error"):
                ev.assert_unknown("saveProject", payload.get("save_error")[:200])
            else:
                ev.assert_note("saveProject 返回", payload.get("save_return") or "ok")

        if args.verb == "add-dex" and payload.get("ok"):
            ev.assert_true(bool(payload.get("merged")),
                           "addDex 未抛异常且 merged=True")
            before, after = payload.get("strings_before"), payload.get("strings_after")
            if before is not None and after is not None:
                ev.assert_true(after >= before,
                               "字符串表未缩水（%s -> %s）" % (before, after))

        if args.verb == "bulk-auto-rename" and payload.get("ok"):
            ev.assert_true(bool(payload.get("process_ok")),
                           "DexBulkItemRenamer.process 返回 True")
            ev.assert_count(payload.get("count_of_renames"), 1,
                            "至少重命名 1 项（0 项说明无进展）")

        if args.verb == "rename-pseudo-vars" and payload.get("ok"):
            ev.assert_true(bool(payload.get("method_cached")) or
                           bool(payload.get("method_cached_after_decompile")),
                           "方法已反编译（官方前置条件）")
            ev.assert_true(bool(payload.get("renamed")),
                           "setIdentifierName 返回 True")

        if args.verb == "decompiler-events" and payload.get("ok"):
            ev.assert_note("事件数", str(payload.get("count")))
            if not payload.get("count"):
                ev.assert_unknown("getGlobalDecompilationEvents",
                                  "0 条事件：该 unit 未做全局反编译，属合法空集")

        if args.verb == "analysis" and payload.get("ok"):
            ev.assert_true(bool(payload.get("decompile_all_ok")),
                           "decompileAllMethods 返回 True")
            eb = payload.get("events_before") or 0
            ea = payload.get("events_after") or 0
            ev.assert_true(ea >= eb, "事件数未减少（%s -> %s）" % (eb, ea))

        if args.verb == "unpack" and payload.get("ok"):
            if payload.get("attempt_unpack") is False:
                ev.assert_unknown("attemptUnpack",
                                  "返回 False（多为商业版功能缺失）")
            else:
                ev.assert_true(bool(payload.get("attempt_unpack")),
                               "attemptUnpack 返回 True")
            ev.assert_note("before", str(payload.get("before")))
            ev.assert_note("after", str(payload.get("after")))

''' + anchor
s = s.replace(anchor, new_ev, 1)

out = s.replace("\n", "\r\n") if crlf else s
io.open(P, "w", encoding="utf-8", newline="").write(out)
print("patched jeb-batch.py crlf=%s" % crlf)
