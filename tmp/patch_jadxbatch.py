# -*- coding: utf-8 -*-
"""把 JADX 13 个缺口接进 ops/jadx-batch.py 的命令行与证据层。

改动四处：
  1. SEMANTIC_QUERIES 扩到 18 个
  2. run_semantic 透传新增开关（--kind/--new-name/--class/--signature/--var/--reg/--ssa/--only-exported/--filter）
  3. cmd_semantic 增加每个新动词自己的判据（"跑完了"不是证据）
  4. VERBS / NEEDS_TARGET / argparse 补上新动词与新参数
"""
import io
import re

SRC = "ops/jadx-batch.py"
with io.open(SRC, encoding="utf-8", newline="") as fh:
    s = fh.read()
crlf = "\r\n" in s
if crlf:
    s = s.replace("\r\n", "\n")

# ---------- 1. SEMANTIC_QUERIES ----------
old = '''SEMANTIC_QUERIES = {
    "semantics": "info",
    "xrefs": "xrefs",
    "members": "members",
    "method": "method",
    "packages": "packages",
}
'''
assert old in s, "SEMANTIC_QUERIES 锚点缺失"
new = '''SEMANTIC_QUERIES = {
    "semantics": "info",
    "xrefs": "xrefs",
    "members": "members",
    "method": "method",
    "packages": "packages",
    # ---- 对位官方 jadx-ai-mcp 的 13 个工具 ----
    # 资源/清单面: 官方走 HTTP 端点读 jadx.gui.JadxWrapper, 我们直接读 jadx.api
    "manifest": "manifest",
    "components": "components",
    "resources": "resources",
    "resource": "resource",
    # 类面
    "smali": "smali",
    "app-classes": "app-classes",
    "app-code": "app-code",
    "main-activity": "main-activity",
    # 改名面: 官方发 NodeRenamedByUser 事件, 无 GUI 时等价物是 ICodeData + reloadCodeData
    "rename-class": "rename-class",
    "rename-method": "rename-method",
    "rename-field": "rename-field",
    "rename-package": "rename-package",
    "rename-variable": "rename-variable",
}

# 这些动词把 <target> 交给 JadxProbe 当定位依据；其余用一个固定串占位。
TARGET_QUERIES = ("xrefs", "members", "method", "resource", "smali",
                  "rename-class", "rename-method", "rename-field",
                  "rename-package", "rename-variable")

# 所有改名动词共用一个 handler，判据也共用一份"回读"逻辑。
RENAME_MODES = ("rename-class", "rename-method", "rename-field",
                "rename-package", "rename-variable")
'''
s = s.replace(old, new, 1)

# ---------- 2. run_semantic 透传新开关 ----------
old = '''    if target:
        argv += ["--target", target]
    if args.limit:
        argv += ["--limit", str(args.limit)]
    if args.min_len:
        argv += ["--min-length", str(args.min_len)]
    if args.deobf:
        argv += ["--deobf", "yes"]
'''
assert old in s, "run_semantic argv 锚点缺失"
new = '''    if target:
        argv += ["--target", target]
    if args.limit:
        argv += ["--limit", str(args.limit)]
    if args.min_len:
        argv += ["--min-length", str(args.min_len)]
    if args.deobf:
        argv += ["--deobf", "yes"]
    # 缺口动词的专属开关; JadxProbe 只取它认识的键, 多传无害。
    if getattr(args, "filter", ""):
        argv += ["--filter", args.filter]
    if getattr(args, "kind", ""):
        argv += ["--kind", args.kind]
    if getattr(args, "only_exported", False):
        argv += ["--only-exported", "yes"]
    if getattr(args, "new_name", ""):
        argv += ["--new-name", args.new_name]
    if getattr(args, "class_name", ""):
        argv += ["--class", args.class_name]
    if getattr(args, "signature", ""):
        argv += ["--signature", args.signature]
    if getattr(args, "var", ""):
        argv += ["--var", args.var]
    if getattr(args, "reg", ""):
        argv += ["--reg", args.reg]
    if getattr(args, "ssa", ""):
        argv += ["--ssa", args.ssa]
'''
s = s.replace(old, new, 1)

# ---------- 3. cmd_semantic 新判据 ----------
old = '''    elif args.mode == "packages":
        ev.assert_count(payload.get("package_count"), 1, "包数 >= 1")
        ev.cap(payload.get("package_count"))
    return payload
'''
assert old in s, "cmd_semantic 尾部锚点缺失"
new = '''    elif args.mode == "packages":
        ev.assert_count(payload.get("package_count"), 1, "包数 >= 1")
        ev.cap(payload.get("package_count"))
    else:
        _judge_gap_mode(args.mode, payload, ev)
    return payload


def _judge_gap_mode(mode, payload, ev):
    """13 个缺口动词各自"拿到了什么"的判据。

    统一纪律：
      - 报错就是 unknown，不是 fail —— 输入里没有这条信息不算驱动有问题；
      - 常量/清单类断言下限，不假装有内容；
      - 改名类只认 **read-back**，reload 不抛异常不算改名成功。
    """
    if payload.get("error"):
        ev.assert_unknown("%s 可完成" % mode, payload["error"])
        return

    if mode == "manifest":
        ev.assert_count(payload.get("chars"), 40, "manifest 文本 >= 40 字符")
        ev.cap(payload.get("chars"))
        ev.assert_eq((payload.get("content") or "").lstrip().startswith("<"),
                     True, "manifest 以 XML 起始")
    elif mode == "components":
        ev.cap(payload.get("component_total"))
        ev.assert_note("导出组件数", payload.get("exported_total"))
        # 组件总数为 0 是合法结论（某些 APK 只声明 activity-alias）；
        # 但既然解析成功，就必须能说出类型。
        ev.assert_nonempty(payload.get("type"), "解析出组件类型")
    elif mode == "resources":
        ev.assert_count(payload.get("resource_file_count"), 1, "资源文件数 >= 1")
        ev.cap(payload.get("resource_file_count"))
        ev.assert_note("arsc 子项数", payload.get("arsc_subfile_count"))
    elif mode == "resource":
        ev.assert_nonempty(payload.get("type"), "识别出资源类型")
        if payload.get("type") == "resource/text":
            ev.assert_count(payload.get("chars"), 1, "文本资源 >= 1 字符")
        else:
            ev.assert_note("二进制资源字节数", payload.get("bytes"))
    elif mode == "smali":
        ev.assert_count(payload.get("chars"), 50, "smali >= 50 字符")
        ev.assert_count(payload.get("lines"), 2, "smali >= 2 行")
        ev.cap(payload.get("lines"))
        ev.assert_eq((payload.get("smali") or "").lstrip().startswith(".class"),
                     True, "smali 以 .class 指令起始")
    elif mode == "app-classes":
        ev.assert_nonempty(payload.get("package"), "manifest 里有 package")
        ev.cap(payload.get("matched"))
        ev.assert_count(payload.get("matched"), 1, "包下类数 >= 1")
    elif mode == "app-code":
        ev.assert_nonempty(payload.get("package"), "manifest 里有 package")
        ev.cap(payload.get("matched"))
        classes = payload.get("classes") or []
        ev.assert_count(len(classes), 1, "返回了类的源码")
        if classes:
            body = classes[0].get("content") or ""
            ev.assert_count(len(body), 20, "首个类源码 >= 20 字符")
    elif mode == "main-activity":
        ev.assert_nonempty(payload.get("main_activity"), "找到启动 Activity")
        if payload.get("class"):
            ev.assert_count(len(payload.get("code") or ""), 20,
                            "启动 Activity 源码 >= 20 字符")
        else:
            ev.assert_note("note", payload.get("note"))
    elif mode in RENAME_MODES:
        # 唯一可信判据：改完之后重新读到的名字等于新名字。
        ev.assert_eq(payload.get("applied"), True, "改名已体现在回读结果里")
        ev.assert_note("before", payload.get("before"))
        ev.assert_note("after", payload.get("after"))
        ev.assert_note("new_name", payload.get("new_name"))
    else:
        ev.assert_note("payload_keys", len(payload))
'''
s = s.replace(old, new, 1)

# ---------- 4a. VERBS / NEEDS_TARGET ----------
old = '''VERBS = ("version", "decompile", "single", "info", "strings", "search",
         "plugins", "script",
         # JVM 语义层: CLI 拿不到的能力, 走 jadx.api + JadxProbe.class
         "semantics", "xrefs", "members", "method", "packages")
NEEDS_TARGET = ("single", "search", "xrefs", "members", "method")
'''
assert old in s, "VERBS 锚点缺失"
new = '''VERBS = ("version", "decompile", "single", "info", "strings", "search",
         "plugins", "script",
         # JVM 语义层: CLI 拿不到的能力, 走 jadx.api + JadxProbe.class
         "semantics", "xrefs", "members", "method", "packages",
         # 对位官方 jadx-ai-mcp 的 13 个工具
         "manifest", "components", "resources", "resource",
         "smali", "app-classes", "app-code", "main-activity",
         "rename-class", "rename-method", "rename-field",
         "rename-package", "rename-variable")
NEEDS_TARGET = ("single", "search", "xrefs", "members", "method",
                "resource", "smali", "rename-class", "rename-method",
                "rename-field", "rename-package", "rename-variable")
'''
s = s.replace(old, new, 1)

# ---------- 4b. argparse ----------
old = '''    ap.add_argument("--script-arg", action="append", default=[], metavar="K=V")
'''
assert old in s, "argparse 锚点缺失"
new = '''    ap.add_argument("--script-arg", action="append", default=[], metavar="K=V")
    # ---- 缺口动词的专属开关（对齐官方 jadx-ai-mcp 的 query 参数名）----
    ap.add_argument("--kind", default="", help="components: activity/service/receiver/provider")
    ap.add_argument("--only-exported", action="store_true",
                    help="components: 只回 exported=true 的组件")
    ap.add_argument("--new-name", default="", help="rename-*: 新名字")
    ap.add_argument("--class-name", dest="class_name", default="",
                    help="rename-method/field/variable: 所属类全名")
    ap.add_argument("--signature", default="", help="rename-method: 参数签名，用于重载消歧")
    ap.add_argument("--var", default="", help="rename-variable: 原变量名")
    ap.add_argument("--reg", default="", help="rename-variable: 寄存器号，用于消歧")
    ap.add_argument("--ssa", default="", help="rename-variable: SSA 版本号，用于消歧")
'''
s = s.replace(old, new, 1)

# ---------- 4c. target 选取 ----------
old = '''    target = args.target if args.mode in ("xrefs", "members", "method") else ""
'''
assert old in s, "target 选取锚点缺失"
new = '''    target = args.target if args.mode in TARGET_QUERIES else ""
'''
s = s.replace(old, new, 1)

# ---------- 4d. handlers ----------
old = '''                "semantics": cmd_semantic, "xrefs": cmd_semantic,
                "members": cmd_semantic, "method": cmd_semantic,
                "packages": cmd_semantic}
'''
assert old in s, "handlers 锚点缺失"
new = '''                "semantics": cmd_semantic, "xrefs": cmd_semantic,
                "members": cmd_semantic, "method": cmd_semantic,
                "packages": cmd_semantic,
                "manifest": cmd_semantic, "components": cmd_semantic,
                "resources": cmd_semantic, "resource": cmd_semantic,
                "smali": cmd_semantic, "app-classes": cmd_semantic,
                "app-code": cmd_semantic, "main-activity": cmd_semantic,
                "rename-class": cmd_semantic, "rename-method": cmd_semantic,
                "rename-field": cmd_semantic, "rename-package": cmd_semantic,
                "rename-variable": cmd_semantic}
'''
s = s.replace(old, new, 1)

if crlf:
    s = s.replace("\n", "\r\n")
with io.open(SRC, "w", encoding="utf-8", newline="") as fh:
    fh.write(s)

import ast
ast.parse(s.replace("\r\n", "\n"))
print("patched", SRC, "lines=", s.count("\n") + 1, "crlf=", crlf)
