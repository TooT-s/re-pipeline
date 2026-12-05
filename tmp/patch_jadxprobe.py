# -*- coding: utf-8 -*-
"""把 JADX 13 个缺口的实现拼进 JadxProbe.java。

拼装点有三处：imports / switch 分发 / 查询实现体。
每处都 assert 原文存在，避免静默改错位置。
"""
import io
import ast
import sys

SRC = "ops/jadxdriver/JadxProbe.java"
SECTION = "tmp/jadxgap_section.java"

with io.open(SRC, encoding="utf-8", newline="") as fh:
    s = fh.read()
crlf = "\r\n" in s
if crlf:
    s = s.replace("\r\n", "\n")

with io.open(SECTION, encoding="utf-8", newline="") as fh:
    section = fh.read().replace("\r\n", "\n")

# ---- 1. imports ----
old_imp = """import jadx.api.JavaNode;
"""
assert old_imp in s, "import 锚点不存在"
new_imp = """import jadx.api.JavaNode;
import jadx.api.ResourceFile;
import jadx.api.data.ICodeData;
import jadx.api.data.ICodeRename;
import jadx.api.data.IJavaCodeRef;
import jadx.api.data.IJavaNodeRef;
import jadx.api.data.impl.JadxCodeData;
import jadx.api.data.impl.JadxCodeRef;
import jadx.api.data.impl.JadxCodeRename;
import jadx.core.xmlgen.ResContainer;
"""
s = s.replace(old_imp, new_imp, 1)

# ---- 2. switch 分发 ----
old_sw = """                default:
                    res = q_info(jadx);
"""
assert old_sw in s, "switch 锚点不存在"
new_sw = """                case "manifest":
                    res = q_manifest(jadx);
                    break;
                case "components":
                    res = q_manifestComponent(jadx, opt.get("kind"),
                            "yes".equals(opt.get("only-exported")),
                            parseInt(opt.get("limit"), 0));
                    break;
                case "resources":
                    res = q_resources(jadx, opt.get("filter"),
                            parseInt(opt.get("limit"), 0));
                    break;
                case "resource":
                    res = q_resource(jadx, target);
                    break;
                case "smali":
                    res = q_smali(jadx, target);
                    break;
                case "app-classes":
                    res = q_appClasses(jadx, false, parseInt(opt.get("limit"), 0));
                    break;
                case "app-code":
                    res = q_appClasses(jadx, true, parseInt(opt.get("limit"), 0));
                    break;
                case "main-activity":
                    res = q_mainActivity(jadx);
                    break;
                case "rename-class":
                    res = q_rename(jadx, "class", target, null, null,
                            opt.get("new-name"), null, null, null);
                    break;
                case "rename-method":
                    res = q_rename(jadx, "method", opt.get("class"), target,
                            opt.get("signature"), opt.get("new-name"), null, null, null);
                    break;
                case "rename-field":
                    res = q_rename(jadx, "field", opt.get("class"), target, null,
                            opt.get("new-name"), null, null, null);
                    break;
                case "rename-package":
                    res = q_rename(jadx, "package", target, null, null,
                            opt.get("new-name"), null, null, null);
                    break;
                case "rename-variable":
                    res = q_rename(jadx, "variable", opt.get("class"), target, null,
                            opt.get("new-name"), opt.get("var"),
                            opt.get("reg"), opt.get("ssa"));
                    break;
                default:
                    res = q_info(jadx);
"""
s = s.replace(old_sw, new_sw, 1)

# ---- 3. 查询实现体 ----
old_marker = "    // ---------------- 小工具 ----------------"
assert old_marker in s, "小工具锚点不存在"
s = s.replace(old_marker, section + old_marker, 1)

if crlf:
    s = s.replace("\n", "\r\n")

with io.open(SRC, "w", encoding="utf-8", newline="") as fh:
    fh.write(s)

print("patched:", SRC)
print("crlf:", crlf)
print("lines:", s.count("\n") + 1)
print("queries:", s.count('case "'))
