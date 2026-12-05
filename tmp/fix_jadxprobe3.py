# -*- coding: utf-8 -*-
"""把 JadxProbe.java 里剩下的全限定 jadx.* 用法改成 import 短名。

根因：方法参数里有 `JadxDecompiler jadx`，局部变量名 `jadx` 遮蔽了包名
`jadx.*`。声明类型的位置 javac 还能按包解析，但 `jadx.api.x.Y.method()`
这种**静态方法调用**会把首个标识符当表达式名解析到变量上，于是报
"找不到符号: 变量 api, 位置: 类 JadxDecompiler"。
唯一稳的写法是 import 之后用短名。
"""
import io

SRC = "ops/jadxdriver/JadxProbe.java"
with io.open(SRC, encoding="utf-8", newline="") as fh:
    s = fh.read()
crlf = "\r\n" in s
if crlf:
    s = s.replace("\r\n", "\n")

old = "import jadx.api.data.impl.JadxNodeRef;\n"
assert old in s
new = (old
       + "import jadx.api.metadata.annotations.VarNode;\n"
       + "import jadx.core.dex.instructions.args.SSAVar;\n"
       + "import jadx.core.dex.nodes.MethodNode;\n")
s = s.replace(old, new, 1)

pairs = [
    ("new jadx.core.utils.android.AndroidManifestParser(mf,", "new AndroidManifestParser(mf,"),
    ("jadx.core.dex.nodes.MethodNode mn = m.getMethodNode();", "MethodNode mn = m.getMethodNode();"),
    ("List<jadx.core.dex.instructions.args.SSAVar> svars = mn.getSVars();",
     "List<SSAVar> svars = mn.getSVars();"),
    ("jadx.core.dex.nodes.MethodNode mn2 =", "MethodNode mn2 ="),
    ("jadx.core.dex.instructions.args.SSAVar hit = null;", "SSAVar hit = null;"),
    ("for (jadx.core.dex.instructions.args.SSAVar v : svars) {", "for (SSAVar v : svars) {"),
    ("jadx.api.metadata.annotations.VarNode vn =", "VarNode vn ="),
    ("jadx.api.metadata.annotations.VarNode.get(mn, hit);", "VarNode.get(mn, hit);"),
    ("for (jadx.core.dex.instructions.args.SSAVar v : mn.getSVars()) {",
     "for (SSAVar v : mn.getSVars()) {"),
]
for a, b in pairs:
    assert a in s, "锚点缺失: " + a
    s = s.replace(a, b)

if crlf:
    s = s.replace("\n", "\r\n")
with io.open(SRC, "w", encoding="utf-8", newline="") as fh:
    fh.write(s)
print("ok lines=", s.count("\n") + 1)
