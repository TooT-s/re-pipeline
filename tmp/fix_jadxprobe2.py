# -*- coding: utf-8 -*-
"""修正 JadxProbe.java 的两个编译错误。

1) 局部变量叫 jadx，遮蔽了包名 jadx.*  ——  必须改成 import 之后用短名。
2) getCodeNodeRef() 返回 metadata.ICodeNodeRef，而 JadxCodeRename 要 IJavaNodeRef
   ——  必须用 JadxNodeRef.forCls/forMth/forFld 这三个静态工厂。
"""
import io

SRC = "ops/jadxdriver/JadxProbe.java"
with io.open(SRC, encoding="utf-8", newline="") as fh:
    s = fh.read()
crlf = "\r\n" in s
if crlf:
    s = s.replace("\r\n", "\n")

# ---- 1. 补 import: 全限定名改成 import ----
old = "import jadx.core.xmlgen.ResContainer;\n"
assert old in s
new = ("import jadx.core.xmlgen.ResContainer;\n"
       "import jadx.core.utils.android.AndroidManifestParser;\n"
       "import jadx.core.utils.android.AppAttribute;\n"
       "import jadx.core.utils.android.ApplicationParams;\n"
       "import jadx.api.data.impl.JadxNodeRef;\n")
s = s.replace(old, new, 1)

# ---- 2. 全限定名 -> 短名（只替换调用点，不动 import 行）----
for a, b in [
    ("jadx.core.utils.android.AndroidManifestParser.getAndroidManifest",
     "AndroidManifestParser.getAndroidManifest"),
    ("jadx.core.utils.android.AndroidManifestParser parser =",
     "AndroidManifestParser parser ="),
    ("jadx.core.utils.android.AppAttribute.MAIN_ACTIVITY",
     "AppAttribute.MAIN_ACTIVITY"),
    ("jadx.core.utils.android.ApplicationParams params",
     "ApplicationParams params"),
]:
    s = s.replace(a, b)

# ---- 3. 节点引用改成 JadxNodeRef 工厂 ----
pairs = [
    ("                ref = cls.getCodeNodeRef();\n"
     "                before = cls.getName();\n"
     "                subject = cls.getFullName();\n",
     "                ref = JadxNodeRef.forCls(cls);\n"
     "                before = cls.getName();\n"
     "                subject = cls.getFullName();\n"),
    ("                    ref = m.getCodeNodeRef();\n"
     "                    before = m.getName();\n"
     "                    subject = m.getFullName();\n",
     "                    ref = JadxNodeRef.forMth(m);\n"
     "                    before = m.getName();\n"
     "                    subject = m.getFullName();\n"),
    ("                    ref = f.getCodeNodeRef();\n"
     "                    before = f.getName();\n"
     "                    subject = f.getFullName();\n",
     "                    ref = JadxNodeRef.forFld(f);\n"
     "                    before = f.getName();\n"
     "                    subject = f.getFullName();\n"),
    ("                    ref = m.getCodeNodeRef();\n"
     "                    codeRef = JadxCodeRef.forVar(vn);\n",
     "                    ref = JadxNodeRef.forMth(m);\n"
     "                    codeRef = JadxCodeRef.forVar(vn);\n"),
    ("                list.add(new JadxCodeRename(c.getCodeNodeRef(), newPkg + relative));\n",
     "                list.add(new JadxCodeRename(JadxNodeRef.forCls(c), newPkg + relative));\n"),
]
for a, b in pairs:
    assert a in s, "锚点缺失: " + a[:60]
    s = s.replace(a, b, 1)

if crlf:
    s = s.replace("\n", "\r\n")
with io.open(SRC, "w", encoding="utf-8", newline="") as fh:
    fh.write(s)
print("ok, lines=", s.count("\n") + 1)
