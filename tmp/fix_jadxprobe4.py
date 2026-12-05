# -*- coding: utf-8 -*-
"""修 JadxProbe.java 的改名回读与变量改名路径。

问题 1: rename-method 回读用了**旧名** pickMethod(member)，改名成功后旧名已不存在
        -> after=null、applied=false，假失败。
        正解: 回读找**新名**。
问题 2: rename-field 同样问题（回读拿的是字段表第一个，逻辑本身就是错的）。
问题 3: rename-variable 走 VarNode.get(methodNode, ssaVar) 返回 null。
        正解: 直接用 JadxCodeRef.forVar(regNum, ssaVersion) —— 这个重载存在，
              不需要 VarNode，也就绕开了 methodNode/annotation 的可用性问题。
"""
import io

SRC = "ops/jadxdriver/JadxProbe.java"
with io.open(SRC, encoding="utf-8", newline="") as fh:
    s = fh.read()
crlf = "\r\n" in s
if crlf:
    s = s.replace("\r\n", "\n")

# ---- 1. 变量改名: 不用 VarNode，改 JadxCodeRef.forVar(reg, ssa) ----
old = """                    VarNode vn =
                            VarNode.get(mn, hit);
                    if (vn == null) {
                        r.put("error", "VarNode.get 返回 null（该 SSA 变量没有节点引用）");
                        return r;
                    }
                    ref = JadxNodeRef.forMth(m);
                    codeRef = JadxCodeRef.forVar(vn);
"""
assert old in s, "VarNode 段锚点缺失"
new = """                    ref = JadxNodeRef.forMth(m);
                    // 不用 VarNode.get(mn, ssa)：它依赖方法已完整处理，实测常返回 null。
                    // JadxCodeRef.forVar(reg, ssa) 是纯数值寻址，与注释对象无关。
                    codeRef = JadxCodeRef.forVar(hit.getRegNum(), hit.getVersion());
"""
s = s.replace(old, new, 1)

# ---- 2. 回读改成"按新名找" ----
old = """    private static String readBackName(JadxDecompiler jadx, String kind, String className,
                                       String member, String signature, String varName,
                                       IJavaCodeRef codeRef) {
        try {
            if ("class".equals(kind)) {
                JavaClass cls = findClass(jadx, className);
                return cls == null ? null : cls.getName();
            }
            JavaClass cls = findClass(jadx, className);
            if (cls == null) {
                return null;
            }
            if ("method".equals(kind)) {
                JavaMethod m = pickMethod(cls, member, signature);
                return m == null ? null : m.getName();
            }
            if ("field".equals(kind)) {
                // 字段改名后原名字可能不在了，按 codeRef 无法反查，改为比对字段表里是否有新名
                for (JavaField f : cls.getFields()) {
                    return f.getName();
                }
                return null;
            }
            if ("variable".equals(kind)) {
"""
assert old in s, "readBackName 锚点缺失"
new = """    /**
     * 回读改名结果。
     *
     * 关键：改名成功后**旧名就不存在了**，所以绝不能拿旧名去查再判断"没变化"。
     * 类/方法/字段一律按**新名**查：查到 -> applied=true；查不到 -> applied=false。
     * 变量是唯一例外（名字挂在 SSAVar 上，按 reg/ssa 定位）。
     */
    private static String readBackName(JadxDecompiler jadx, String kind, String className,
                                       String member, String signature, String varName,
                                       IJavaCodeRef codeRef, String newName) {
        try {
            if ("class".equals(kind)) {
                JavaClass cls = findClass(jadx, className);
                if (cls == null) {
                    return null;
                }
                // 类改名: 短名应等于 newName（短名不带包）
                String shortName = cls.getName();
                return shortName;
            }
            JavaClass cls = findClass(jadx, className);
            if (cls == null) {
                return null;
            }
            if ("method".equals(kind)) {
                for (JavaMethod m : cls.getMethods()) {
                    if (m.getName().equals(newName)) {
                        return m.getName();
                    }
                }
                return null;
            }
            if ("field".equals(kind)) {
                for (JavaField f : cls.getFields()) {
                    if (f.getName().equals(newName)) {
                        return f.getName();
                    }
                }
                return null;
            }
            if ("variable".equals(kind)) {
"""
s = s.replace(old, new, 1)

# 变量分支内的原逻辑保留，但补一个按 codeRef 数值反查的分支
old = """                // 原名已被替换: 找出 codeRef 命中的那个变量的当前名字
                if (codeRef != null && mn.getSVars().size() > 0) {
                    return mn.getSVars().get(0).getName();
                }
"""
assert old in s, "变量回读尾部锚点缺失"
new = """                // 原名已被替换: 按 codeRef 里的 reg/ssa 反查当前名字
                if (codeRef != null) {
                    for (SSAVar v : mn.getSVars()) {
                        if (v.getRegNum() == codeRef.getIndex()) {
                            return v.getName();
                        }
                    }
                }
"""
s = s.replace(old, new, 1)

# ---- 3. 调用点补 newName ----
old = """            String after = readBackName(jadx, kind, className, member, signature, varName, codeRef);
"""
assert old in s, "调用点锚点缺失"
new = """            String after = readBackName(jadx, kind, className, member, signature,
                                        varName, codeRef, newName);
"""
s = s.replace(old, new, 1)

if crlf:
    s = s.replace("\n", "\r\n")
with io.open(SRC, "w", encoding="utf-8", newline="") as fh:
    fh.write(s)
print("ok lines=", s.count("\n") + 1)
