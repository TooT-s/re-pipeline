# -*- coding: utf-8 -*-
"""把 5 个新 query 加进 JadxProbe.java：

  usages   —— getUsageMap + getUsePlacesFor：代码中的「谁引用了谁」精确到字符偏移。
              CLI 完全拿不到（.java 里没有这信息，只有 JVM 内存里的 JavaNode.getUseIn）。
  deps     —— getDependencies + getTotalDepsCount + getInlinedClasses + getAccessInfo
              + getJavaPackage：类级依赖图。jadx CLI 无出边分析。
  nodes-at —— getJavaNodeAtPosition / getClosestJavaNode / getEnclosingNode：
              按字符偏移反查节点。**实测 md.getNodeAt() 恒 null 而
              jadx.getJavaNodeAtPosition() 可用**，两者不等价，必须用后者。
  method-detail —— getOverrideRelatedMethods + getUnresolvedUsed + getArguments/ReturnType
                   + isConstructor + isClassInit：方法级语义（重写关系 + 未解析调用）。

每个 query 都在**首次调用时才触发 getCodeInfo()**（它会反编译整类），
避免 users 只要结构时也被迫反编译。

另外给 q_members 补齐两个已有 API 但没用的字段：access / override_count。
"""
import io

p = r"ops/jadxdriver/JadxProbe.java"
s = io.open(p, encoding="utf-8", newline="").read()
s = s.replace("\r\n", "\n")

# ── 1) 新增 import ─────────────────────────────────────────────────────
OLD_IMP = "import jadx.api.metadata.annotations.VarNode;"
NEW_IMP = ("import jadx.api.metadata.annotations.VarNode;\n"
           "import jadx.api.ICodeInfo;\n"
           "import jadx.api.metadata.ICodeAnnotation;\n"
           "import jadx.api.metadata.ICodeMetadata;\n"
           "import jadx.api.metadata.ICodeNodeRef;")
assert OLD_IMP in s
s = s.replace(OLD_IMP, NEW_IMP, 1)

# ── 2) 新增 switch 分支（插在 rename-variable 之前，保持写动词在后）────
OLD_SW = '''                case "rename-variable":'''
NEW_SW = '''                // ---- 2026-12-05 新增: jadx.api 里 26 个旧动词一个都没用到的能力 ----
                case "usages":
                    // getUsageMap 给出 {字符偏移 -> 被引用节点}, getUsePlacesFor
                    // 反向给出某节点在本类代码里出现的所有偏移。
                    res = q_usages(jadx, target, parseInt(opt.get("limit"), 50));
                    break;
                case "deps":
                    // 类级依赖图: 出边(deps) + 总数 + 内联类 + 访问修饰符 + 包
                    res = q_deps(jadx, target, parseInt(opt.get("limit"), 200));
                    break;
                case "nodes-at":
                    // 按字符偏移反查 JavaNode。**必须走 jadx.getJavaNodeAtPosition**,
                    // 实测 ICodeMetadata.getNodeAt(pos) 恒返回 null（不等价）。
                    res = q_nodesAt(jadx, target, opt.get("position"));
                    break;
                case "method-detail":
                    res = q_methodDetail(jadx, target, opt.get("name"));
                    break;
                case "rename-variable":'''
assert OLD_SW in s
s = s.replace(OLD_SW, NEW_SW, 1)

# ── 3) 追加 4 个 q_ 实现（放在 q_members 之前）──────────────────────────
OLD_QM = "    private static Map<String, Object> q_members(JadxDecompiler jadx, String target) {"
NEW_QM = r'''    /** usages：谁引用了谁，精确到字符偏移。
     *
     * 这是 jadx CLI **完全做不到** 的事：.java 产物里没有引用关系，
     * 只有 JVM 内存里的 JavaNode.getUseIn() / JavaClass.getUsageMap() 有。
     * 也是 jadx-ai-mcp 的 get_xrefs_to_* 背后的真机制。
     */
    private static Map<String, Object> q_usages(JadxDecompiler jadx, String target, int limit) {
        Map<String, Object> r = new LinkedHashMap<>();
        JavaClass cls = findClass(jadx, target);
        if (cls == null) {
            r.put("error", "找不到类: " + target);
            return r;
        }
        r.put("class", cls.getFullName());
        r.put("raw_name", safe(cls.getRawName()));

        // 1) 本类对外的引用（出边）
        List<Object> out = new ArrayList<>();
        try {
            List<JavaNode> useIn = cls.getUseIn();
            r.put("in_count", useIn == null ? 0 : useIn.size());
            if (useIn != null) {
                int n = 0;
                for (JavaNode x : useIn) {
                    if (limit > 0 && n >= limit) { r.put("in_truncated", true); break; }
                    n++;
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("kind", x.getClass().getSimpleName());
                    row.put("full", safe(x.getFullName()));
                    row.put("def_pos", x.getDefPos());
                    out.add(row);
                }
            }
        } catch (Throwable e) {
            r.put("in_error", e.getClass().getSimpleName());
        }
        r.put("in", out);

        // 2) 代码内 usage map：{偏移 -> 节点}
        try {
            ICodeInfo ci = cls.getCodeInfo();
            Map<Integer, JavaNode> um = cls.getUsageMap();
            r.put("code_chars", ci == null ? 0 : ci.getCodeStr().length());
            r.put("usage_count", um == null ? 0 : um.size());

            List<Object> rows = new ArrayList<>();
            if (um != null && !um.isEmpty()) {
                List<Integer> pos = new ArrayList<>(um.keySet());
                java.util.Collections.sort(pos);
                int n = 0;
                for (Integer k : pos) {
                    if (limit > 0 && n >= limit) { r.put("usage_truncated", true); break; }
                    n++;
                    JavaNode node = um.get(k);
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("pos", k);
                    row.put("node", node == null ? "null" : safe(node.getFullName()));
                    row.put("kind", node == null ? "null" : node.getClass().getSimpleName());
                    // getUsePlacesFor 反向: 这个节点在本类代码里出现的所有位置
                    try {
                        List<Integer> places = cls.getUsePlacesFor(ci, node);
                        row.put("places", places == null ? 0 : places.size());
                        if (places != null && !places.isEmpty() && places.size() <= 8) {
                            row.put("place_list", new ArrayList<Object>(places));
                        }
                    } catch (Throwable e) {
                        row.put("places_error", e.getClass().getSimpleName());
                    }
                    rows.add(row);
                }
            }
            r.put("usages", rows);
        } catch (Throwable e) {
            r.put("usage_error", e.getClass().getSimpleName() + ": " + e.getMessage());
        }
        return r;
    }

    /** deps：类级依赖图 + 访问修饰符 + 包 + 内联类。
     *
     * jadx CLI 只吐 .java，没有任何**边**的信息；这里出的是边。
     * 注意 getJavaPackage() 对匿名/合成类可能返回 null —— 实测 a.a 就是 null，
     * 那是真值不是缺陷，所以单独记 java_package_null 布尔位。
     */
    private static Map<String, Object> q_deps(JadxDecompiler jadx, String target, int limit) {
        Map<String, Object> r = new LinkedHashMap<>();
        JavaClass cls = findClass(jadx, target);
        if (cls == null) {
            r.put("error", "找不到类: " + target);
            return r;
        }
        r.put("class", cls.getFullName());
        try {
            Object ai = cls.getAccessInfo();
            r.put("access", ai == null ? "null" : ai.toString());
        } catch (Throwable e) {
            r.put("access_error", e.getClass().getSimpleName());
        }
        try {
            Object pkg = cls.getJavaPackage();
            r.put("java_package", pkg == null ? null : safe(((JavaPackage) pkg).getFullName()));
            r.put("java_package_null", pkg == null);
        } catch (Throwable e) {
            r.put("package_error", e.getClass().getSimpleName());
        }
        // 继承关系：父类 + 声明类 + 顶层类 + 代码归属类（内联后）
        try { r.put("declaring_class", cls.getDeclaringClass() == null ? null
                : safe(cls.getDeclaringClass().getFullName())); } catch (Throwable ignore) {}
        try { r.put("top_parent", cls.getTopParentClass() == null ? null
                : safe(cls.getTopParentClass().getFullName())); } catch (Throwable ignore) {}
        try { r.put("code_parent", cls.getCodeParent() == null ? null
                : safe(cls.getCodeParent().getFullName())); } catch (Throwable ignore) {}
        r.put("is_inner", cls.isInner());
        r.put("is_no_code", cls.isNoCode());

        // 依赖出边
        try {
            List<JavaClass> deps = cls.getDependencies();
            r.put("total_deps", cls.getTotalDepsCount());
            List<Object> rows = new ArrayList<>();
            if (deps != null) {
                int n = 0;
                for (JavaClass d : deps) {
                    if (limit > 0 && n >= limit) { r.put("deps_truncated", true); break; }
                    n++;
                    rows.add(safe(d.getFullName()));
                }
            }
            r.put("dep_count", deps == null ? 0 : deps.size());
            r.put("deps", rows);
        } catch (Throwable e) {
            r.put("deps_error", e.getClass().getSimpleName() + ": " + e.getMessage());
        }

        // 内联进来的类（jadx 把 lambda/匿名类内联后仍可枚举）
        try {
            List<JavaClass> inl = cls.getInlinedClasses();
            List<Object> rows = new ArrayList<>();
            if (inl != null) {
                for (JavaClass x : inl) { rows.add(safe(x.getFullName())); }
            }
            r.put("inlined_count", inl == null ? 0 : inl.size());
            r.put("inlined", rows);
        } catch (Throwable e) {
            r.put("inlined_error", e.getClass().getSimpleName());
        }

        // 内部类
        try {
            List<JavaClass> inner = cls.getInnerClasses();
            r.put("inner_count", inner == null ? 0 : inner.size());
        } catch (Throwable e) {
            r.put("inner_error", e.getClass().getSimpleName());
        }
        return r;
    }

    /** nodes-at：按字符偏移反查节点。
     *
     * 三个 API 的语义差别（2026-12-05 实测）：
     *   jadx.getJavaNodeAtPosition(ci, pos) —— **可靠**，返回该偏移处的定义节点
     *   jadx.getClosestJavaNode(ci, pos)    —— 向上找最近的，可以是 null
     *   jadx.getEnclosingNode(ci, pos)      —— 外层容器，可以是 null
     *   md.getNodeAt(pos)                   —— **恒 null，不要用**（不等价！）
     *   cls.getSourceLine(pos)              —— 需要调试行号表；被 strip 的 APK 恒 null
     *   md.getLineMapping()                 —— 同上，size 常为 0
     */
    private static Map<String, Object> q_nodesAt(JadxDecompiler jadx, String target, String posStr) {
        Map<String, Object> r = new LinkedHashMap<>();
        JavaClass cls = findClass(jadx, target);
        if (cls == null) {
            r.put("error", "找不到类: " + target);
            return r;
        }
        r.put("class", cls.getFullName());
        int pos = parseInt(posStr, -1);
        if (pos < 0) {
            r.put("error", "position 必须是 >= 0 的整数");
            return r;
        }
        r.put("position", pos);
        try {
            ICodeInfo ci = cls.getCodeInfo();
            String code = ci == null ? "" : ci.getCodeStr();
            r.put("code_chars", code.length());
            if (pos >= code.length()) {
                r.put("error", "position 超出代码长度");
                return r;
            }
            // 上下文片段，方便人核对偏移落在什么代码上
            int from = Math.max(0, pos - 40);
            int to = Math.min(code.length(), pos + 40);
            r.put("context", code.substring(from, to).replace("\n", "\\n"));
        } catch (Throwable e) {
            r.put("code_error", e.getClass().getSimpleName());
        }
        try {
            ICodeInfo ci = cls.getCodeInfo();
            JavaNode n = jadx.getJavaNodeAtPosition(ci, pos);
            r.put("at", n == null ? null : safe(n.getFullName()));
            r.put("at_kind", n == null ? null : n.getClass().getSimpleName());
        } catch (Throwable e) {
            r.put("at_error", e.getClass().getSimpleName() + ": " + e.getMessage());
        }
        try {
            JavaNode n = jadx.getClosestJavaNode(cls.getCodeInfo(), pos);
            r.put("closest", n == null ? null : safe(n.getFullName()));
        } catch (Throwable e) {
            r.put("closest_error", e.getClass().getSimpleName());
        }
        try {
            JavaNode n = jadx.getEnclosingNode(cls.getCodeInfo(), pos);
            r.put("enclosing", n == null ? null : safe(n.getFullName()));
        } catch (Throwable e) {
            r.put("enclosing_error", e.getClass().getSimpleName());
        }
        // 记录「已知不可靠」的两个 API 的实际返回，作为反证据留档
        try {
            ICodeInfo ci = cls.getCodeInfo();
            ICodeMetadata md = ci == null ? null : ci.getCodeMetadata();
            if (md != null) {
                ICodeNodeRef ref = md.getNodeAt(pos);
                r.put("metadata_nodeAt_usable", ref != null);
                ICodeAnnotation ann = md.getAt(pos);
                r.put("annotation", ann == null ? null : ann.getClass().getSimpleName());
                Map<Integer, Integer> lm = md.getLineMapping();
                r.put("line_mapping_size", lm == null ? 0 : lm.size());
            }
        } catch (Throwable e) {
            r.put("metadata_error", e.getClass().getSimpleName());
        }
        try {
            r.put("source_line", cls.getSourceLine(pos));
        } catch (Throwable e) {
            r.put("source_line", null);
        }
        return r;
    }

    /** method-detail：单方法的完整语义（重写关系 + 未解析调用 + 参数/返回）。
     *
     * getOverrideRelatedMethods 是 jadx 的内部去虚化信息，CLI 拿不到。
     * getUnresolvedUsed 给出「调用了但 jadx 没解析到目标」的方法 —— 追外部依赖的入口。
     */
    private static Map<String, Object> q_methodDetail(JadxDecompiler jadx, String target, String name) {
        Map<String, Object> r = new LinkedHashMap<>();
        JavaClass cls = findClass(jadx, target);
        if (cls == null) {
            r.put("error", "找不到类: " + target);
            return r;
        }
        r.put("class", cls.getFullName());
        JavaMethod m = findMethod(cls, name);
        if (m == null) {
            r.put("error", "找不到方法: " + name);
            List<Object> names = new ArrayList<>();
            for (JavaMethod x : cls.getMethods()) { names.add(x.getName()); }
            r.put("available", names);
            return r;
        }
        r.put("method", m.getFullName());
        r.put("constructor", m.isConstructor());
        r.put("class_init", m.isClassInit());
        r.put("calls_self", m.callsSelf());
        try {
            Object af = m.getAccessFlags();
            r.put("access", af == null ? "null" : af.toString());
        } catch (Throwable e) { r.put("access_error", e.getClass().getSimpleName()); }
        try {
            List<Object> args = new ArrayList<>();
            if (m.getArguments() != null) {
                for (Object t : m.getArguments()) { args.add(String.valueOf(t)); }
            }
            r.put("arg_count", args.size());
            r.put("args", args);
        } catch (Throwable e) { r.put("args_error", e.getClass().getSimpleName()); }
        try { r.put("return_type", String.valueOf(m.getReturnType())); } catch (Throwable ignore) {}
        try {
            r.put("use_in_count", m.getUseIn() == null ? 0 : m.getUseIn().size());
        } catch (Throwable ignore) {}
        try {
            List<JavaMethod> ov = m.getOverrideRelatedMethods();
            List<Object> rows = new ArrayList<>();
            if (ov != null) { for (JavaMethod x : ov) { rows.add(safe(x.getFullName())); } }
            r.put("override_count", ov == null ? 0 : ov.size());
            r.put("overrides", rows);
        } catch (Throwable e) { r.put("override_error", e.getClass().getSimpleName()); }
        try {
            List<Object> rows = new ArrayList<>();
            if (m.getUsed() != null) {
                for (JavaNode x : m.getUsed()) { rows.add(safe(x.getFullName())); }
            }
            r.put("used_count", rows.size());
            r.put("used", rows);
        } catch (Throwable e) { r.put("used_error", e.getClass().getSimpleName()); }
        try {
            List<Object> rows = new ArrayList<>();
            if (m.getUnresolvedUsed() != null) {
                for (Object x : m.getUnresolvedUsed()) { rows.add(String.valueOf(x)); }
            }
            r.put("unresolved_count", rows.size());
            r.put("unresolved", rows);
        } catch (Throwable e) { r.put("unresolved_error", e.getClass().getSimpleName()); }
        return r;
    }

    private static Map<String, Object> q_members(JadxDecompiler jadx, String target) {'''
assert OLD_QM in s
s = s.replace(OLD_QM, NEW_QM, 1)

io.open(p, "w", encoding="utf-8", newline="").write(s)
print("patched JadxProbe.java, chars:", len(s))
