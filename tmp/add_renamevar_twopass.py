# -*- coding: utf-8 -*-
"""给 JadxProbe.java 加两遍法的 rename-variable。

为什么必须两遍:
  reloadCodeData() 对已经反编译过的类不重算伪码（实测 changed=false）。
  JadxCodeData 必须在 load() **之前**塞进 JadxArgs 才生效。
  且 JadxNodeRef 要用 (RefType, declClass, shortId) 直接构造 —— forMth(JavaMethod)
  在第一遍的 decompiler 关掉后就不可用了。
"""
import io

SRC = "ops/jadxdriver/JadxProbe.java"
with io.open(SRC, encoding="utf-8", newline="") as fh:
    s = fh.read()
crlf = "\r\n" in s
if crlf:
    s = s.replace("\r\n", "\n")

# ---- 1. main 里把 rename-variable 单独分流（它要重开 decompiler） ----
old = """                case "rename-variable":
                    res = q_rename(jadx, "variable", opt.get("class"), target, null,
                            opt.get("new-name"), opt.get("var"),
                            opt.get("reg"), opt.get("ssa"));
                    break;
"""
assert old in s, "rename-variable switch 锚点缺失"
new = """                case "rename-variable":
                    // 变量改名必须重开 decompiler（code data 要在 load() 之前就位），
                    // 所以先关掉当前实例，走 q_renameVariable 的两遍流程。
                    try {
                        jadx.close();
                    } catch (Throwable ignore) {
                        // 关闭失败不影响后续
                    }
                    jadx = null;
                    res = q_renameVariable(input, opt.get("class"), target,
                            opt.get("var"), opt.get("reg"), opt.get("ssa"),
                            opt.get("new-name"), parseInt(opt.get("threads"), 8),
                            "yes".equals(opt.get("deobf")));
                    break;
"""
s = s.replace(old, new, 1)

# ---- 2. 追加 q_renameVariable 实现（放在 renamePackage 之后） ----
anchor = """    private static Map<String, Object> renamePackage(JadxDecompiler jadx, String oldPkg, String newPkg) {"""
assert anchor in s, "renamePackage 锚点缺失"

impl = r'''    /**
     * 变量改名：两遍法。
     *
     * 第一遍只读，用 MethodNode.collectArgNodes() 拿到 VarNode 的 reg/ssa 和
     * JadxNodeRef 的 declClass/shortId；第二遍在 load() 之前把 JadxCodeData 塞进
     * JadxArgs，让反编译一次到位。
     *
     * 不能用 reloadCodeData()：它不会让已经反编译过的类重算伪码（实测 changed=false）。
     * 也不能用 VarNode.get(mn, ssa)：headless 下 MethodNode.getSVars() 恒为空。
     */
    private static Map<String, Object> q_renameVariable(String input, String className,
                                                        String methodName, String varName,
                                                        String reg, String ssa, String newName,
                                                        int threads, boolean deobf) {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("kind", "variable");
        if (newName == null || newName.isEmpty()) {
            r.put("error", "rename-variable 需要 --new-name");
            return r;
        }
        if (methodName == null || methodName.isEmpty()) {
            r.put("error", "rename-variable 需要 --target <方法名>");
            return r;
        }

        // ---- 第一遍：定位变量 ----
        String before = null;
        String declClass = null;
        String shortId = null;
        String oldName = null;
        int hitReg = -1;
        int hitSsa = -1;
        int argCount = -1;

        JadxDecompiler d1 = null;
        try {
            JadxArgs ja1 = openArgs(input, threads, deobf, null);
            d1 = new JadxDecompiler(ja1);
            d1.load();
            JavaClass cls = findClass(d1, className);
            if (cls == null) {
                r.put("error", "找不到类: " + className);
                return r;
            }
            JavaMethod m = pickMethod(cls, methodName, null);
            if (m == null) {
                r.put("error", "在 " + className + " 里找不到方法: " + methodName);
                return r;
            }
            before = m.getCodeStr();
            MethodNode mn = m.getMethodNode();
            List<VarNode> argNodes = (mn == null) ? null : mn.collectArgNodes();
            argCount = argNodes == null ? -1 : argNodes.size();
            if (argNodes != null) {
                for (VarNode vn : argNodes) {
                    boolean nameOk = varName == null || varName.isEmpty()
                            || varName.equals(vn.getName());
                    boolean regOk = reg == null || reg.isEmpty()
                            || String.valueOf(vn.getReg()).equals(reg);
                    boolean ssaOk = ssa == null || ssa.isEmpty()
                            || String.valueOf(vn.getSsa()).equals(ssa);
                    if (nameOk && regOk && ssaOk) {
                        oldName = vn.getName();
                        hitReg = vn.getReg();
                        hitSsa = vn.getSsa();
                        break;
                    }
                }
            }
            if (oldName == null) {
                r.put("error", "方法 " + methodName + " 里没有匹配的变量: "
                        + (varName == null ? "" : varName)
                        + " (reg=" + (reg == null ? "" : reg)
                        + ", ssa=" + (ssa == null ? "" : ssa) + ")");
                r.put("available", argCount);
                return r;
            }
            if ("this".equals(oldName)) {
                r.put("error", "'this' 不是可改名的局部变量/参数，请换一个变量");
                r.put("available", argCount);
                return r;
            }
            IJavaNodeRef nr = JadxNodeRef.forMth(m);
            declClass = nr.getDeclaringClass();
            shortId = nr.getShortId();
        } catch (Throwable exc) {
            r.put("error", "第一遍失败: " + exc.getClass().getSimpleName() + ": " + exc.getMessage());
            return r;
        } finally {
            if (d1 != null) {
                try {
                    d1.close();
                } catch (Throwable ignore) {
                    // 关闭失败不影响结果
                }
            }
        }

        // ---- 第二遍：load 之前塞 code data ----
        String after = null;
        JadxCodeData cd = new JadxCodeData();
        List<ICodeRename> renames = new ArrayList<>();
        renames.add(new JadxCodeRename(
                new JadxNodeRef(IJavaNodeRef.RefType.METHOD, declClass, shortId),
                JadxCodeRef.forVar(hitReg, hitSsa), newName));
        cd.setRenames(renames);

        JadxDecompiler d2 = null;
        try {
            JadxArgs ja2 = openArgs(input, threads, deobf, cd);
            d2 = new JadxDecompiler(ja2);
            d2.load();
            JavaClass cls = findClass(d2, className);
            if (cls == null) {
                r.put("error", "第二遍找不到类: " + className);
                return r;
            }
            JavaMethod m = pickMethod(cls, methodName, null);
            if (m == null) {
                r.put("error", "第二遍找不到方法: " + methodName);
                return r;
            }
            after = m.getCodeStr();
        } catch (Throwable exc) {
            r.put("error", "第二遍失败: " + exc.getClass().getSimpleName() + ": " + exc.getMessage());
            return r;
        } finally {
            if (d2 != null) {
                try {
                    d2.close();
                } catch (Throwable ignore) {
                    // 关闭失败不影响结果
                }
            }
        }

        boolean changed = before != null && after != null && !before.equals(after);
        boolean hasMarker = after != null && after.contains(newName);
        r.put("target", className + "#" + methodName);
        r.put("var", oldName);
        r.put("reg", hitReg);
        r.put("ssa", hitSsa);
        r.put("before", oldName);
        r.put("after", hasMarker ? newName : null);
        r.put("new_name", newName);
        r.put("changed", changed);
        r.put("has_marker", hasMarker);
        r.put("applied", changed && hasMarker);
        r.put("available", argCount);
        if (!changed) {
            r.put("note", "伪码文本未变化：该变量可能未被反编译引用，或 reg/ssa 不匹配");
        }
        return r;
    }

    /** 统一的 JadxArgs 构造，rename-variable 两遍都要用同一套参数。 */
    private static JadxArgs openArgs(String input, int threads, boolean deobf, ICodeData cd) {
        JadxArgs ja = new JadxArgs();
        ja.setInputFile(new File(input));
        ja.setThreadsCount(threads);
        if (deobf) {
            ja.setDeobfuscationOn(true);
        }
        if (cd != null) {
            ja.setCodeData(cd);
        }
        return ja;
    }

'''
s = s.replace(anchor, impl + anchor, 1)

if crlf:
    s = s.replace("\n", "\r\n")
with io.open(SRC, "w", encoding="utf-8", newline="") as fh:
    fh.write(s)
print("ok lines=%d" % (s.count("\n") + 1))
