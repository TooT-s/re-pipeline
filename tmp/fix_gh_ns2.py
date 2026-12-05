# -*- coding: utf-8 -*-
"""修 ghidra read_namespaces (第二次): 真正的根因。

探针 tmp/gh_ns4.py 实测结论(notepad.exe):
  · `sym.getSymbolType()` **不抛异常** — 全符号直方图 err=0,
    只有 ('Label', 4589) 与 ('Function', 853) 两种。
  · 也就是说: **符号表里没有任何 Namespace/Class/Library 类型的符号**。
    notepad.exe 那 4 个 C++ 类命名空间只以 GhidraClass 对象存在,
    只能通过 `getClassNamespaces()` 取到。
  · `getSymbols(SymbolType)` / `getSymbols(list)` 全部无匹配重载;
    `getSymbolsOfType` / `getNamespaceSymbols` / `getLibrarySymbols` 不存在。
  · `getClassNamespaces()` **可用**, 返回 4 项。

所以正确实现 = 三条来源合并去重:
  1. getClassNamespaces()            -> GhidraClass (notepad 有 4 个)
  2. getAllSymbols(True) 里 type 属于
     Namespace/Class/Library 的符号   -> 其他二进制可能真有
  3. 从每个符号的 getParentNamespace() 反查非全局命名空间
     -> 兜住"命名空间存在但自身不是符号"的情况
"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\ghidra-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

start = s.index("def read_namespaces(program, args):")
end = s.index("def read_classes(program, args):")
new = '''def read_namespaces(program, args):
    """命名空间（GhidraClass / Namespace / Library），三条来源合并去重。

    实测坑（notepad.exe，探针 tmp/gh_ns4.py）:
      1. `getAllSymbols()` 无参 -> `No matching overloads found`, 必须传 bool。
      2. **符号表里没有任何 Namespace/Class/Library 类型的符号** —— 全符号
         直方图只有 ('Label', 4589) 与 ('Function', 853)。notepad.exe 那 4 个
         C++ 类命名空间只以 GhidraClass 对象存在, 只能 `getClassNamespaces()`
         取到。因此"遍历符号按 type 过滤"这条路**结构上拿不到结果**,
         不是 _NS_TYPES 写错(str(SymbolType.CLASS) 确实是 'Class')。
      3. `getSymbols(SymbolType)` 与 `getSymbols(list)` 都无匹配重载;
         `getSymbolsOfType` / `getNamespaceSymbols` / `getLibrarySymbols`
         在这个版本上根本不存在。
      4. `getClassNamespaces()` **可用**。
    所以三条来源都要走: 类命名空间 API + 符号类型过滤 + 父命名空间反查。
    """
    from ghidra.program.model.symbol import SymbolType
    st = program.getSymbolTable()
    lim = _limit(args) or 200
    seen = {}
    errors = []

    def _add(name, label, sid, parent):
        key = (label, str(sid), str(name))
        if key in seen:
            return
        seen[key] = {"name": str(name), "type": label, "id": sid,
                     "parent": parent}

    # ── 来源 1: GhidraClass（唯一在 notepad.exe 上真正有货的一条）──
    try:
        for cls in st.getClassNamespaces():
            try:
                sym = cls.getSymbol()
                sid = sym.getID() if sym else None
                pn = cls.getParentNamespace()
                parent = str(pn.getName(True)) if pn else None
            except Exception:
                sid, parent = None, None
            _add(cls.getName(), "Class", sid, parent)
    except Exception as exc:
        errors.append({"source": "getClassNamespaces", "error": str(exc)[:100]})

    # ── 来源 2 + 3: 遍历符号，按类型收 + 按父命名空间收 ──
    try:
        for sym in st.getAllSymbols(True):
            try:
                ty = str(sym.getSymbolType())
            except Exception:
                ty = ""
            try:
                pn = sym.getParentNamespace()
            except Exception:
                pn = None
            in_ns = pn is not None and not pn.isGlobal()
            if ty in _NS_TYPES:
                try:
                    sid = sym.getID()
                except Exception:
                    sid = None
                pname = None
                if pn is not None:
                    try:
                        pname = str(pn.getName(True))
                    except Exception:
                        pname = None
                _add(sym.getName(), ty, sid, pname)
            elif in_ns:
                # 命名空间存在但自身不是符号 —— 从子符号反查出来
                try:
                    sid = pn.getSymbol().getID() if pn.getSymbol() else None
                except Exception:
                    sid = None
                label = "Class" if _is_class_ns(pn) else "Namespace"
                pname = None
                try:
                    pp = pn.getParentNamespace()
                    pname = str(pp.getName(True)) if pp else None
                except Exception:
                    pname = None
                _add(pn.getName(), label, sid, pname)
    except Exception as exc:
        errors.append({"source": "getAllSymbols", "error": str(exc)[:100]})

    rows = list(seen.values())[:lim]
    out = {"total": len(seen), "count": len(rows),
           "by_type": _count_by(rows, "type"), "namespaces": rows}
    if errors:
        out["errors"] = errors
    return out


def _is_class_ns(ns):
    """判断一个 Namespace 对象是否 GhidraClass（类命名空间）。"""
    try:
        from ghidra.program.model.symbol import GhidraClass
        return isinstance(ns, GhidraClass)
    except Exception:
        try:
            return "Class" in str(ns)
        except Exception:
            return False


def _count_by(rows, key):
    out = {}
    for r in rows:
        k = str(r.get(key))
        out[k] = out.get(k, 0) + 1
    return out


'''
s = s[:start] + new + s[end:]

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
