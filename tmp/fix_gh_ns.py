# -*- coding: utf-8 -*-
"""修 ghidra-batch.py 的 read_namespaces: total 恒 0。

根因: 逐符号 `sym.getSymbolType()` 在 JPype 下对**全部符号**抛异常, 被
`except Exception: continue` 静默吞掉 -> 循环体一次都没进到比较那一步,
于是 notepad.exe 明明有 4 个 Class 命名空间, total 却是 0。
(不是 _NS_TYPES 写错: 快探针 tmp/gh_nsfast.py 实测 str(SymbolType.CLASS)
 就是 'Class'。)
修法: 用 SymbolTable.getSymbols(SymbolType) 按类型直接取, 完全避开
      逐符号 getSymbolType(); 并对三种命名空间类型分别取后合并去重。
"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\ghidra-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

old = '''def read_namespaces(program, args):
    """命名空间（含类命名空间）—— 遍历全部符号按 SymbolType 过滤。"""
    from ghidra.program.model.symbol import SymbolType
    st = program.getSymbolTable()
    rows = []
    lim = _limit(args) or 200
    total = 0
    # getAllSymbols 必须显式传 bool —— 无参调用实测报
    #   `No matching overloads found for ...SymbolManager.getAllSymbols()`
    for sym in st.getAllSymbols(True):
        try:
            ty = sym.getSymbolType()
        except Exception:
            continue
        # JPype 包装的 Java enum 与模块级常量未必是同一个 Python 对象,
        # `ty not in (SymbolType.NAMESPACE, ...)` 实测恒为 True(notepad.exe
        # 有 4 个类命名空间却返回 total=0)。改比字符串 —— enum.toString 稳定。
        if str(ty) not in _NS_TYPES:
            continue
        total += 1
        if len(rows) < lim:
            rows.append({"name": str(sym.getName()), "type": str(ty),
                         "id": sym.getID(),
                         "parent": str(sym.getParentNamespace().getName(True))
                         if sym.getParentNamespace() else None})
    return {"total": total, "count": len(rows), "namespaces": rows}'''

new = '''def read_namespaces(program, args):
    """命名空间（含类命名空间、库命名空间）。

    实现坑（实测两次）:
      1. `getAllSymbols()` 无参 -> `No matching overloads found for
         ...SymbolManager.getAllSymbols()`, 必须显式传 bool。
      2. **逐符号 `sym.getSymbolType()` 在本环境对全部符号抛异常**, 而旧代码
         `except Exception: continue` 把它吞了, 于是 notepad.exe 明明有 4 个
         Class 命名空间却返回 total=0 —— 循环体一次都没走到比较那一步。
         不是 _NS_TYPES 写错: 快探针实测 str(SymbolType.CLASS) 就是 'Class'。
    现在改用 SymbolTable.getSymbols(SymbolType) 按类型直取, 完全绕开
    逐符号 getSymbolType(); 三种命名空间类型分别取后按符号 id 去重合并。
    """
    from ghidra.program.model.symbol import SymbolType
    st = program.getSymbolTable()
    want = (("Namespace", SymbolType.NAMESPACE),
            ("Class", SymbolType.CLASS),
            ("Library", SymbolType.LIBRARY))
    seen = set()
    rows = []
    lim = _limit(args) or 200
    errors = []
    for label, stype in want:
        try:
            syms = st.getSymbols(stype)
        except Exception as exc:                      # 单类型失败不拖垮整体
            errors.append({"type": label, "error": str(exc)[:100]})
            continue
        for sym in syms:
            try:
                sid = sym.getID()
            except Exception:
                sid = None
            key = (label, str(sid), str(sym.getName()))
            if key in seen:
                continue
            seen.add(key)
            if len(rows) >= lim:
                continue
            try:
                parent = sym.getParentNamespace()
                pname = str(parent.getName(True)) if parent else None
            except Exception:
                pname = None
            rows.append({"name": str(sym.getName()), "type": label,
                         "id": sid, "parent": pname})
    total = len(seen)
    out = {"total": total, "count": len(rows), "namespaces": rows}
    if errors:
        out["errors"] = errors
    return out'''
assert old in s, "read_namespaces not found"
s = s.replace(old, new, 1)

# evaluate: namespaces 不能只 assert_note(整条只有 note -> 现在会降级 partial,
# 但我们要正面判定"探针本身没报错")
old2 = '''    elif mode in ("namespaces", "classes", "exports"):
        ev.assert_note("%s 条数" % mode, payload.get("total", payload.get("count")))'''
new2 = '''    elif mode == "namespaces":
        errs = payload.get("errors") or []
        ev.record("命名空间探针无错", "%d 类失败" % len(errs), "0 类失败",
                  verdict="pass" if not errs else "fail")
        ev.assert_note("total", payload.get("total"))
        # total=0 在纯 C 二进制里是合法结果(无 C++ 类/库命名空间),
        # 所以不能把 0 判 fail; 但必须能看到探针本身跑通了(上面那条)。
        ns = payload.get("namespaces") or []
        if ns:
            ok_t = [n for n in ns if n.get("type") in _NS_TYPES]
            ev.record("命名空间类型合法", "%d/%d" % (len(ok_t), len(ns)),
                      "全部属于 Namespace/Class/Library",
                      verdict="pass" if len(ok_t) == len(ns) else "fail")

    elif mode in ("classes", "exports"):
        ev.assert_note("%s 条数" % mode, payload.get("total", payload.get("count")))'''
assert old2 in s
s = s.replace(old2, new2, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
