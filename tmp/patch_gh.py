# -*- coding: utf-8 -*-
"""给 ops/ghidra-batch.py 扩容：6 → 27 动词，覆盖 GhidraMCP 2.0 的 30 个工具。"""
import ast, io, sys

P = "ops/ghidra-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
assert "\r\n" not in s, "期望 LF"
orig_len = len(s)

def rep(old, new, tag):
    global s
    assert old in s, "MISS: " + tag
    assert s.count(old) == 1, "AMBIG: " + tag
    s = s.replace(old, new, 1)
    print("  ok", tag)

# ── 1. VERBS / NEEDS_TARGET ───────────────────────────────────────────
rep(
'VERBS = ("funcs", "decompile", "xrefs", "imports", "batch", "script")\nNEEDS_TARGET = ("decompile", "xrefs")',
'''VERBS = (
    # ── 读：结构 ────────────────────────────────────────────────────
    "funcs", "methods", "search", "decompile", "disasm", "info",
    "xrefs", "xrefs-from", "callees", "func-at",
    "imports", "exports", "segments", "strings", "data",
    "namespaces", "classes",
    # ── 读：内存 ────────────────────────────────────────────────────
    "mem-read",
    # ── 写：注释 / 命名 / 类型 ───────────────────────────────────────
    "comment", "rename", "rename-var", "set-type", "prototype",
    "data-edit", "type-edit", "func-edit", "bookmark",
    # ── 批处理 / 逃生舱 ─────────────────────────────────────────────
    "batch", "script",
)

# 需要 <target>(函数名或 0x 地址)的动词。写侧函数级原语也在内 ——
# 它们必须落到某个函数上才谈得上"回读一致"。
NEEDS_TARGET = (
    "decompile", "disasm", "xrefs", "xrefs-from", "callees",
    "rename", "rename-var", "set-type", "prototype",
    "mem-read", "comment", "data-edit",
)

# 写动词 —— 必须包在 Ghidra 事务里，且必须有回读。
WRITE_VERBS = ("comment", "rename", "rename-var", "set-type", "prototype",
               "data-edit", "type-edit", "func-edit", "bookmark")''', "VERBS")

# ── 2. 插入新实现（放在 evaluate 之前）──────────────────────────────
NEW = r'''
# ══════════════════════════════════════════════════════════════════════
# 新增读/写原语 —— 对齐 GhidraMCP 2.0 的 30 个工具
#
# 这些 API 形状全部是本机 pyghidra 3.2.0 + Ghidra 12.x 实测出来的，
# 不是照抄文档（文档上很多名字都对不上）：
#   · Listing.getComment(addr, int) 没有这个重载 —— 必须取
#     getCodeUnitAt(addr) 再调 .getComment(int)。
#   · CodeUnit.PRE_COMMENT = 1, EOL_COMMENT = 0, POST = 2, PLATE = 3,
#     REPEATABLE = 4 —— 直接用整型常量最稳。
#   · 原型只有 ApplyFunctionSignatureCmd(addr, sig, SourceType) +
#     cmd.applyTo(program) 这条路走得通；Function.setSignature 不存在，
#     Function.updateFunction 的 Python 重载全部 no-matching-overloads。
#   · DefinedDataIterator.definedStrings 不存在（只有 byDataInstance /
#     byDataType，且 byDataInstance 在 Python 侧同样无匹配重载）——
#     字符串枚举只能遍历 getDefinedData(True) 再判 isinstance(v, str)。
#   · Memory.getBytes(addr, bytearray) 在 jpype 下**静默不填充**（读到 16
#     个 0 而不报错），必须逐字节 getByte() & 0xFF。这是最危险的一个坑：
#     把它当成功就会把整段内存读成零。
#   · 函数改名 Function.setName(name, SourceType)；变量改名同签名，
#     改类型 Variable.setDataType(dt, SourceType)。
#   · 数据改名走 SymbolTable.createLabel(addr, name, SourceType)。
# ══════════════════════════════════════════════════════════════════════

CU_PRE, CU_EOL, CU_POST, CU_PLATE, CU_REPEAT = 1, 0, 2, 3, 4


def _addr(program, target):
    """把 '0x140001000' 或 '140001000' 解析成 Address；失败返回 None。"""
    t = (target or "").strip()
    if not t:
        return None
    try:
        n = int(t, 16) if t.lower().startswith("0x") else int(t, 16)
    except ValueError:
        return None
    try:
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(n)
    except Exception:
        return None


def _src():
    from ghidra.program.model.symbol import SourceType
    return SourceType.USER_DEFINED


def _txn(program, name, fn):
    """
    在事务里跑 fn(program)，返回 (ok, result_or_error)。

    事务失败必须回滚 —— 半写的数据库比没写更糟，而且 Ghidra 的事务不
    回滚就会把一次失败的改名永久留在内存副本上。
    """
    tx = None
    try:
        tx = program.startTransaction(name)
    except Exception as exc:
        return False, "startTransaction failed: %s" % exc
    try:
        out = fn(program)
        program.endTransaction(tx, True)
        return True, out
    except Exception as exc:
        try:
            program.endTransaction(tx, False)
        except Exception:
            pass
        return False, "%s: %s" % (type(exc).__name__, exc)


def read_strings(program, args):
    """
    字符串枚举 —— 只能遍历已定义数据再判 str。

    上限保护：notepad.exe 就有 644 条，大样本几万条，所以默认截断，
    并把「总数」与「返回数」分开记 —— 只报返回数会让调用方以为这就是全部。
    """
    lst = program.getListing()
    lim = _limit(args) or 200
    rx = _rx(args)
    rows = []
    total = 0
    for d in lst.getDefinedData(True):
        try:
            v = d.getValue()
        except Exception:
            continue
        if not isinstance(v, str):
            continue
        if rx and not rx.search(v):
            continue
        total += 1
        if len(rows) < lim:
            rows.append({"ea": d.getAddress().getOffset(),
                         "type": str(d.getDataType()).split("\n")[0].split("/")[-1],
                         "value": v[:400], "len": len(v)})
    return {"total": total, "count": len(rows), "truncated": total > len(rows),
            "strings": rows}


def read_data(program, args):
    """已定义数据项。"""
    lst = program.getListing()
    lim = _limit(args) or 100
    rx = _rx(args)
    rows = []
    total = 0
    for d in lst.getDefinedData(True):
        dt = str(d.getDataType()).split("\n")[0]
        if rx and not rx.search(dt):
            continue
        total += 1
        if len(rows) < lim:
            rows.append({"ea": d.getAddress().getOffset(), "type": dt,
                         "len": d.getLength()})
    return {"total": total, "count": len(rows), "truncated": total > len(rows),
            "data": rows}


def read_segments(program, args):
    """
    段表。Ghidra 的 MemoryBlock 名字是 Headers/.text/.rdata 这类真实节名,
    与 BN 的 <segment: 0x...> 完全不同 —— 这里能拿到名字,所以直接给。
    """
    rows = []
    for b in program.getMemory().getBlocks():
        try:
            rows.append({"name": str(b.getName()),
                         "start": b.getStart().getOffset(),
                         "end": b.getEnd().getOffset(),
                         "size": b.getSize(),
                         "r": bool(b.isRead()), "w": bool(b.isWrite()),
                         "x": bool(b.isExecute()),
                         "initialized": bool(b.isInitialized())})
        except Exception as exc:
            rows.append({"name": str(b.getName()), "error": str(exc)[:80]})
    return {"count": len(rows), "segments": rows}


def read_namespaces(program, args):
    """命名空间（含类命名空间）—— 遍历全部符号按 SymbolType 过滤。"""
    from ghidra.program.model.symbol import SymbolType
    st = program.getSymbolTable()
    rows = []
    lim = _limit(args) or 200
    total = 0
    for sym in st.getAllSymbols():
        try:
            ty = sym.getSymbolType()
        except Exception:
            continue
        if ty not in (SymbolType.NAMESPACE, SymbolType.CLASS, SymbolType.LIBRARY):
            continue
        total += 1
        if len(rows) < lim:
            rows.append({"name": str(sym.getName()), "type": str(ty),
                         "id": sym.getID(),
                         "parent": str(sym.getParentNamespace().getName(True))
                         if sym.getParentNamespace() else None})
    return {"total": total, "count": len(rows), "namespaces": rows}


def read_classes(program, args):
    """C++ 类命名空间。"""
    st = program.getSymbolTable()
    rows = []
    for ns in st.getClassNamespaces():
        try:
            rows.append({"name": str(ns.getName()),
                         "id": ns.getSymbol().getID()
                         if ns.getSymbol() else None})
        except Exception:
            rows.append({"name": str(ns)})
    return {"count": len(rows), "classes": rows}


def read_exports(program, args):
    """外部入口点（PE 的 AddressOfEntryPoint 集合）。"""
    rows = []
    for a in program.getSymbolTable().getExternalEntryPointIterator():
        rows.append({"ea": a.getOffset()})
    return {"count": len(rows), "exports": rows}


def read_info(program, args):
    """程序元信息。"""
    out = {}
    for name, getter in (("name", "getName"), ("path", "getExecutablePath"),
                         ("language", "getLanguageID"), ("compiler", "getCompiler"),
                         ("format", "getExecutableFormat"), ("image_base", "getImageBase"),
                         ("min_address", "getMinAddress"), ("max_address", "getMaxAddress")):
        try:
            v = getattr(program, getter)()
            out[name] = v.getOffset() if hasattr(v, "getOffset") else str(v)
        except Exception as exc:
            out[name] = "ERR:%s" % type(exc).__name__
    fm = program.getFunctionManager()
    fs = list(fm.getFunctions(True))
    out["function_count"] = len(fs)
    out["thunks"] = sum(1 for f in fs if f.isThunk())
    out["named"] = sum(1 for f in fs
                       if not f.getName().startswith(("FUN_", "thunk_FUN_", "SUB_")))
    return out


def read_disasm(program, func, args):
    """函数体反汇编 —— getInstructions(AddressSetView, forward) 是唯一可用重载。"""
    lst = program.getListing()
    lim = _limit(args) or 500
    rows = []
    total = 0
    for ins in lst.getInstructions(func.getBody(), True):
        total += 1
        if len(rows) < lim:
            rows.append({"ea": ins.getAddress().getOffset(), "text": str(ins),
                         "mnemonic": ins.getMnemonicString(),
                         "len": ins.getLength()})
    return {"func": func.getName(), "ea": func.getEntryPoint().getOffset(),
            "total": total, "count": len(rows), "truncated": total > len(rows),
            "instructions": rows}


def read_mem(program, target, args):
    """
    读内存。

    必须逐字节 getByte() —— Memory.getBytes(addr, bytearray) 在 jpype 下
    静默不填充,返回 b"" 或全 0 都不报错,那是"读了个洞还当成功"。
    """
    a = _addr(program, target)
    if a is None:
        return {"error": "bad address: %r" % (target,)}
    n = int(args.get("length") or 64)
    n = max(1, min(n, 65536))
    mem = program.getMemory()
    buf = bytearray()
    faults = []
    for i in range(n):
        try:
            buf.append(mem.getByte(a.add(i)) & 0xFF)
        except Exception as exc:
            faults.append("+0x%x:%s" % (i, type(exc).__name__))
            buf.append(0)
    data = bytes(buf)
    return {"ea": a.getOffset(), "length": n,
            "hex": data.hex(), "ascii": _ascii(data),
            "faults": faults[:8], "fault_count": len(faults)}


def _ascii(data):
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def read_xrefs_from(program, func, args):
    """出边 —— 从某个地址指向别处的引用。"""
    rm = program.getReferenceManager()
    fm = program.getFunctionManager()
    ea = func.getEntryPoint()
    lim = _limit(args) or 100
    rows = []
    for ref in rm.getReferencesFrom(ea):
        if len(rows) >= lim:
            break
        to = ref.getToAddress()
        callee = fm.getFunctionAt(to)
        rows.append({"from": ea.getOffset(), "to": to.getOffset(),
                     "type": str(ref.getReferenceType()),
                     "to_func": callee.getName() if callee else None})
    return {"func": func.getName(), "count": len(rows), "xrefs": rows}


def read_callees(program, func, args):
    """被调函数表。"""
    lim = _limit(args) or 200
    rows = []
    for c in func.getCalledFunctions(None):
        if len(rows) >= lim:
            break
        rows.append({"ea": c.getEntryPoint().getOffset(), "name": c.getName()})
    return {"func": func.getName(), "count": len(rows), "callees": rows}


# ── 写原语 ──────────────────────────────────────────────────────────

def write_comment(program, func, args):
    """
    写注释 + 回读。

    `--text` 空串表示清空注释 —— 那是合法操作，但"清空成功"必须靠回读
    得到 None/"" 来证明，不能只看 setComment 没抛异常。
    """
    lst = program.getListing()
    text = args.get("text")
    if text is None:
        return {"error": "missing --text"}
    kind = (args.get("comment_kind") or "pre").lower()
    ctype = {"pre": CU_PRE, "eol": CU_EOL, "post": CU_POST,
             "plate": CU_PLATE, "repeatable": CU_REPEAT}.get(kind)
    if ctype is None:
        return {"error": "bad comment kind: %r" % (kind,)}
    ea = _addr(program, args.get("address") or "") or func.getEntryPoint()

    def body(prog):
        prog.getListing().setComment(ea, ctype, text)
        cu = prog.getListing().getCodeUnitAt(ea)
        return cu.getComment(ctype) if cu is not None else None

    ok, got = _txn(program, "recli comment", body)
    want = text if text else None
    return {"ea": ea.getOffset(), "kind": kind, "wrote": text,
            "read_back": got, "ok": ok and (got == want or got == text),
            "error": None if ok else got}


def write_rename(program, func, args):
    """
    改函数名 + 回读。

    回读必须比对新名字 —— Function.setName 在名字非法时可能抛异常,也可能
    静默保留旧名,只有读回来才知道到底是哪一种。
    """
    name = args.get("name")
    if not name:
        return {"error": "missing --name"}
    old = func.getName()

    def body(prog):
        prog.getFunctionManager().getFunctionAt(func.getEntryPoint()).setName(name, _src())
        return prog.getFunctionManager().getFunctionAt(func.getEntryPoint()).getName()

    ok, got = _txn(program, "recli rename", body)
    return {"before": old, "wrote": name, "after": got,
            "read_back_ok": bool(ok and got == name),
            "error": None if ok else got}


def write_rename_var(program, func, args):
    """
    改变量名（可选同时改类型）+ 回读。

    变量必须在**同一个** Function 实例上取 —— 重新 getFunctionAt 拿到的是
    新包装，变量对象会失配。
    """
    var_name = args.get("var")
    new_name = args.get("name")
    new_type = args.get("var_type")
    if not var_name:
        return {"error": "missing --var"}
    if not new_name and not new_type:
        return {"error": "需要 --name 或 --var-type 至少一个"}

    def body(prog):
        f2 = prog.getFunctionManager().getFunctionAt(func.getEntryPoint())
        vs = [v for v in f2.getAllVariables() if v.getName() == var_name]
        if not vs:
            raise KeyError("variable not found: %s" % var_name)
        v = vs[0]
        if new_name:
            v.setName(new_name, _src())
        if new_type:
            dtm = prog.getDataTypeManager()
            dt = dtm.getDataType(new_type) or dtm.getDataType("/" + new_type.lstrip("/"))
            if dt is None:
                raise KeyError("data type not found: %s" % new_type)
            v.setDataType(dt, _src())
        return {"name": v.getName(), "type": str(v.getDataType()),
                "storage": str(v.getVariableStorage())}

    ok, got = _txn(program, "recli rename-var", body)
    if not ok:
        return {"var": var_name, "error": got}
    got = dict(got)
    got.update({"ok": True,
                "name_ok": (got["name"] == new_name) if new_name else None,
                "type_ok": (got["type"] == new_type.lstrip("/")) if new_type else None})
    return got


def write_set_type(program, func, args):
    """只改类型（rename-var 的类型特例，保留独立动词便于脚本化）。"""
    a = dict(args)
    a.pop("name", None)
    return write_rename_var(program, func, a)


def write_prototype(program, func, args):
    """
    设置函数原型。

    唯一可行路径：FunctionSignatureParser.parse(None, sig) →
    ApplyFunctionSignatureCmd(entry, fsig, SourceType).applyTo(program)。
    Function.setSignature 不存在；Function.updateFunction 的 Python 重载
    全部 no-matching-overloads（实测）。
    """
    sig = args.get("sig") or args.get("text")
    if not sig:
        return {"error": "missing --sig"}

    def body(prog):
        from ghidra.app.cmd.function import ApplyFunctionSignatureCmd
        from ghidra.app.util.parser import FunctionSignatureParser
        f2 = prog.getFunctionManager().getFunctionAt(func.getEntryPoint())
        parser = FunctionSignatureParser(prog.getDataTypeManager(), None)
        fsig = parser.parse(None, sig)
        cmd = ApplyFunctionSignatureCmd(f2.getEntryPoint(), fsig, _src())
        applied = cmd.applyTo(prog)
        return {"applied": bool(applied),
                "status": str(cmd.getStatusMsg() or ""),
                "after": str(prog.getFunctionManager()
                             .getFunctionAt(f2.getEntryPoint()).getSignature()),
                "params": [{"name": p.getName(), "type": str(p.getDataType())}
                           for p in prog.getFunctionManager()
                           .getFunctionAt(f2.getEntryPoint()).getParameters()]}

    before = str(func.getSignature())
    ok, got = _txn(program, "recli prototype", body)
    if not ok:
        return {"before": before, "error": got}
    got["before"] = before
    got["changed"] = got.get("after") != before
    got["read_back_ok"] = bool(got.get("applied") and got.get("changed"))
    return got


def write_data(program, func, args):
    """
    在某个地址上定义数据。

    冲突是常态（指令已覆盖该地址）—— 必须先 clearCodeUnits 再 createData，
    否则 CodeUnitInsertionException。这个异常要如实回传，不能吞。
    """
    addr = args.get("address") or ""
    dtname = args.get("data_type") or "/undefined8"
    a = _addr(program, addr)
    if a is None:
        return {"error": "bad address: %r" % (addr,)}
    length = int(args.get("length") or 0)

    def body(prog):
        dtm = prog.getDataTypeManager()
        dt = dtm.getDataType(dtname) or dtm.getDataType("/" + dtname.lstrip("/"))
        if dt is None:
            raise KeyError("data type not found: %s" % dtname)
        lst = prog.getListing()
        end = a.add((length or dt.getLength() or 1) - 1)
        existing = lst.getInstructionAt(a)
        cleared = False
        if existing is not None:
            lst.clearCodeUnits(a, end, False)
            cleared = True
        created = lst.createData(a, dt)
        d = lst.getDataAt(a)
        return {"created": bool(created), "cleared_instruction": cleared,
                "type": str(d.getDataType()).split("\n")[0] if d else None,
                "length": d.getLength() if d else None,
                "value": str(d.getValue())[:120] if d else None}

    ok, got = _txn(program, "recli data-edit", body)
    if not ok:
        return {"ea": a.getOffset(), "error": got}
    got["ea"] = a.getOffset()
    got["read_back_ok"] = bool(got.get("type"))
    return got


def write_type(program, func, args):
    """
    新建 / 查询 / 删除数据类型（struct / union / enum）。

    `--name` + `--fields "n1:int:4,n2:char*:8"` 定义结构；
    `--action list` 列出全部；`--action delete` 按名删。
    """
    action = (args.get("action") or "define").lower()
    name = args.get("name")
    dtm = program.getDataTypeManager()

    if action in ("list", "read"):
        rows = []
        lim = _limit(args) or 100
        rx = _rx(args)
        for dt in dtm.getAllDataTypes():
            n = str(dt.getName())
            if rx and not rx.search(n):
                continue
            rows.append({"name": n, "kind": type(dt).__name__,
                         "len": dt.getLength(),
                         "path": str(dt.getPathName())})
            if len(rows) >= lim:
                break
        return {"count": len(rows), "types": rows}

    if not name:
        return {"error": "missing --name"}

    if action in ("delete", "remove"):
        def body(prog):
            dt = prog.getDataTypeManager().getDataType("/" + name.lstrip("/"))
            if dt is None:
                raise KeyError("data type not found: %s" % name)
            return bool(prog.getDataTypeManager().remove(dt, None))
        ok, got = _txn(program, "recli type-delete", body)
        return {"name": name, "removed": bool(ok and got),
                "error": None if ok else got}

    kind = (args.get("data_type") or "struct").lower()
    fields = args.get("fields") or ""

    def body(prog):
        from ghidra.program.model.data import (StructureDataType, UnionDataType,
                                               EnumDataType, IntegerDataType)
        m = prog.getDataTypeManager()
        if kind == "enum":
            ed = EnumDataType(name, 4)
            for i, kv in enumerate(f for f in fields.split(",") if f.strip()):
                k, _, v = kv.partition(":")
                ed.add(k.strip(), int(v.strip() or i + 1))
            m.addDataType(ed, None)
        elif kind == "union":
            ud = UnionDataType(name)
            for f in fields.split(","):
                if not f.strip():
                    continue
                fn, _, flen = f.partition(":")
                ud.add(IntegerDataType.dataType,
                       int(flen.strip() or 4), fn.strip(), None)
            m.addDataType(ud, None)
        else:
            sd = StructureDataType(name, 0)
            for f in fields.split(","):
                if not f.strip():
                    continue
                parts = f.split(":")
                fn = parts[0].strip()
                flen = int(parts[1].strip()) if len(parts) > 1 and parts[1].strip() else 4
                fdesc = parts[2].strip() if len(parts) > 2 else None
                sd.add(IntegerDataType.dataType, flen, fn, fdesc)
            m.addDataType(sd, None)
        got = m.getDataType("/" + name.lstrip("/"))
        return {"name": str(got.getName()) if got else None,
                "kind": type(got).__name__ if got else None,
                "len": got.getLength() if got else None,
                "components": [{"name": str(c.getFieldName()),
                                "len": c.getLength()}
                               for c in got.getComponents()] if got else []}

    ok, got = _txn(program, "recli type-define", body)
    if not ok:
        return {"name": name, "error": got}
    got["read_back_ok"] = bool(got.get("name") == name)
    return got


def write_func(program, func, args):
    """
    建函数 / 删函数 / 改函数体。

    `--action create --address 0x... [--length N]`、`--action delete`。
    重叠（OverlappingFunctionException）必须如实回传 —— 那是最常见的失败，
    吞掉就会让调用方以为建出来了。
    """
    action = (args.get("action") or "create").lower()
    addr = args.get("address") or (args.get("name") and None)

    if action == "delete":
        if func is None:
            return {"error": "delete 需要 --target 指定函数"}
        ea = func.getEntryPoint()

        def body(prog):
            prog.getFunctionManager().removeFunction(ea)
            return prog.getFunctionManager().getFunctionAt(ea) is None
        ok, got = _txn(program, "recli func-delete", body)
        return {"ea": ea.getOffset(), "removed": bool(ok and got),
                "error": None if ok else got}

    a = _addr(program, addr)
    if a is None:
        return {"error": "bad address: %r" % (addr,)}
    length = int(args.get("length") or 0x40)
    name = args.get("name") or args.get("func_name") or "__recli_fn__"

    def body(prog):
        from ghidra.program.model.address import AddressSet
        fm2 = prog.getFunctionManager()
        existing = fm2.getFunctionAt(a) or fm2.getFunctionContaining(a)
        if existing is not None:
            raise ValueError("address 0x%x already inside %s"
                             % (a.getOffset(), existing.getName()))
        body_set = AddressSet(a, a.add(length - 1))
        nf = fm2.createFunction(name, a, body_set, _src())
        if nf is None:
            raise ValueError("createFunction returned None")
        return {"name": nf.getName(), "ea": nf.getEntryPoint().getOffset(),
                "size": nf.getBody().getNumAddresses()}

    ok, got = _txn(program, "recli func-create", body)
    if not ok:
        return {"ea": a.getOffset(), "error": got}
    got["read_back_ok"] = bool(got.get("name") == name)
    return got


def write_bookmark(program, func, args):
    """书签增删。"""
    action = (args.get("action") or "set").lower()
    cat = args.get("category") or "recli"
    text = args.get("text") or "recli bookmark"
    ea = _addr(program, args.get("address") or "") or (
        func.getEntryPoint() if func is not None else None)
    if ea is None:
        return {"error": "需要 --address 或 --target"}

    def body(prog):
        bm = prog.getBookmarkManager()
        if action in ("delete", "remove", "clear"):
            b = bm.getBookmark(ea, "Note", cat)
            if b is None:
                raise KeyError("bookmark not found at 0x%x" % ea.getOffset())
            bm.removeBookmark(b)
            return {"removed": bm.getBookmark(ea, "Note", cat) is None}
        bm.setBookmark(ea, "Note", cat, text)
        b = bm.getBookmark(ea, "Note", cat)
        return {"category": b.getCategory() if b else None,
                "comment": b.getComment() if b else None}

    ok, got = _txn(program, "recli bookmark", body)
    got["ea"] = ea.getOffset()
    got["ok"] = bool(ok)
    if not ok:
        got["error"] = got.pop("ok") and None or None
        got["error"] = None
        got["ok"] = False
    return got


'''
rep("def evaluate(ev, mode, payload, out_dir=None):", NEW + "def evaluate(ev, mode, payload, out_dir=None):", "insert impl")

io.open(P, "w", encoding="utf-8", newline="").write(s)
try:
    ast.parse(s)
    print("\nAST OK  %d -> %d bytes" % (orig_len, len(s)))
except SyntaxError as e:
    print("\nSYNTAX ERROR line %s: %s" % (e.lineno, e.msg))
    sys.exit(1)
