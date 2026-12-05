# -*- coding: utf-8 -*-
"""追加 ops/ida-lib.py 的 payload 实现部分。"""
import io
PART2 = r'''

# ══════════════════════════════════════════════════════════════════════════
# 动词实现
#
# 每个 build_* 都: 只读 db → 返回 dict payload。db 的生命周期由 main 管。
# 判据不写在这里 —— 全部集中在 evaluate(), 便于审计"哪个断言在跑"。
# ══════════════════════════════════════════════════════════════════════════

def _info(db, args):
    """库级元信息。

    坑（实测 2026-12-05）: `db.filesize / sha256 / md5 / crc32` 在未显式计算时
    返回 **None**，不是 0 也不是空串。直接报会让人以为文件是 0 字节，所以这里
    显式标注 `computed: False`，并把未计算的原因写进 note。
    """
    out = {"format": None, "bitness": None, "compiler": None,
           "start_ip": None, "min_ea": None, "max_ea": None,
           "path": None, "hashes": {}, "hash_note": None}
    for attr, key in (("format", "format"), ("bitness", "bitness"),
                      ("compiler_information", "compiler"),
                      ("start_ip", "start_ip"), ("minimum_ea", "min_ea"),
                      ("maximum_ea", "max_ea"), ("path", "path")):
        try:
            v = getattr(db, attr)
            out[key] = (hex(v) if isinstance(v, int) and key.endswith("_ea")
                        or key == "start_ip" else v)
        except Exception:
            pass
    for h in ("sha256", "md5", "crc32", "filesize"):
        try:
            v = getattr(db, h)
            out["hashes"][h] = v
        except Exception:
            out["hashes"][h] = None
    if all(v is None for v in out["hashes"].values()):
        out["hash_note"] = ("ida_domain 未预先计算摘要；None 表示"
                            "'未计算'而不是'文件为空'")
    try:
        out["function_count"] = len(list(db.functions.get_all()))
    except Exception:
        out["function_count"] = None
    try:
        out["name_count"] = db.names.get_count()
    except Exception:
        out["name_count"] = None
    out["ok"] = True
    return out


def _funcs(db, args, target):
    """函数列表 / 单函数详情。

    坑: `db.functions.get_name()` 要 **func_t 对象**而不是 int；
    传 int 会 `AttributeError: 'int' object has no attribute 'start_ea'`。
    `func_t.size` 是 **bound method**（`range_t.size`），不是属性。
    """
    src = args.get("source") or "funcs"
    rows = []
    one = _resolve(db, target) if target else None
    if one is not None:
        f = _func(db, one)
        if f is None:
            return {"error": "target not found", "target": target}
        row = {"ea": hex(one), "end_ea": hex(getattr(f, "end_ea", 0)),
               "name": str(getattr(f, "name", ""))}
        try:
            sz = getattr(f, "size")
            row["size"] = sz() if callable(sz) else sz
        except Exception:
            row["size"] = None
        # 反汇编 + 是否 thunk
        try:
            row["disassembly"] = list(db.functions.get_disassembly(f))[:400]
        except Exception as exc:
            row["disassembly_error"] = "%s: %s" % (type(exc).__name__, exc)
        try:
            row["signature"] = db.functions.get_signature(f)
        except Exception:
            pass
        try:
            row["comment"] = db.functions.get_comment(f)
        except Exception:
            pass
        try:
            row["callees"] = [hex(getattr(x, "start_ea", 0))
                              for x in db.functions.get_callees(f)]
            row["callers"] = [hex(getattr(x, "start_ea", 0))
                              for x in db.functions.get_callers(f)]
        except Exception:
            pass
        return {"count": 1, "functions": [row], "single": True, "ok": True}

    rx, lim = _filter(args), _limit(args)
    for fa in db.functions.get_all():
        nm = str(getattr(fa, "name", ""))
        if rx is not None and not rx.search(nm):
            continue
        rec = {"ea": hex(getattr(fa, "start_ea", 0)), "name": nm}
        try:
            sz = getattr(fa, "size")
            rec["size"] = sz() if callable(sz) else sz
        except Exception:
            rec["size"] = None
        rows.append(rec)
        if lim and len(rows) >= lim:
            break
    return {"count": len(rows), "functions": rows, "single": False,
            "total": None, "ok": True}


def _disasm(db, args, target):
    """区间反汇编。用 instructions.get_between(a, b) + get_disassembly。

    坑: `instructions.text(insn)` 返回**带颜色控制字符**的串
    （实测 `"mov )\t[ \t!rsp! \t-\t8\t+\targ_0\t]\t )\t ,  \t*\t!rbx!*"`），
    不可直接消费。用 get_disassembly() 或 get_mnemonic()。
    """
    ea = _resolve(db, target)
    if ea is None:
        return {"error": "target not found", "target": target}
    n = _as_int(args.get("length"), None) or _as_int(args.get("count"), None) or 40
    rows = []
    try:
        for ins in db.instructions.get_between(ea, ea + 16 * n):
            rec = {"ea": hex(ins.ea) if hasattr(ins, "ea") else None,
                   "disasm": db.instructions.get_disassembly(ins),
                   "mnemonic": db.instructions.get_mnemonic(ins),
                   "is_call": bool(db.instructions.is_call_instruction(ins)),
                   "is_jump": bool(db.instructions.is_jump(ins)),
                   "is_ret": bool(db.instructions.is_return(ins))}
            rows.append(rec)
            if len(rows) >= n:
                break
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc), "target": target}
    return {"ea": hex(ea), "count": len(rows), "instructions": rows, "ok": True}


def _insns(db, args):
    """全库指令统计: 总数 + 各类判定直方图。

    这是 ida_domain 独有的 —— 经典 idc 要自己遍历 heads 再逐条判。
    heads.get_all() 实测 54578 条, 所以这里默认只统计不列举 (--limit 才列举)。
    """
    hist = {"call": 0, "jump": 0, "cond_jump": 0, "ret": 0, "indirect": 0}
    total = 0
    rows = []
    lim = _limit(args)
    try:
        for ea in db.heads.get_all():
            ins = db.instructions.get_at(ea)
            if ins is None:
                continue
            total += 1
            try:
                if db.instructions.is_call_instruction(ins):
                    hist["call"] += 1
                if db.instructions.is_jump(ins):
                    hist["jump"] += 1
                if db.instructions.is_conditional_jump(ins):
                    hist["cond_jump"] += 1
                if db.instructions.is_return(ins):
                    hist["ret"] += 1
                if db.instructions.is_indirect_jump_or_call(ins):
                    hist["indirect"] += 1
            except Exception:
                pass
            if lim and len(rows) < lim:
                rows.append({"ea": hex(ea),
                             "disasm": db.instructions.get_disassembly(ins)})
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}
    return {"total": total, "histogram": hist, "sample": rows, "ok": True}


def _operands(db, args, target):
    """单条指令的操作数分解。

    坑（实测）: `MemoryOperand.get_value()` 返回 **dict**
        `{'phrase': 4, 'displacement': 8}`，不是 int；
    `MemoryOperand.is_address` **不存在**（AttributeError）；
    访问方向用 `get_access_type()` → `AccessType.WRITE`。
    """
    ea = _resolve(db, target)
    if ea is None:
        return {"error": "target not found", "target": target}
    ins = db.instructions.get_at(ea)
    if ins is None:
        return {"error": "no instruction at %s" % hex(ea)}
    out = {"ea": hex(ea),
           "disasm": db.instructions.get_disassembly(ins),
           "mnemonic": db.instructions.get_mnemonic(ins),
           "operand_count": db.instructions.get_operands_count(ins),
           "operands": []}
    for o in db.instructions.get_operands(ins):
        rec = {"type": type(o).__name__}
        for a in ("get_value", "is_read", "is_write", "get_access_type",
                  "get_name", "is_floating_point"):
            try:
                v = getattr(o, a)
                rec[a.replace("get_", "")] = v() if callable(v) else v
            except Exception:
                pass
        out["operands"].append(rec)
    out["ok"] = True
    return out


def _names(db, args, target):
    """符号表。get_all() 返回 (ea:int, name:str) 元组。"""
    if target:
        ea = _resolve(db, target)
        if ea is None:
            return {"error": "target not found", "target": target}
        out = {"ea": hex(ea), "names": []}
        for a in ("get_at", "is_public_name", "is_weak_name"):
            try:
                v = getattr(db.names, a)(ea)
                out[a.replace("is_", "").replace("_name", "")] = v
            except Exception:
                pass
        try:
            out["demangled"] = db.names.get_demangled_name(ea)
        except Exception:
            pass
        out["ok"] = True
        return out
    rows = []
    rx, lim = _filter(args), _limit(args)
    for ea, nm in db.names.get_all():
        if rx is not None and not rx.search(nm or ""):
            continue
        rows.append({"ea": hex(ea), "name": nm})
        if lim and len(rows) >= lim:
            break
    return {"count": len(rows), "total": db.names.get_count(),
            "names": rows, "ok": True}


def _demangle(db, args, target):
    """名字反修饰。C++/Rust/Swift 修饰名靠这个还原。

    两条路径都试：`demangle_name(str)` 与 `get_demangled_name(ea)` ——
    前者对未载入的名字也能用，后者要求名字已在库里。
    """
    t = str(target or args.get("name") or "")
    out = {"input": t, "results": []}
    if t:
        try:
            out["results"].append({"via": "demangle_name",
                                   "value": db.names.demangle_name(t)})
        except Exception as exc:
            out["results"].append({"via": "demangle_name",
                                   "error": "%s: %s" % (type(exc).__name__, exc)})
    ea = _as_int(t)
    if ea is not None:
        try:
            out["results"].append({"via": "get_demangled_name",
                                   "value": db.names.get_demangled_name(ea)})
        except Exception as exc:
            out["results"].append({"via": "get_demangled_name",
                                   "error": "%s: %s" % (type(exc).__name__, exc)})
    out["ok"] = bool(out["results"])
    return out


def _strings(db, args):
    """字符串表。StringItem: address/contents/encoding/length/type。"""
    rows = []
    rx, lim = _filter(args), _limit(args)
    minlen = _as_int(args.get("min_len"), 4) or 4
    total = 0
    for s in db.strings.get_all():
        total += 1
        txt = getattr(s, "contents", None)
        if txt is None:
            txt = str(s)
        if len(txt) < minlen:
            continue
        if rx is not None and not rx.search(txt):
            continue
        rows.append({"ea": hex(getattr(s, "address", 0)),
                     "text": txt[:400],
                     "length": getattr(s, "length", None),
                     "type": str(getattr(s, "type", None)),
                     "encoding": str(getattr(s, "encoding", None))})
        if lim and len(rows) >= lim:
            break
    return {"count": len(rows), "total": total, "strings": rows, "ok": True}


def _types(db, args, target):
    """类型库。"""
    out = {"types": [], "count": 0}
    if target:
        try:
            ti = db.types.get_by_name(str(target))
            out["named"] = str(ti)[:200] if ti is not None else None
            if ti is not None:
                try:
                    out["details"] = str(db.types.get_details(ti))[:600]
                except Exception:
                    pass
        except Exception as exc:
            out["error"] = "%s: %s" % (type(exc).__name__, exc)
            return out
        out["ok"] = True
        return out
    rows = []
    rx, lim = _filter(args), _limit(args)
    for ti in db.types.get_all():
        nm = str(ti)[:120]
        if rx is not None and not rx.search(nm):
            continue
        rows.append({"name": nm})
        if lim and len(rows) >= lim:
            break
    out["types"] = rows
    out["count"] = len(rows)
    out["ok"] = True
    return out


def _xrefs(db, args, target):
    """交叉引用。XrefInfo 比经典 idautils.XrefsTo 多 6 个布尔位。

    XrefInfo: from_ea / to_ea / is_call / is_code / is_flow / is_jump /
              is_read / is_write / type / user
    """
    ea = _resolve(db, target)
    if ea is None:
        return {"error": "target not found", "target": target}
    out = {"ea": hex(ea), "direction": args.get("direction") or "to"}
    d = out["direction"]
    try:
        it = db.xrefs.from_ea(ea) if d == "from" else db.xrefs.to_ea(ea)
        rows = []
        for x in it:
            rows.append({
                "from_ea": hex(getattr(x, "from_ea", 0)),
                "to_ea": hex(getattr(x, "to_ea", 0)),
                "type": str(getattr(x, "type", None)),
                "is_code": bool(getattr(x, "is_code", False)),
                "is_call": bool(getattr(x, "is_call", False)),
                "is_jump": bool(getattr(x, "is_jump", False)),
                "is_read": bool(getattr(x, "is_read", False)),
                "is_write": bool(getattr(x, "is_write", False)),
                "user": bool(getattr(x, "user", False)),
            })
            if _limit(args) and len(rows) >= _limit(args):
                break
        out["count"] = len(rows)
        out["xrefs"] = rows
        # 额外: 谁读/写这个数据地址 —— 挖全局变量篡改点时最有用
        if d in ("reads", "writes"):
            helper = (db.xrefs.reads_of_ea if d == "reads"
                      else db.xrefs.writes_to_ea)
            out["refs"] = [hex(x) for x in helper(ea)][:200]
        out["ok"] = True
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    return out


def _comments(db, args, target):
    """注释表。9019 条实测 —— 默认只统计, --limit 才列举。"""
    ea = _resolve(db, target) if target else None
    out = {"comments": []}
    if ea is not None:
        try:
            out["at"] = db.comments.get_at(ea)
        except Exception:
            pass
        try:
            out["extra"] = db.comments.get_extra_at(ea)
        except Exception:
            pass
        out["ok"] = True
        return out
    rows = []
    rx, lim = _filter(args), _limit(args)
    total = 0
    for ci in db.comments.get_all():
        total += 1
        txt = str(getattr(ci, "text", ci))
        if rx is not None and not rx.search(txt):
            continue
        rows.append({"ea": hex(getattr(ci, "address",
                                       getattr(ci, "ea", 0))),
                     "text": txt[:300]})
        if lim and len(rows) >= lim:
            break
    out["count"] = len(rows)
    out["total"] = total
    out["comments"] = rows
    out["ok"] = True
    return out


def _entries(db, args):
    """入口点。EntryInfo: ordinal / address / name。"""
    rows = []
    for e in db.entries.get_all():
        rec = {"address": hex(getattr(e, "address", 0)),
               "ordinal": getattr(e, "ordinal", None),
               "name": getattr(e, "name", None)}
        try:
            rec["has_forwarder"] = bool(e.has_forwarder())
        except Exception:
            pass
        rows.append(rec)
        if _limit(args) and len(rows) >= _limit(args):
            break
    return {"count": len(rows), "total": db.entries.get_count(),
            "entries": rows, "ok": True}


def _imports(db, args):
    """导入表。**get_module_names / get_import_names 都是 generator**,
    不能下标（实测 `TypeError: 'generator' object is not subscriptable`）。
    """
    out = {"modules": [], "imports": []}
    try:
        out["modules"] = list(db.imports.get_module_names())[:200]
    except Exception as exc:
        out["modules_error"] = "%s: %s" % (type(exc).__name__, exc)
    try:
        out["import_count"] = db.imports.get_import_count()
    except Exception:
        out["import_count"] = None
    rx, lim = _filter(args), _limit(args)
    try:
        for nm in db.imports.get_import_names():
            if rx is not None and not rx.search(nm or ""):
                continue
            out["imports"].append(nm)
            if lim and len(out["imports"]) >= lim:
                break
    except Exception as exc:
        out["imports_error"] = "%s: %s" % (type(exc).__name__, exc)
    out["count"] = len(out["imports"])
    out["ok"] = True
    return out


def _segments(db, args):
    """段表。

    坑: `segments.get_all()` 返回 **ida_range.range_t** 对象
    （`ida_range.range_t(0x140001000, 0x14002C000)`），没有 name / perm。
    要名字得用 `get_name(seg)`，而 seg 要从 `get_at(ea)` 拿。
    """
    rows = []
    for r in db.segments.get_all():
        rec = {"start_ea": hex(getattr(r, "start_ea", 0)),
               "end_ea": hex(getattr(r, "end_ea", 0))}
        try:
            seg = db.segments.get_at(getattr(r, "start_ea", 0))
            if seg is not None:
                rec["name"] = db.segments.get_name(seg)
                rec["class"] = db.segments.get_class(seg)
                rec["size"] = db.segments.get_size(seg)
                rec["bitness"] = db.segments.get_bitness(seg)
        except Exception:
            pass
        rows.append(rec)
        if _limit(args) and len(rows) >= _limit(args):
            break
    return {"count": len(rows), "segments": rows, "ok": True}


def _bytes(db, args, target):
    """原始字节 + 反汇编 + 搜索。

    `find_text_between` 是 ida_domain 独有的 —— 经典 idc 要自己遍历。
    """
    ea = _res = _resolve(db, target)
    out = {"searches": []}
    if ea is not None:
        n = _as_int(args.get("length"), 16) or 16
        try:
            b = db.bytes.get_bytes_at(ea, n)
            out["ea"] = hex(ea)
            out["hex"] = b.hex() if b else None
            out["length"] = len(b) if b else 0
        except Exception as exc:
            out["bytes_error"] = "%s: %s" % (type(exc).__name__, exc)
        try:
            out["disassembly"] = db.bytes.get_disassembly_at(ea)
        except Exception:
            pass
        try:
            out["cstring"] = db.bytes.get_cstring_at(ea, 256)
        except Exception:
            pass
    # 搜索: --text 找文本, --name 找十六进制字节
    pat = args.get("text")
    if pat:
        try:
            hits = list(db.bytes.find_text_between(str(pat)))[:50]
            out["searches"].append({"pattern": pat, "kind": "text",
                                    "hits": [hex(h) for h in hits],
                                    "count": len(hits)})
        except Exception as exc:
            out["searches"].append({"pattern": pat, "kind": "text",
                                    "error": "%s" % (type(exc).__name__,)})
    hx = args.get("name")
    if hx:
        try:
            raw = bytes.fromhex(str(hx).replace(" ", ""))
            hits = list(db.bytes.find_binary_sequence(raw))[:50]
            out["searches"].append({"pattern": str(hx), "kind": "bytes",
                                    "hits": [hex(h) for h in hits],
                                    "count": len(hits)})
        except Exception as exc:
            out["searches"].append({"pattern": str(hx), "kind": "bytes",
                                    "error": "%s" % (type(exc).__name__,)})
    out["ok"] = bool(ea is not None or out["searches"])
    return out


def _heads(db, args):
    """所有 head (指令起始) 地址。54578 条实测 —— 默认只给计数。"""
    lim = _limit(args)
    rows = []
    total = 0
    for ea in db.heads.get_all():
        total += 1
        if lim and len(rows) < lim:
            rows.append(hex(ea))
    return {"total": total, "count": len(rows), "heads": rows, "ok": True}


def _flowchart(db, args, target):
    """控制流图。BasicBlock 有 count_predecessors/successors + get_instructions。

    坑: `FlowChart` 的公开属性只有 database/m_database/refresh/size ——
    没有 `.blocks`。但**它可迭代**（`list(fc)` 得到 BasicBlock），
    这是唯一入口。
    """
    ea = _resolve(db, target)
    if ea is None:
        return {"error": "target not found", "target": target}
    f = _func(db, ea)
    if f is None:
        return {"error": "not a function: %s" % hex(ea)}
    try:
        fc = db.functions.get_flowchart(f)
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}
    if fc is None:
        return {"error": "no flowchart (function too large or thunk)"}
    blocks = []
    lim = _limit(args) or 200
    for bb in fc:
        rec = {}
        try:
            rec["instruction_count"] = len(list(bb.get_instructions()))
        except Exception:
            pass
        try:
            rec["preds"] = bb.count_predecessors()
            rec["succs"] = bb.count_successors()
        except Exception:
            pass
        try:
            rec["start_ea"] = hex(bb.start_ea) if hasattr(bb, "start_ea") else None
        except Exception:
            pass
        blocks.append(rec)
        if len(blocks) >= lim:
            break
    payload = {"ea": hex(ea), "block_count": len(blocks), "blocks": blocks,
               "ok": True}
    # 回边 = 循环下界
    try:
        payload["back_edges"] = sum(1 for b in blocks
                                    if (b.get("preds") or 0) > 0
                                    and (b.get("succs") or 0) > 0)
    except Exception:
        pass
    return payload


def _decompile(db, args, target):
    """Hex-Rays 反编译。

    坑: 经典 `ida_hexrays.decompile(ea)` 在 idalib 里不直接用；
    走 `functions.get_pseudocode(f)` → `PseudocodeFunction.text`。
    实测 windbg-installer.exe 的 sub_140001000 → 2344 字符。
    """
    ea = _resolve(db, target)
    if ea is None:
        return {"error": "target not found", "target": target}
    f = _func(db, ea)
    if f is None:
        return {"error": "not a function: %s" % hex(ea)}
    try:
        pc = db.functions.get_pseudocode(f)
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc),
                "ea": hex(ea)}
    text = getattr(pc, "text", None)
    if text is None:
        text = str(pc)
    if not text or text.strip() in ("", "None"):
        return {"error": "decompiler returned empty (hexrays unavailable?)",
                "ea": hex(ea)}
    out = {"ea": hex(ea), "name": str(getattr(f, "name", "")),
           "pseudocode": text, "chars": len(text),
           "lines": text.count("\n") + 1}
    # 本地变量表 —— 挖栈布局用
    try:
        lvs = db.functions.get_local_variables(f)
        out["local_var_count"] = len(lvs)
        out["local_vars"] = [
            {"name": str(getattr(v, "name", "")),
             "type": str(getattr(v, "type", ""))[:80]}
            for v in lvs[:60]]
    except Exception:
        pass
    out["ok"] = True
    return out


def _microcode(db, args, target):
    """微码 (MMAT_GENERATED/GENERATED_FINAL 等)。

    `functions.get_microcode(f)` 返回 MicroBlockArray, 不是文本 ——
    这里只报块数/指令数, 正文交给 --out 落盘。
    """
    ea = _resolve(db, target)
    if ea is None:
        return {"error": "target not found", "target": target}
    f = _func(db, ea)
    if f is None:
        return {"error": "not a function: %s" % hex(ea)}
    try:
        mc = db.functions.get_microcode(f)
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc), "ea": hex(ea)}
    out = {"ea": hex(ea), "type": type(mc).__name__}
    try:
        out["block_count"] = len(list(mc))
    except Exception:
        pass
    out["text"] = str(mc)[:8000]
    out["chars"] = len(str(mc))
    out["ok"] = True
    return out


def _write_rename(db, args, target):
    """改名。走 names.set_name(ea, name)，并对函数同步 functions.set_name。"""
    ea = _resolve(db, target)
    new = args.get("new_name") or args.get("name")
    if ea is None:
        return {"error": "target not found", "target": target}
    if not new:
        return {"error": "--new-name 必填"}
    out = {"ea": hex(ea), "new_name": new, "steps": []}
    try:
        ok = db.names.set_name(ea, str(new))
        out["steps"].append({"via": "names.set_name", "ok": bool(ok)})
    except Exception as exc:
        out["steps"].append({"via": "names.set_name",
                             "error": "%s: %s" % (type(exc).__name__, exc)})
    f = _func(db, ea)
    if f is not None:
        try:
            ok2 = db.functions.set_name(f, str(new))
            out["steps"].append({"via": "functions.set_name", "ok": bool(ok2)})
        except Exception as exc:
            out["steps"].append({"via": "functions.set_name",
                                 "error": "%s" % (type(exc).__name__,)})
    # 回读
    try:
        out["read_back"] = db.names.get_at(ea)
        out["read_back_ok"] = (out["read_back"] == str(new))
    except Exception:
        out["read_back_ok"] = None
    out["ok"] = bool(out["read_back_ok"])
    return out


def _write_comment(db, args, target):
    """写注释。comments.set_at(ea, text) / functions.set_comment(f, text)。"""
    ea = _resolve(db, target)
    txt = args.get("text") or args.get("name")
    if ea is None:
        return {"error": "target not found", "target": target}
    if not txt:
        return {"error": "--text 必填"}
    out = {"ea": hex(ea), "text": txt, "steps": []}
    try:
        db.comments.set_at(ea, str(txt))
        out["steps"].append({"via": "comments.set_at", "ok": True})
    except Exception as exc:
        out["steps"].append({"via": "comments.set_at",
                             "error": "%s: %s" % (type(exc).__name__, exc)})
    f = _func(db, ea)
    if f is not None:
        try:
            db.comments.set_at(ea, str(txt))
            out["steps"].append({"via": "comments.set_at(func)",
                                 "ok": True})
        except Exception:
            pass
    try:
        out["read_back"] = db.comments.get_at(ea)
        out["read_back_ok"] = (str(out["read_back"]) == str(txt))
    except Exception:
        out["read_back_ok"] = None
    out["ok"] = bool(out["read_back_ok"])
    return out


def _write_set_type(db, args, target):
    """应用类型。types.apply_declaration_at(ea, decl) 是唯一能改签名的写口。"""
    ea = _resolve(db, target)
    decl = args.get("sig") or args.get("text") or args.get("name")
    if ea is None:
        return {"error": "target not found", "target": target}
    if not decl:
        return {"error": "--sig 必填 (C 声明, 如 'int __fastcall f(int)'）"}
    out = {"ea": hex(ea), "decl": decl, "steps": []}
    try:
        ok = db.types.apply_declaration_at(ea, str(decl))
        out["steps"].append({"via": "types.apply_declaration_at",
                             "ok": bool(ok)})
    except Exception as exc:
        out["steps"].append({"via": "types.apply_declaration_at",
                             "error": "%s: %s" % (type(exc).__name__, exc)})
    f = _func(db, ea)
    if f is not None:
        try:
            out["read_back"] = db.functions.get_signature(f)
            out["read_back_ok"] = bool(out["read_back"])
        except Exception:
            out["read_back_ok"] = None
    out["ok"] = any(s.get("ok") for s in out["steps"])
    return out


def _write_patch(db, args, target):
    """写字节。

    **绝不碰原文件** —— 本动词只在 `--apply` 显式给出时才落盘，且落盘目标是
    staging 副本（由 main 的 stage_copy 提供）。默认只做 dry-run。
    """
    ea = _resolve(db, target)
    hx = args.get("bytes") or args.get("text")
    if ea is None:
        return {"error": "target not found", "target": target}
    if not hx:
        return {"error": "--bytes 必填 (十六进制, 如 '9090'）"}
    try:
        raw = bytes.fromhex(str(hx).replace(" ", ""))
    except Exception as exc:
        return {"error": "hex 解析失败: %s" % exc}
    out = {"ea": hex(ea), "hex": raw.hex(), "size": len(raw),
           "apply": bool(args.get("apply"))}
    try:
        before = db.bytes.get_bytes_at(ea, len(raw))
        out["before"] = before.hex() if before else None
    except Exception:
        pass
    if not out["apply"]:
        out["note"] = "dry-run；加 --apply 才写入"
        out["ok"] = True
        return out
    try:
        ok = db.bytes.patch_bytes(ea, raw)
        out["patched"] = bool(ok)
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        out["patched"] = False
    try:
        after = db.bytes.get_bytes_at(ea, len(raw))
        out["after"] = after.hex() if after else None
        out["read_back_ok"] = (out.get("after") == raw.hex())
    except Exception:
        out["read_back_ok"] = None
    out["ok"] = bool(out.get("read_back_ok"))
    return out


def _write_create_func(db, args, target):
    """建函数。functions.create(ea) -> bool。"""
    ea = _resolve(db, target)
    if ea is None:
        return {"error": "target not found", "target": target}
    out = {"ea": hex(ea)}
    try:
        out["created"] = bool(db.functions.create(ea))
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        out["created"] = False
    try:
        f = _func(db, ea)
        out["read_back"] = str(getattr(f, "name", None))
        out["read_back_ok"] = f is not None
    except Exception:
        out["read_back_ok"] = None
    out["ok"] = bool(out.get("created"))
    return out


def _write_del_func(db, args, target):
    """删函数。functions.remove(f)。不可逆，需 --apply 双确认。"""
    ea = _resolve(db, target)
    if ea is None:
        return {"error": "target not found", "target": target}
    f = _func(db, ea)
    if f is None:
        return {"error": "not a function: %s" % hex(ea)}
    out = {"ea": hex(ea), "name": str(getattr(f, "name", "")),
           "apply": bool(args.get("apply"))}
    if not out["apply"]:
        out["note"] = "dry-run；加 --apply 才删除"
        out["ok"] = True
        return out
    try:
        db.functions.remove(f)
        out["removed"] = True
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        out["removed"] = False
    try:
        out["read_back_ok"] = (_func(db, ea) is None)
    except Exception:
        out["read_back_ok"] = None
    out["ok"] = bool(out.get("removed"))
    return out


BUILDERS = {
    "info": lambda db, a, t: _info(db, a),
    "funcs": _funcs,
    "disasm": _disasm,
    "insns": lambda db, a, t: _insns(db, a),
    "operands": _operands,
    "names": _names,
    "demangle": _demangle,
    "strings": lambda db, a, t: _strings(db, a),
    "types": _types,
    "xrefs": _xrefs,
    "comments": _comments,
    "entries": lambda db, a, t: _entries(db, a),
    "imports": lambda db, a, t: _imports(db, a),
    "segments": lambda db, a, t: _segments(db, a),
    "bytes": _bytes,
    "heads": lambda db, a, t: _heads(db, a),
    "flowchart": _flowchart,
    "decompile": _decompile,
    "microcode": _microcode,
    "rename": _write_rename,
    "set-comment": _write_comment,
    "set-type": _write_set_type,
    "patch": _write_patch,
    "create-func": _write_create_func,
    "del-func": _write_del_func,
}
'''
s = io.open(r"ops\ida-lib.py", encoding="utf-8", newline="").read()
s = s + PART2.replace("\n", "\n")
io.open(r"ops\ida-lib.py", "w", encoding="utf-8", newline="").write(s)
print("appended, total bytes:", len(s))
