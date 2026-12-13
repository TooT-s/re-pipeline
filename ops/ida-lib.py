# -*- coding: utf-8 -*-
"""IDA Pro 驱动 (idalib 版) —— 进程内使用 ida_domain。

与 ops/ida-batch.py 的分工
─────────────────────────────────────────────────────────────────────────────
  ops/ida-batch.py   idat.exe -S 子进程 + 经典 idc/ida_*/idautils。
                    优点: 兼容所有 IDA 版本; 缺点: **不能用 ida_domain**。
  ops/ida-lib.py     本文件。import idapro → ida_domain.Database.open()。
                    优点: ida_domain 的 400+ 个方法全部可达, 无子进程开销
                          (实测同一 PE: idat 3.9s vs idalib 2.1s);
                    缺点: 必须 `import idapro` 且 IDA 已激活。

为什么必须两条并存 —— 实测 2026-12-05
    idat -S 里 `import ida_domain` 抛
        ImportError: The IDA library can only be run in a separate process
                     and cannot be loaded within IDA itself.
    反过来 idalib 里 `ida_hexrays.decompile()` 要走 `db.pseudocode` 而不是
    经典入口。两条 API 面互斥, 所以驱动也必须有两个。

证据纪律
    和其余 8 个驱动一致: 每个动词都产出断言, 退出码 0=pass/1=fail/2=partial。
    **判据只认真实产物, 不认真实性无法验证的"看起来成功"** —— 例如
    `get_pseudocode` 返回非空字符串才算解编译成功, 而不是"没抛异常就算"。

用法
    python ops/ida-lib.py <verb> <binary> [target] [flags]
    python ops/ida-lib.py verbs
"""

import argparse
import io
import json
import os
import shutil
import sys
import tempfile
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import recli  # noqa: E402


# ══════════════════════════════════════════════════════════════════════════
# 动词表
#
# 分成三类, 与 ida-batch.py 的 16 个动词**取并集**后再补 ida_domain 独有的能力:
#   读者 (12): funcs disasm insns operands names strings types xrefs
#              comments entries imports segments bytes heads flowchart
#   写者 (6):  rename set-comment set-type patch create-func del-func
#   重活 (3):  decompile microcode pseudocode-xrefs
# 括号里是 ida_domain 的方法名, 便于审计"到底用了哪个 API"。
# ══════════════════════════════════════════════════════════════════════════

VERBS = (
    # ── 元信息 ──
    "info",          # db.format/bitness/sha256/md5/filesize/start_ip
    "funcs",         # functions.get_all / get_at / get_name / get_disassembly
    # ── 指令层 (ida_domain.instructions, 23 个方法) ──
    "disasm",        # instructions.get_between + get_disassembly + get_mnemonic
    "insns",         # instructions.get_all + 23 个判定 (is_call/is_jump/...)
    "operands",      # instructions.get_operands + Operand.get_value/is_address
    # ── 命名层 (names, 16 个方法) ──
    "names",         # names.get_all / get_at / is_public / is_weak
    "demangle",      # names.demangle_name / get_demangled_name
    # ── 字符串 / 类型 / 交叉引用 ──
    "strings",       # strings.get_all (带 StringType)
    "types",         # types.get_all / get_by_name / get_details
    "xrefs",         # xrefs.to_ea / from_ea / calls_to_ea / reads_of_ea ...
    # ── 注释 / 入口 / 导入 / 段 ──
    "comments",      # comments.get_all / get_at / get_extra_at
    "entries",       # entries.get_all / get_by_name / get_by_ordinal
    "imports",       # imports.get_all_modules / get_imports_for_module
    "segments",      # segments.get_all / get_at / get_by_name
    "bytes",         # bytes.get_bytes_at / get_cstring_at / find_text_between
    "heads",         # heads.get_all / get_next / get_previous
    # ── 控制流 ──
    "flowchart",     # functions.get_flowchart + BasicBlock
    # ── 反编译 (pseudocode) ──
    "decompile",     # functions.get_pseudocode -> PseudocodeFunction.text
    "microcode",     # functions.get_microcode
    "rewrite",       # microcode.generate + merge/split/optlocal + verify
    # ── 写者 ──
    "rename",        # names.set_name / functions.set_name
    "set-comment",   # comments.set_at / set_extra_at / functions.set_comment
    "set-type",      # types.apply_at / apply_declaration_at
    "patch",         # bytes.patch_bytes (staged 副本, 不碰原文件)
    "create-func",   # functions.create
    "del-func",      # functions.remove
    # ── 批处理 ──
    "batch",         # 一次加载跑多个动词
    "script",        # 用户脚本逃生舱 (拿到 db 对象)
)

# 需要 target 参数的动词
# insns 遍历全库 heads, 不要 target; 需要区间时用 --length 收窄
NEEDS_TARGET = ("decompile", "disasm", "microcode", "rewrite", "operands",
                "xrefs", "rename", "set-comment", "set-type", "patch",
                "flowchart", "create-func", "del-func", "demangle")
NEEDS_SCRIPT = ("script",)

# 会写数据库的动词 —— 需要 staging 副本, 绝不碰原文件
WRITE_VERBS = ("rename", "set-comment", "set-type", "patch", "create-func",
               "del-func")



# ══════════════════════════════════════════════════════════════════════════
# 原生 stdout 隔离
#
# 为什么必须做到 fd 级 —— 实测 2026-12-05
#   idalib 启动时会加载 IDA 的插件目录（findcrypt / protobuf-finder /
#   abyss filter），它们把 banner **直接写 fd 1**：
#       abyss: loading filters... / Findcrypt v0.2 by David BERARD / ...
#   这段是 C 层输出，`idapro.enable_console_messages(False)` 压不住，
#   `contextlib.redirect_stdout` 也拦不住（它只换 sys.stdout 对象）。
#   结果 65 行垃圾插在 JSON 前面，`json.loads(stdout)` 直接失败。
#
#   做法与 ops/bn-batch.py 同构：dup 一份 fd 1 存档 → dup2 到临时文件 →
#   用完 dup2 还原。中途任何 C 层写 fd 1 的文字都落进临时文件。
# ══════════════════════════════════════════════════════════════════════════

def _silence_native_stdout():
    saved_fd = os.dup(1)
    tmp = tempfile.NamedTemporaryFile(prefix="ida-noise-", suffix=".log",
                                      delete=False)
    os.dup2(tmp.fileno(), 1)
    saved_stdout = sys.stdout
    sys.stdout = tmp
    return saved_fd, saved_stdout, tmp


def _restore_native_stdout(state):
    saved_fd, saved_stdout, tmp = state
    try:
        tmp.flush()
    except Exception:
        pass
    try:
        os.dup2(saved_fd, 1)
    except Exception:
        pass
    try:
        os.close(saved_fd)
    except Exception:
        pass
    sys.stdout = saved_stdout
    try:
        tmp.close()
    except Exception:
        pass



def _sanitize(obj, depth=0):
    """把 ida_domain 的返回对象压成 JSON 可序列化的形状。

    实测 2026-12-05: `db.compiler_information` 返回 **CompilerInformation 对象**
    而不是 str —— 直接塞进 payload 会在 `json.dump` 时炸
    `TypeError: Object of type CompilerInformation is not JSON serializable`,
    而那时信封已经写了一半, 于是 stdout 是**截断的 JSON**（1790 字节处断）。
    这类"半截输出"比报错更危险: 消费方 `json.loads` 失败却以为是解析代码的问题。

    这里是纵深防御: 每个动词都尽量自己 str(), 但漏网的也在出口处兜住。
    """
    if depth > 8:
        return str(obj)[:200]
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, (list, tuple, set)):
        return [_sanitize(x, depth + 1) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _sanitize(v, depth + 1) for k, v in obj.items()}
    # 枚举先试 name, 再退 str
    for attr in ("name", "value"):
        try:
            v = getattr(obj, attr)
            if isinstance(v, (str, int, float, bool)):
                return v
        except Exception:
            pass
    return str(obj)[:400]


def _as_int(v, default=None):
    """字面量转 int。纯数字/0x 十六进制; 解析失败给 default。"""
    if v is None or v == "":
        return default
    if isinstance(v, int):
        return v
    try:
        s = str(v).strip()
        return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    except Exception:
        return default


def _resolve(db, target):
    """名字优先, 其次 0x 地址。返回 ea 或 None。失败不抛。

    ida_domain 的坑: functions.get_name() 接受 **func_t 对象**而不是 int
    （实测 `get_name(0x140001000)` → `AttributeError: 'int' object has no
    attribute 'start_ea'`）。所以这里统一先拿 func_t 再取名字。
    """
    if not target:
        return None
    ea = _as_int(target)
    if ea is not None:
        return ea
    t = str(target)
    try:
        f = db.functions.get_by_name(t)
        if f is not None:
            return getattr(f, "start_ea", None)
    except Exception:
        pass
    # 退一步: 遍历名字表精确匹配
    try:
        lim = 200000
        for i, (a, n) in enumerate(db.names.get_all()):
            if n == t:
                return a
            if i > lim:
                break
    except Exception:
        pass
    return None


def _func(db, ea):
    """ea -> func_t（找不到返回 None）。"""
    try:
        return db.functions.get_at(ea)
    except Exception:
        return None


def _fname(db, fa):
    """func_t / ea -> 名字。"""
    try:
        if isinstance(fa, int):
            f = _func(db, fa)
            return db.names.get_at(fa) if f is None else str(f.name)
        return str(fa.name)
    except Exception:
        try:
            return db.names.get_at(getattr(fa, "start_ea", fa))
        except Exception:
            return None


def _limit(args):
    v = args.get("limit")
    try:
        return int(v) if v else None
    except Exception:
        return None


def _filter(args):
    pat = args.get("filter")
    if not pat:
        return None
    import re
    try:
        return re.compile(pat)
    except Exception:
        return None


def _bounded(iterable, args):
    """按 --filter / --limit 收窄可迭代对象。

    顺序是**先过滤再计数**: 否则 --filter 命中 0 条时 --limit 已经吃掉前 N 条,
    消费方看到"0 条"却以为是全量扫描的结果。
    """
    rx, lim = _filter(args), _limit(args)
    n = 0
    for x in iterable:
        if rx is not None:
            s = x if isinstance(x, str) else str(x)
            if not rx.search(s):
                continue
        yield x
        n += 1
        if lim and n >= lim:
            return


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
            if isinstance(v, int) and (key.endswith("_ea") or key == "start_ip"):
                out[key] = hex(v)
            elif isinstance(v, (str, int, float, bool)) or v is None:
                out[key] = v
            else:
                # compiler_information 是对象, 不是 str —— 实测会炸 json.dump
                out[key] = str(v)[:300]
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
    else:
        out["hashes_computed"] = True
    try:
        out["function_count"] = len(list(db.functions.get_all()))
    except Exception:
        out["function_count"] = None
    try:
        out["name_count"] = db.names.get_count()
    except Exception:
        out["name_count"] = None
    if out.get("hash_note") is None:
        out.pop("hash_note", None)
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

    # 段表先建一次：by_section 需要「某个 ea 属于哪个段」。
    # 这里不能省 —— `cli-ida` 与 `cli-ghidra` 都报 by_section，只有
    # `cli-idalib` 报 `{}`，于是**同一个二进制、同一个 IDA 内核**，
    # 两条路径给出的段分布一个是 794/615/136/43、另一个是空。
    # 那个空不是「这个二进制没有段」，而是「这条路径没算」——
    # 正是 AGENTS.md §0.4 第 2 条要防的形态：结论看似成立，
    # 而判据的输入量是 0。交叉核对靠 by_section 对齐段，缺了它
    # cli-idalib 就只能验总数、验不了分布。
    _segs = []
    try:
        for r in db.segments.get_all():
            try:
                _segs.append((int(getattr(r, "start_ea", 0)),
                              int(getattr(r, "end_ea", 0)),
                              str(db.segments.get_name(
                                  db.segments.get_at(getattr(r, "start_ea", 0)))
                                  or "")))
            except Exception:  # noqa: BLE001
                _segs.append((int(getattr(r, "start_ea", 0)),
                              int(getattr(r, "end_ea", 0)), ""))

        def _sect_of(ea):
            for s, e, nm in _segs:
                if s <= ea < e:
                    return nm
            return None
    except Exception:  # noqa: BLE001
        def _sect_of(ea):
            return None

    # 先数全、再截断（同 ghidra-batch.py 的理由）：凑够 lim 就 break 会让
    # 驱动不知道总数，而信封仍会声称一个 total —— 那是假信息，不是 unknown。
    scanned_bs = {}
    rows = []
    for fa in db.functions.get_all():
        nm = str(getattr(fa, "name", ""))
        ea = int(getattr(fa, "start_ea", 0))
        # by_section 按**扫描面**统计（filter 之前）—— 否则 filter 不匹配时
        # 整张表塌成 {}，与「整个程序没有函数」不可区分。
        _k = str(_sect_of(ea))
        scanned_bs[_k] = scanned_bs.get(_k, 0) + 1
        if rx is not None and not rx.search(nm):
            continue
        rec = {"ea": hex(ea), "name": nm, "section": _sect_of(ea)}
        try:
            sz = getattr(fa, "size")
            rec["size"] = sz() if callable(sz) else sz
        except Exception:
            rec["size"] = None
        rows.append(rec)
    total = len(rows)
    matched = total                       # filter 之后的匹配数
    # by_section_matched：本次返回（含 filter+limit）里的分布，与扫描面分开报
    matched_bs = {}
    for r in rows:
        k = str(r.get("section"))
        matched_bs[k] = matched_bs.get(k, 0) + 1
    scanned_bs = dict(sorted(scanned_bs.items(), key=lambda x: -x[1]))
    matched_bs = dict(sorted(matched_bs.items(), key=lambda x: -x[1]))
    if lim:
        rows = rows[:lim]
    return {"count": len(rows), "functions": rows, "single": False,
            "total": total, "matched": matched,
            "by_section": scanned_bs, "by_section_matched": matched_bs,
            "filter": args.get("filter") or None, "ok": True}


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
        # 键名**显式映射**。旧实现用
        #   a.replace("is_", "").replace("_name", "")
        # 猜键名, 而 "get_at" 没有 "is_" 也没有 "_name" → 键仍是 "get_at",
        # 而 evaluate() 读的是 payload["at"] → 永远拿不到 → 被报成
        # "unknown: 该地址有名字"。实测 2026-12-05。
        out = {"ea": hex(ea)}
        KEYMAP = (("get_at", "at"), ("is_public_name", "public"),
                  ("is_weak_name", "weak"))
        for meth, key in KEYMAP:
            try:
                out[key] = getattr(db.names, meth)(ea)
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
    total = 0        # 全部字符串（不限 minlen / 正则）—— 既有语义，保持不变
    matched = 0      # 通过 minlen + 正则的条数 —— caps 用这个
    # 2026-12-06：原来 rows 与 total 一起在 break 处停下，于是 limit=5 时
    # total=5（真实 704），caps 写成 returned=5/total=5/truncated=False，
    # 把「截断」说成「全在这儿」。total 是唯一能证明"还有更多"的数，
    # 不能在拿到 lim 时先停 —— 收集可以停，计数不能。
    for s in db.strings.get_all():
        total += 1
        txt = getattr(s, "contents", None)
        if txt is None:
            txt = str(s)
        if len(txt) < minlen:
            continue
        if rx is not None and not rx.search(txt):
            continue
        matched += 1
        if lim and len(rows) >= lim:
            continue          # 不再收集，但仍要继续数 matched / total
        rows.append({"ea": hex(getattr(s, "address", 0)),
                     "text": txt[:400],
                     "length": getattr(s, "length", None),
                     "type": str(getattr(s, "type", None)),
                     "encoding": str(getattr(s, "encoding", None))})
    return {"count": len(rows), "total": total, "matched": matched,
            "strings": rows, "ok": True}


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
    # 先数全、再截断（同 funcs）：否则 caps.total 会把返回数当总量。
    total = len(rows)
    if lim:
        rows = rows[:lim]
    out["types"] = rows
    out["count"] = len(rows)
    out["total"] = total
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
    total = 0        # 全部注释 —— 既有语义
    matched = 0      # 通过正则的条数 —— caps 用这个
    # 同 _strings：收集到 lim 就停，但计数必须继续，否则 total 会停在
    # lim 上，caps 把截断说成「全在这儿」（2026-12-06 实测 4119 条报成 5）。
    for ci in db.comments.get_all():
        total += 1
        txt = str(getattr(ci, "text", ci))
        if rx is not None and not rx.search(txt):
            continue
        matched += 1
        if lim and len(rows) >= lim:
            continue
        rows.append({"ea": hex(getattr(ci, "address",
                                       getattr(ci, "ea", 0))),
                     "text": txt[:300]})
    out["count"] = len(rows)
    out["total"] = total
    out["matched"] = matched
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
    #
    # 两条 API 的返回形状**不同**, 实测 2026-12-05:
    #   find_text_between(text, start_ea=None, end_ea=None,
    #                     flags=SearchFlags.DOWN) -> Optional[ea_t]   ← 单值!
    #   find_binary_sequence(pattern: bytes, start_ea=None, end_ea=None)
    #                                           -> List[ea_t]        ← 列表
    #   find_binary_sequence 只吃 **bytes**, 传 str 报
    #       InvalidParameterError: must be bytes
    # 旧实现对 find_text_between 的返回值做 `list(...)` —— 拿到 int 就 TypeError,
    # 被吞成 "error: TypeError", 于是 --text 永远 unknown。
    pat = args.get("text")
    if pat:
        rec = {"pattern": str(pat), "kind": "text"}
        try:
            hit = db.bytes.find_text_between(str(pat))
            # 单值语义: None = 没找到; int = 首个命中
            rec["hits"] = [hex(hit)] if hit else []
            rec["count"] = 1 if hit else 0
            rec["note"] = "find_text_between 只给首个命中"
            # 想要全部, 得在命中之后继续往下搜
            if hit:
                more, cur = [], hit
                for _ in range(49):
                    nxt = db.bytes.find_text_between(
                        str(pat), start_ea=cur + 1)
                    if not nxt:
                        break
                    more.append(hex(nxt))
                    cur = nxt
                rec["hits"] += more
                rec["count"] = len(rec["hits"])
                rec["note"] = "首个命中后向前续搜"
        except Exception as exc:
            rec["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:80])
        out["searches"].append(rec)
    hx = args.get("name")
    if hx:
        rec = {"pattern": str(hx), "kind": "bytes"}
        try:
            raw = bytes.fromhex(str(hx).replace(" ", ""))
            hits = list(db.bytes.find_binary_sequence(raw))[:50]
            rec["hits"] = [hex(h) for h in hits]
            rec["count"] = len(hits)
        except ValueError as exc:
            rec["error"] = "十六进制解析失败: %s" % str(exc)[:60]
        except Exception as exc:
            rec["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:80])
        out["searches"].append(rec)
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
        ci = db.comments.get_at(ea)
        # 坑: get_at() 返回 **CommentInfo 对象**（ea / comment / repeatable），
        # 不是 str。旧实现 `str(ci) == str(txt)` 恒假 —— 实测
        # CommentInfo(ea=5368713216, comment='probe comment', repeatable=False)，
        # 于是"写成功却报 fail"。真值在 .comment 上。
        out["read_back"] = getattr(ci, "comment", None) if ci is not None else None
        out["read_back_raw"] = str(ci)[:160] if ci is not None else None
        out["read_back_ok"] = (out["read_back"] == str(txt))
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
        # 坑 1: `Bytes` **没有 patch_bytes**（实测 82 个方法里只有
        # patch_byte_at / patch_bytes_at / patch_word_at / patch_dword_at /
        # patch_qword_at / set_*_at）。旧实现调 patch_bytes 直接
        # `AttributeError: 'Bytes' object has no attribute 'patch_bytes'`。
        # 坑 2: `patch_bytes_at` 返回 **None**（不是 bool）—— 它应用成功也不
        # 告诉你，所以"返回值真假"绝不能当判据。对照: patch_byte_at(单字节)
        # 返回 True。实测 2026-12-05。
        ret = db.bytes.patch_bytes_at(ea, raw)
        out["raw_return"] = repr(ret)[:60]
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    try:
        after = db.bytes.get_bytes_at(ea, len(raw))
        out["after"] = after.hex() if after else None
        out["read_back_ok"] = (out.get("after") == raw.hex())
        out["patched"] = bool(out["read_back_ok"])
    except Exception:
        out["read_back_ok"] = None
        out["patched"] = False
    # 原始字节 —— patch 之后仍可通过 get_original_bytes_at 取回，
    # 这是 ida_domain 独有的一层保险（经典 idc 要自己另存）。
    try:
        orig = db.bytes.get_original_bytes_at(ea, len(raw))
        out["original"] = orig.hex() if orig else None
    except Exception:
        pass
    out["ok"] = bool(out.get("read_back_ok"))
    return out


def _write_create_func(db, args, target):
    """建函数。functions.create(ea) -> bool。"""
    ea = _resolve(db, target)
    if ea is None:
        return {"error": "target not found", "target": target}
    out = {"ea": hex(ea)}
    existed = _func(db, ea) is not None
    out["existed_before"] = existed
    try:
        rc = db.functions.create(ea)
        out["create_returned"] = bool(rc)
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        out["create_returned"] = None
    # create() 返回 False 有两种含义: "失败" 与 "该地址本来就有函数"。
    # 唯一可靠判据是**之后这个 ea 上到底有没有函数**, 而且必须校验
    # 拿到的是否真的从这个 ea 开始 —— 实测 create(0x140002000) 之后
    # get_at(0x140002000) 返回的是前一个函数 sub_140001FC0（start_ea 更小）。
    try:
        f = _func(db, ea)
        out["read_back"] = str(getattr(f, "name", None))
        out["read_back_start_ea"] = hex(getattr(f, "start_ea", 0)) if f else None
        out["read_back_ok"] = bool(
            f is not None and getattr(f, "start_ea", None) == ea)
    except Exception:
        out["read_back_ok"] = None
    out["ok"] = bool(out.get("read_back_ok"))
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
        # 坑: `Functions.remove(ea: ea_t) -> bool` 收的是 **int 起始地址**,
        # 不是 func_t。传对象会 `TypeError: in method 'is_mapped',
        # argument 1 of type 'ea_t'`（它内部把 func_t 当 ea 用）。实测 2026-12-05。
        db.functions.remove(ea)
        out["removed"] = True
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        out["removed"] = False
    try:
        f2 = _func(db, ea)
        # get_at(ea) 可能返回**包含** ea 的外层函数, 所以必须比 start_ea
        out["read_back"] = str(getattr(f2, "name", None)) if f2 else None
        out["read_back_ok"] = bool(
            f2 is None or getattr(f2, "start_ea", None) != ea)
    except Exception:
        out["read_back_ok"] = None
    out["ok"] = bool(out.get("removed"))
    return out


def _rewrite(db, args, target):
    """微码图改写 —— 去扁平化的真正原语。

    为什么这条必须在 idalib 侧而不是 ida-batch.py(idat) 侧:
      实测 2026-12-05, 在 idat 进程内 import ida_domain 直接抛
      `ImportError: The IDA library can only be run in a separate process
       and cannot be loaded within IDA itself.`
      —— idalib 与 idat 是互斥的两种宿主, ida_domain 只认 idalib。

    已验证的原语 (windbg-installer.exe sub_140014AA0, PREOPTIMIZED 627 块):
      merge_blocks()                 -> True,  627 -> 317 块
      remove_empty_and_unreachable() -> False, 无可删
      split_block(b, ins.next)       -> MicroBlock, 317 -> 318 块
      optimize_local()               -> PREOPTIMIZED 上无事可做
      verify()                       -> 成功返回 **None**, 不是 True/False
    """
    ea = _resolve(db, target)
    if ea is None:
        return {"error": "target not found", "target": target}
    f = _func(db, ea)
    if f is None:
        return {"error": "not a function: %s" % hex(ea), "target": target}

    try:
        from ida_domain import microcode as mc
    except Exception as exc:
        return {"error": "ida_domain.microcode unavailable: %s: %s"
                         % (type(exc).__name__, exc), "ea": hex(ea)}

    _MAT = {
        "generated": mc.MicroMaturity.GENERATED,
        "preoptimized": mc.MicroMaturity.PREOPTIMIZED,
        "locopt": mc.MicroMaturity.LOCOPT,
        "calls": mc.MicroMaturity.CALLS,
        "glbopt1": mc.MicroMaturity.GLBOPT1,
        "glbopt2": mc.MicroMaturity.GLBOPT2,
        "glbopt3": mc.MicroMaturity.GLBOPT3,
        "lvars": mc.MicroMaturity.LVARS,
    }
    want = str(args.get("level") or "preoptimized").lower()
    if want not in _MAT:
        want = "preoptimized"

    def _gen(mat, build=True):
        return db.microcode.generate(f, maturity=mat, build_graph=build)

    def _gen_warm(mat, tries=3):
        """生成微码图，并跳过 IDA 的"首次调用残缺图"。

        实测 2026-12-05 (libflutter sub_781B34, 16340 字节):
          第 1 次 generate(PREOPTIMIZED, build_graph=True) -> 1810 块 / **0 条边**
          第 2 次同一调用                                -> 1862 块 / 2296 条边
          之后每次都对。块数还不同（1810 vs 1862），说明第一次拿到的是
          **未完成构建的中间态**，不是"这个函数没边"。
        危害：merge_blocks() 内部会调 remove_empty_and_unreachable_blocks()，
        在零边图上整张图被判为不可达，1810 块被清成 2 个空块，而 verify()
        仍然返回 None（通过）—— 静默数据销毁。
        所以这里必须重试到拿到边为止，拿不到就明确报错而不是继续改。
        """
        arr = None
        hist = []
        for _ in range(max(1, tries)):
            arr = _gen(mat)
            try:
                n, e = 0, 0
                for b in arr.blocks():
                    n += 1
                    e += len(list(b.successor_serials or []))
            except Exception:
                n, e = 0, 0
            hist.append((n, e))
            # 有边, 或本来就是单块/空函数 -> 可用
            if e > 0 or n <= 2:
                return arr, hist
            try:
                arr.build_graph()
                n2, e2 = 0, 0
                for b in arr.blocks():
                    n2 += 1
                    e2 += len(list(b.successor_serials or []))
                hist.append((n2, e2))
                if e2 > 0 or n2 <= 2:
                    return arr, hist
            except Exception:
                pass
        return arr, hist

    def _stats(arr):
        """自归一化的图指标。规模相关量同时给出分子/分母。"""
        try:
            blocks = list(arr.blocks(skip_sentinels=True))
        except Exception:
            try:
                blocks = list(arr.blocks())
            except Exception as exc:
                return {"error": "%s: %s" % (type(exc).__name__, exc)}
        n = len(blocks)
        if n == 0:
            return {"blocks": 0, "edges": 0}
        indeg, outdeg, edges = {}, {}, 0
        for b in blocks:
            s = [int(x) for x in (b.successor_serials or [])]
            outdeg[int(b.serial)] = s
            edges += len(s)
            for t in s:
                indeg[t] = indeg.get(t, 0) + 1
        top = sorted(indeg.items(), key=lambda kv: -kv[1])[:1]
        hub = top[0][0] if top else None
        only_hub = sum(1 for s in outdeg.values() if len(s) == 1 and s[0] == hub)
        return {
            "blocks": n,
            "edges": edges,
            # 圈复杂度 = E - N + 2 (连通分量按 1 算)
            "cyclomatic": edges - n + 2,
            "hub_block": hub,
            "hub_indeg": top[0][1] if top else 0,
            "only_hub_blocks": only_hub,
            # 判别 CFF 的核心量: 只指向 hub 的块占全部块的比例。
            # 刻意不用 top-k 入度/总边数 —— 那个量在 <=10 块的小函数上恒为 1.0。
            "hub_fan_in_ratio": round(only_hub / float(n), 4),
            "out_multi": sum(1 for s in outdeg.values() if len(s) > 1),
        }

    def _verify(arr):
        """verify() 成功时返回 None。别把 None 读成 False。"""
        try:
            r = arr.verify()
            return {"ok": True, "returned": (str(r) if r is not None else None)}
        except Exception as exc:
            return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}

    out = {"ea": hex(ea), "name": None, "level": want, "steps": []}
    try:
        out["name"] = db.functions.get_name(f)
    except Exception:
        pass

    # ── 1) 成熟度链路 ──
    if args.get("levels"):
        chain = []
        for nm in ("generated", "preoptimized", "locopt", "calls",
                   "glbopt1", "glbopt2", "glbopt3", "lvars"):
            try:
                a = _gen(_MAT[nm])
                s = _stats(a)
                s["level"] = nm
                try:
                    s["maturity"] = int(a.maturity)
                except Exception:
                    pass
                chain.append(s)
            except Exception as exc:
                chain.append({"level": nm,
                              "error": "%s: %s" % (type(exc).__name__, exc)})
        out["maturity_chain"] = chain

    # ── 2) 取图并改写 ──
    act = str(args.get("action") or "merge").lower()
    out["action"] = act
    try:
        arr, hist = _gen_warm(_MAT[want])
    except Exception as exc:
        out["error"] = "generate failed: %s: %s" % (type(exc).__name__, exc)
        return out
    out["warmup_history"] = [{"blocks": n, "edges": e} for n, e in hist]

    out["before"] = _stats(arr)
    out["verify_before"] = _verify(arr)

    # ── 硬闸门：零边图上改写会清空整张图（实测，见 _gen_warm 注释）──
    _bb = out["before"].get("blocks") or 0
    _ee = out["before"].get("edges") or 0
    if _bb > 2 and _ee == 0:
        out["error"] = ("refusing to rewrite: CFG has %d blocks but 0 edges "
                        "(degenerate microcode, would be destroyed by "
                        "merge_blocks); warmup tried %d times"
                        % (_bb, len(hist)))
        out["ok"] = False
        return out

    if act in ("merge", "all"):
        try:
            r = arr.merge_blocks()
            out["steps"].append({"step": "merge_blocks",
                                 "returned": bool(r) if r is not None else None,
                                 "after": _stats(arr)["blocks"]})
        except Exception as exc:
            out["steps"].append({"step": "merge_blocks",
                                 "error": "%s: %s" % (type(exc).__name__, exc)})
    if act in ("unreachable", "all"):
        try:
            r = arr.remove_empty_and_unreachable_blocks()
            out["steps"].append({"step": "remove_empty_and_unreachable",
                                 "returned": bool(r) if r is not None else None,
                                 "after": _stats(arr)["blocks"]})
        except Exception as exc:
            out["steps"].append({"step": "remove_empty_and_unreachable",
                                 "error": "%s: %s" % (type(exc).__name__, exc)})
    if act in ("optlocal", "all"):
        try:
            arr.optimize_local()
            out["steps"].append({"step": "optimize_local",
                                 "after": _stats(arr)["blocks"]})
        except Exception as exc:
            out["steps"].append({"step": "optimize_local",
                                 "error": "%s: %s" % (type(exc).__name__, exc)})
    if act in ("split", "all"):
        try:
            done = None
            for b in arr.blocks():
                if b.instruction_count > 3:
                    ins = b.first_regular_insn
                    nxt = ins.next if ins is not None else None
                    if nxt is not None:
                        nb = arr.split_block(b, nxt)
                        done = {"from_block": int(b.serial),
                                "new_block": int(getattr(nb, "serial", -1)),
                                "after": _stats(arr)["blocks"]}
                    break
            out["steps"].append({"step": "split_block",
                                 "result": done or "no suitable block"})
        except Exception as exc:
            out["steps"].append({"step": "split_block",
                                 "error": "%s: %s" % (type(exc).__name__, exc)})

    try:
        arr.build_graph()
        out["rebuild_graph"] = "ok"
    except Exception as exc:
        out["rebuild_graph"] = "%s: %s" % (type(exc).__name__, exc)

    out["after"] = _stats(arr)
    out["verify_after"] = _verify(arr)
    b0 = (out["before"] or {}).get("blocks")
    b1 = (out["after"] or {}).get("blocks")
    out["blocks_delta"] = (b1 - b0) if (b0 is not None and b1 is not None) else None
    out["ok"] = bool((out.get("verify_after") or {}).get("ok"))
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
    "rewrite": _rewrite,
    "rename": _write_rename,
    "set-comment": _write_comment,
    "set-type": _write_set_type,
    "patch": _write_patch,
    "create-func": _write_create_func,
    "del-func": _write_del_func,
}


# ══════════════════════════════════════════════════════════════════════════
# 脚本逃生舱
# ══════════════════════════════════════════════════════════════════════════

def _run_user_script(db, script_path, args):
    """脚本逃生舱: 注入 db / ARGS, 用户脚本自己设 payload。

    与 ida-batch.py 的 `script` 动词语义一致 —— 但这里注入的是 **ida_domain
    的 Database 对象**, 所以脚本能用 400+ 个 ida_domain 方法, 而 idat 版只能
    用经典 idc。
    """
    g = {"db": db, "database": db, "ARGS": args, "RE_ARGS": args,
         "payload": None}
    try:
        src = io.open(script_path, encoding="utf-8").read()
        code = compile(src, script_path, "exec")
        exec(code, g)
    except Exception:
        return {"fatal": "user script raised",
                "traceback": traceback.format_exc()[-1500:]}
    payload = g.get("payload")
    if not isinstance(payload, dict):
        return {"note": "user script did not set `payload`",
                "hint": "在脚本末尾写 payload = {'...': ...}"}
    return payload


# ══════════════════════════════════════════════════════════════════════════
# 判据
#
# 全部集中在这里 —— 每个动词一组断言。设计原则与其余 8 个驱动一致:
#   1. 前提没建立 (数据库打不开/目标不存在) → assert_unknown, 不是 fail;
#   2. 产物在但内容不对 → assert_* 自然判 fail;
#   3. **不写"没抛异常就算成功"** —— 每条断言都对着一个可核对的数值/字符串。
# ══════════════════════════════════════════════════════════════════════════

def evaluate(ev, mode, payload, out_dir=None):
    if payload.get("fatal"):
        ev.assert_exit_nonzero(9, "驱动产出结论")
        # 驱动自身 Traceback = fail；环境/前提问题（idalib 不可用）= unknown
        ev.assert_driver_fatal(payload)
        return
    if payload.get("error"):
        # 目标解析失败属于"前提没建立", 不是产品缺陷
        ev.assert_unknown("操作已执行", payload["error"])
        return

    if mode == "info":
        ev.assert_nonempty(payload.get("format"), "文件格式可识别")
        ev.assert_count(payload.get("bitness"), 1, "位宽 >= 1")
        ev.assert_count(payload.get("function_count"), 1, "函数数 >= 1")
        ev.assert_count(payload.get("name_count"), 1, "符号数 >= 1")
        # 摘要全 None 是已知的 ida_domain 行为, 记录而不判 fail
        ev.assert_note("摘要", "未预计算" if payload.get("hash_note")
                       else str(payload.get("hashes")))

    elif mode == "funcs":
        ev.assert_count(payload.get("count"), 1, "函数数 >= 1")
        ev.assert_nonempty(payload.get("functions"), "函数表非空")
        ev.cap(payload.get("total"), payload.get("count"))
        if payload.get("single"):
            f0 = (payload.get("functions") or [{}])[0]
            ev.assert_nonempty(f0.get("name"), "函数名非空")
            ev.assert_count(f0.get("size"), 1, "函数字节数 >= 1")
            ev.assert_nonempty(f0.get("disassembly"), "反汇编非空")

    elif mode == "disasm":
        ev.assert_count(payload.get("count"), 1, "指令数 >= 1")
        rows = payload.get("instructions") or []
        ev.assert_nonempty(rows[0].get("disasm") if rows else None,
                           "首条反汇编文本非空")
        # ida_domain 的 instructions.text() 带颜色控制字符, 用它就算失败:
        # 这里的 get_disassembly 结果不该含 \t 或 \\x01
        if rows:
            txt = rows[0].get("disasm") or ""
            ev.record("反汇编文本不含控制字符",
                      "\\t" in txt or "\\x01" in txt, False)

    elif mode == "insns":
        ev.assert_count(payload.get("total"), 1, "指令总数 >= 1")
        h = payload.get("histogram") or {}
        ev.assert_count(h.get("ret"), 1, "至少一条 ret")

    elif mode == "operands":
        ev.assert_count(payload.get("operand_count"), 1, "操作数 >= 1")
        ops = payload.get("operands") or []
        ev.assert_nonempty(ops, "操作数分解非空")
        # 关键断言: get_value() 返回 dict 而不是 int —— 这是实测出来的形状,
        # 如果哪天 IDA 改了返回类型, 这条会响
        mem = [o for o in ops if o.get("type") == "MemoryOperand"]
        if mem:
            ev.record("内存操作数 get_value 已取到", bool(mem[0].get("value")), True)

    elif mode == "names":
        if payload.get("ea"):
            ev.assert_nonempty(payload.get("at"), "该地址有名字")
        else:
            ev.assert_count(payload.get("count"), 1, "符号数 >= 1")
            ev.assert_count(payload.get("total"), 1, "符号总数 >= 1")
            ev.cap(payload.get("total"), payload.get("count"))

    elif mode == "demangle":
        res = payload.get("results") or []
        ev.assert_nonempty(res, "反修饰有结果")
        ok = [r for r in res if r.get("value")]
        ev.assert_note("反修饰路径", "%d/%d 条成功" % (len(ok), len(res)))

    elif mode == "strings":
        ev.assert_count(payload.get("count"), 1, "字符串数 >= 1")
        ev.assert_count(payload.get("total"), 1, "字符串总数 >= 1")
        ev.cap(payload.get("total"), payload.get("count"))
        s0 = (payload.get("strings") or [{}])[0]
        ev.assert_nonempty(s0.get("text"), "首条字符串非空")

    elif mode == "types":
        if payload.get("named") is not None or payload.get("error"):
            ev.assert_nonempty(payload.get("named"), "按名查到类型")
        else:
            ev.assert_count(payload.get("count"), 1, "类型数 >= 1")
            ev.cap(payload.get("total"), payload.get("count"))

    elif mode == "xrefs":
        # 交叉引用为 0 是合法结果（很多地址没人引用）—— 只记录不判 fail
        ev.assert_count(payload.get("count"), 0, "引用数可读（可为 0）")
        ev.assert_note("引用方向", "%s / %d 条"
                       % (payload.get("direction"), payload.get("count") or 0))

    elif mode == "comments":
        if payload.get("at") is not None or payload.get("extra") is not None:
            ev.assert_nonempty(payload.get("at"), "该地址有注释")
        else:
            ev.assert_count(payload.get("total"), 1, "注释总数 >= 1")
            ev.assert_count(payload.get("count"), 1, "命中条数 >= 1")
            ev.cap(payload.get("total"), payload.get("count"))

    elif mode in ("entries", "imports", "segments", "heads", "flowchart"):
        key = {"entries": "count", "imports": "import_count",
               "segments": "count", "heads": "total",
               "flowchart": "block_count"}[mode]
        ev.assert_count(payload.get(key), 1, "%s 数 >= 1" % key)
        if mode == "flowchart":
            ev.assert_count(payload.get("back_edges"), 0,
                            "回边可数（可为 0）")

    elif mode == "bytes":
        if payload.get("hex"):
            ev.assert_count(payload.get("length"), 1, "读到的字节数 >= 1")
            ev.record("十六进制长度 = 2×字节数",
                      len(payload["hex"]) == 2 * payload["length"], True)
        for s in payload.get("searches") or []:
            label = "搜索 %r" % s.get("pattern")
            if s.get("error"):
                ev.assert_unknown(label, s["error"])
            else:
                # **0 命中是合法空集** —— 样本里没有这个串时返回 None 是
                # 正确行为，不是缺陷。把"命中 >= 1"当判据等于拿样本内容
                # 考工具健壮性：换个不存在的串就必然 fail。
                # 真正该断言的是"搜索执行了且没抛异常"，命中数只作记录。
                ev.record("%s 已执行" % label, s.get("count"), "no-error",
                          mode="note", verdict="pass")
                ev.assert_note("%s 命中" % label, s.get("count"))

    elif mode == "decompile":
        ev.assert_nonempty(payload.get("pseudocode"), "伪代码非空")
        ev.assert_count(payload.get("chars"), 50, "伪代码字符数 >= 50")
        ev.assert_note("局部变量", payload.get("local_var_count"))

    elif mode == "microcode":
        ev.assert_nonempty(payload.get("text"), "微码文本非空")
        ev.assert_count(payload.get("chars"), 1, "微码字符数 >= 1")

    elif mode == "rewrite":
        # 判据是"改写确实改变了图结构"，不是"跑完了"。
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err or "unavailable" in err:
                ev.assert_unknown("图改写前置条件", err)
            else:
                ev.record("微码图可取", err, "generate", verdict="fail")
        else:
            before = payload.get("before") or {}
            after = payload.get("after") or {}
            ev.assert_count(before.get("blocks"), 1, "改写前块数 >= 1")
            ev.assert_count(after.get("blocks"), 1, "改写后块数 >= 1")
            vb = payload.get("verify_before") or {}
            va = payload.get("verify_after") or {}
            # verify() 成功返回 None —— 只认 ok 字段
            ev.record("改写前结构自校验", vb.get("returned") or "None",
                      "verify() 未抛异常",
                      verdict="pass" if vb.get("ok") else "fail")
            ev.record("改写后结构自校验", va.get("returned") or "None",
                      "verify() 未抛异常",
                      verdict="pass" if va.get("ok") else "fail")
            for st in (payload.get("steps") or []):
                nm = st.get("step")
                if st.get("error"):
                    ev.record(nm, st["error"], "无异常", verdict="fail")
                else:
                    ev.assert_note(nm, st.get("after", st.get("result")))
            delta = payload.get("blocks_delta")
            act = payload.get("action")
            if act in ("merge", "all"):
                # merge 的语义是减少块数；不减说明没有可合并的线性段（合法但非零效）
                ev.record("merge 块数变化",
                          "%d -> %d (%+d)" % (before.get("blocks") or 0,
                                              after.get("blocks") or 0,
                                              delta if delta is not None else 0),
                          "delta <= 0",
                          verdict="pass" if (delta is not None and delta <= 0) else "fail")
            else:
                ev.assert_note("块数变化", delta)
            cb, ca = before.get("cyclomatic"), after.get("cyclomatic")
            if cb is not None and ca is not None:
                # merge 会短暂抬高圈复杂度（块变少而边不变），但幅度必须有限
                limit = cb + max(1, (after.get("blocks") or 0) * 0.5)
                ev.record("圈复杂度不暴涨", "%s -> %s" % (cb, ca),
                          "after <= %s" % limit,
                          verdict="pass" if ca <= limit else "fail")
            # 同 ida-batch 的 rewrite: caps 只能装数, 原来把
            # {"before": {...}, "after": {...}} 整块塞进 total —— 实测
            # caps.total 变成一个对象, 消费者做算术直接崩而 verdict 仍 pass。
            blk_b = before.get("blocks") or 0
            blk_a = after.get("blocks") or 0
            ev.cap(blk_b, blk_a)

    elif mode in WRITE_VERBS:
        # 写动词的判据统一是 read_back_ok —— 「写下去了并读回来了」
        ev.assert_note("操作步骤",
                       "; ".join("%s=%s" % (s.get("via"),
                                            "ok" if s.get("ok") else s.get("error"))
                                 for s in (payload.get("steps") or [])))
        rb = payload.get("read_back_ok")
        # dry-run 是**设计上不写**，所以"回读一致"不是适用断言。
        # 旧实现把它记成 unknown → 整个信封 partial，看起来像"没验完"，
        # 其实是"本来就不该验"。用 not_applicable 才是正确语义。
        if payload.get("apply") is False and payload.get("note"):
            ev.assert_not_applicable("写后回读",
                                     "dry-run: %s" % payload.get("note"))
        elif rb is None:
            ev.assert_unknown("写后回读", "该动词没有回读路径")
        else:
            ev.record("写后回读一致", bool(rb), True)
        if payload.get("note"):
            ev.assert_note("模式", payload["note"])

    elif mode == "script":
        set_ok = not payload.get("note")
        ev.record("脚本设置了 payload", set_ok, True)
        ev.assert_nonempty(payload, "payload 非空")
        if not set_ok:
            ev.assert_unknown("脚本产出", payload["note"])
        else:
            # 记下脚本暴露了哪些顶层键 —— 消费方据此判断脚本是否真的跑了
            ev.assert_note("payload 键", sorted(payload.keys())[:10])

    elif mode == "batch":
        ev.assert_count(payload.get("decompiled"), 1, "批量反编译数 >= 1")
        ev.assert_count(payload.get("chars"), 1, "总字符数 >= 1")
        if out_dir:
            ev.assert_file(os.path.join(out_dir, "_summary.json"),
                           "汇总落盘")


# ══════════════════════════════════════════════════════════════════════════
# 入口
# ══════════════════════════════════════════════════════════════════════════

BATCH_MODES = ("batch",)


def _batch_decompile(db, args):
    """批量反编译。按 --filter 收窄, --limit 截断, --out 写目录。"""
    out_dir = args.get("out")
    rx, lim = _filter(args), _limit(args)
    rows, total_chars, failed = [], 0, 0
    for fa in db.functions.get_all():
        nm = str(getattr(fa, "name", ""))
        if rx is not None and not rx.search(nm):
            continue
        ea = getattr(fa, "start_ea", None)
        rec = {"ea": hex(ea) if ea else None, "name": nm}
        try:
            pc = db.functions.get_pseudocode(fa)
            txt = getattr(pc, "text", None) or str(pc)
        except Exception as exc:
            rec["error"] = "%s: %s" % (type(exc).__name__, exc)
            failed += 1
            txt = ""
        if txt and str(txt).strip() not in ("", "None"):
            rec["chars"] = len(txt)
            total_chars += len(txt)
            if out_dir:
                fn = "%s.c" % (nm.replace("/", "_").replace("\\", "_")
                               or "sub_%x" % (ea or 0))
                try:
                    with io.open(os.path.join(out_dir, fn), "w",
                                 encoding="utf-8") as fh:
                        fh.write(txt)
                    rec["file"] = fn
                except Exception as exc:
                    rec["write_error"] = str(exc)
        else:
            failed += 1
            rec["empty"] = True
        rows.append(rec)
        if lim and len(rows) >= lim:
            break
    return {"decompiled": len([r for r in rows if r.get("chars")]),
            "failed": failed, "chars": total_chars,
            "functions": rows, "output_dir": out_dir,
            "note": ("只列前 %d 个" % lim) if lim else "全量",
            "ok": True}


def main(argv=None):
    # idapro 只装在 D:\python.exe 与 re-venv 里，系统 Python310 没有。
    # 用别的解释器敲这个脚本时自己换过去 —— 环境错不该变成使用者的知识负担，
    # 也不该让 `cli-idalib` 在系统解释器下报 `No module named 'idapro'`
    # 而看起来像「IDALIB 后端坏了」。必须早于 argparse 与任何 IDA import。
    #
    # 2026-12-12 实测：系统 python 下 `cli-idalib info` 返回
    # `verdict=partial / fatal="idalib 不可用" / detail="No module named 'idapro'"`，
    # 而同一台机器的 `D:\python.exe` 与 `re-venv` 都能 `import idapro`。
    # ghidra-batch.py 早就这么做了（`reexec_with(KNOWN_PYGHIDRA_PYTHON[0], ...)`），
    # idalib 缺这一步是**同一个缺陷的另一处未修**。
    for _py in (r"D:\python.exe",
                r"C:\Users\20484\tools\re-venv\Scripts\python.exe"):
        recli.reexec_with(_py, "idapro", "RECLI_REEXEC_IDALIB")
    ap = recli.UsageParser(
        description="IDA Pro 驱动 (idalib / ida_domain) —— 26 动词 + 脚本逃生舱")
    ap.add_argument("mode", choices=list(VERBS))
    ap.add_argument("binary")
    ap.add_argument("target", nargs="?", default="",
                    help="函数名/0x 地址; script 是脚本路径")
    ap.add_argument("--out", help="输出路径(batch 是目录)")
    ap.add_argument("--envelope", action="store_true", help="输出证据信封")
    ap.add_argument("--raw", action="store_true", help="只输出 payload")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--filter", default="")
    ap.add_argument("--min-len", type=int, default=4)
    ap.add_argument("--script-arg", action="append", default=[], metavar="K=V")
    # 各动词的入参
    ap.add_argument("--direction", default="to", help="xrefs: to|from|reads|writes")
    ap.add_argument("--length", default="", help="disasm/bytes: 条数或字节数")
    ap.add_argument("--count", default="", help="disasm: 指令条数")
    ap.add_argument("--new-name", default="", help="rename: 新名字")
    ap.add_argument("--name", default="", help="types/demangle: 名字; bytes: 十六进制")
    ap.add_argument("--text", default="", help="set-comment: 注释; bytes: 搜索文本")
    ap.add_argument("--sig", default="", help="set-type: C 声明")
    ap.add_argument("--bytes", default="", help="patch: 十六进制字节")
    ap.add_argument("--apply", action="store_true",
                    help="patch/del-func: 真正落盘（默认 dry-run）")
    ap.add_argument("--keep", action="store_true", help="保留 staging 副本")
    # ── 微码图改写(rewrite) ──
    ap.add_argument("--action", default="merge",
                    help="rewrite: merge(默认) / split / unreachable / "
                         "optlocal / all")
    ap.add_argument("--level", default="preoptimized",
                    help="rewrite: 取哪一层微码。preoptimized(默认,混淆器原始"
                         "形状) / locopt / calls / glbopt1..3 / lvars / generated")
    ap.add_argument("--levels", action="store_true",
                    help="rewrite: 额外跑八层成熟度链路(块/边/圈复杂度对照)")
    ap.add_argument("--timeout", type=int, default=1800)
    args = ap.parse_args(argv)

    recli.require_input(args.binary, "目标二进制")

    if args.mode in NEEDS_TARGET and not args.target:
        print("%s 需要 <name|0xaddr>" % args.mode, file=sys.stderr)
        return recli.EXIT_USAGE
    if args.mode in NEEDS_SCRIPT:
        if not args.target:
            print("script 需要 <user.py> 路径", file=sys.stderr)
            return recli.EXIT_USAGE
        recli.require_input(args.target, "用户脚本")

    script_args = {}
    for kv in args.script_arg:
        if "=" in kv:
            k, v = kv.split("=", 1)
            script_args[k.strip()] = v
        else:
            script_args[kv.strip()] = True

    backend_args = {
        "limit": args.limit or 0, "filter": args.filter,
        "min_len": args.min_len, "out": args.out,
        "direction": args.direction, "length": args.length,
        "count": args.count, "new_name": args.new_name,
        "name": args.name, "text": args.text, "sig": args.sig,
        "bytes": args.bytes, "apply": args.apply,
        # rewrite: 改写动作 / 层选择 / 八层链路
        "action": args.action or "merge",
        "level": args.level or "preoptimized",
        "levels": bool(args.levels),
    }
    backend_args.update(script_args)

    ev = recli.Evidence(provider="ida-idalib",
                        provider_version=_idapro_version(),
                        operation=args.mode, subject=args.binary,
                        authority=recli.AUTHORITY_ARTIFACT)

    # ── 一律在 staging 副本上跑 ──────────────────────────────────────────
    # 两个理由, 都是实测出来的:
    #   1. 写动词绝不能碰原文件（patch/del-func 会改数据库, save_on_close 落盘）;
    #   2. **读也必须副本** —— 官方 IDA MCP(8737) 常驻打开同一个样本, idalib 再
    #      开就 `DatabaseError: Failed to open database <path>`。实测 2026-12-05。
    #      副本这个动作本身也是幂等的, 顺带保证读者不受锁影响。
    staging = tempfile.mkdtemp(prefix="ida-lib-")
    work_bin = recli.stage_copy(args.binary, staging)
    backend_args["staged_from"] = os.path.abspath(args.binary)
    backend_args["staged_to"] = work_bin
    if args.mode in WRITE_VERBS:
        backend_args["writes_staged"] = True

    payload = None
    db = None
    noise = _silence_native_stdout()
    try:
        import idapro  # noqa: F401  —— 必须先 import, 否则 ida_domain 打不开
        try:
            idapro.enable_console_messages(False)
        except Exception:
            pass
        import ida_domain
        with ida_domain.Database.open(work_bin, save_on_close=True) as db:
            if args.mode == "script":
                payload = _run_user_script(db, args.target, backend_args)
            elif args.mode == "batch":
                if args.out:
                    os.makedirs(args.out, exist_ok=True)
                # 传 backend_args(dict) 而不是 argparse 的 Namespace ——
                # _batch_decompile 内部用 args.get() / _filter(args) / _limit(args),
                # 它们都是 dict 接口。实测传 Namespace 报
                # `AttributeError: 'Namespace' object has no attribute 'get'`。
                payload = _batch_decompile(db, backend_args)
            else:
                builder = BUILDERS.get(args.mode)
                if builder is None:
                    payload = {"error": "unknown verb", "mode": args.mode}
                else:
                    payload = builder(db, backend_args, args.target)
            db = None   # context manager 已关
    except ImportError as exc:
        payload = {"fatal": "idalib 不可用", "detail": str(exc)[:300],
                   "hint": "需要 `pip install idapro` 且 IDA 已激活"}
    except Exception as exc:
        payload = {"fatal": "unhandled: %s: %s"
                            % (type(exc).__name__, str(exc)[:400]),
                   "traceback": traceback.format_exc()[-1500:]}
    finally:
        # 无论成败都必须还原 fd 1，否则后续所有输出都进临时文件、用户看不到东西
        _restore_native_stdout(noise)
        if staging and not args.keep:
            try:
                shutil.rmtree(staging, ignore_errors=True)
            except Exception:
                pass

    payload = _sanitize(payload)
    payload.setdefault("_host", "idalib/ida_domain")

    # ── 先落盘, 再评断 ────────────────────────────────────────────────────
    # evaluate() 里 batch 分支有一条 `assert_file(_summary.json)`。如果先评断
    # 后落盘, 那条断言必然 unknown（实测 obs='missing: ..._summary.json'），
    # 整个信封被判 partial —— 而文件其实**紧接着就写出来了**。
    # 判据必须看着已存在的产物说话, 所以顺序不能反。
    summary = None
    if args.mode == "batch" and args.out and not payload.get("fatal"):
        summary = {k: v for k, v in payload.items() if k != "functions"}
        summary["output_dir"] = args.out
        try:
            with io.open(os.path.join(args.out, "_summary.json"), "w",
                         encoding="utf-8") as fh:
                json.dump(summary, fh, ensure_ascii=False, indent=2)
        except Exception as exc:
            print("summary write failed: %s" % exc, file=sys.stderr)

    evaluate(ev, args.mode, payload, out_dir=args.out if args.mode == "batch" else None)

    if summary is not None:
        print("wrote %s (%s functions, %s chars)"
              % (args.out, payload.get("decompiled"),
                 payload.get("chars")), file=sys.stderr)
        if not args.envelope:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
    elif args.out and args.mode != "batch":
        try:
            with io.open(args.out, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            print("wrote %s" % args.out, file=sys.stderr)
        except Exception as exc:
            print("write failed: %s" % exc, file=sys.stderr)
    elif not args.envelope:
        print(json.dumps(payload, ensure_ascii=False, indent=2))

    if args.envelope:
        return ev.emit(payload, raw=args.raw)

    if payload.get("fatal") or payload.get("error"):
        return 4
    return 0


def _idapro_version():
    try:
        import idapro
        return str(getattr(idapro, "__version__", None)
                   or getattr(idapro, "version", None) or "unknown")
    except Exception:
        return None


if __name__ == "__main__":
    recli.pin_utf8_streams()
    sys.exit(main())
