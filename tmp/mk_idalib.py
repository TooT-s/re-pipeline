# -*- coding: utf-8 -*-
"""生成 ops/ida-lib.py —— 基于 idalib + ida_domain 的 IDA 驱动。
与 ida-batch.py 的分工:
  ida-batch.py  = idat -S 子进程, 只用经典 idc/ida_* API (兼容性最好)
  ida-lib.py    = idalib 进程内, 用 ida_domain 的 44+23+17+16+... 个方法
两者互补, 不是替代。
"""
import io

SRC = r'''# -*- coding: utf-8 -*-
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
import json
import os
import sys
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
NEEDS_TARGET = ("decompile", "disasm", "microcode", "insns", "operands",
                "xrefs", "rename", "set-comment", "set-type", "patch",
                "flowchart", "create-func", "del-func", "demangle")
NEEDS_SCRIPT = ("script",)

# 会写数据库的动词 —— 需要 staging 副本, 绝不碰原文件
WRITE_VERBS = ("rename", "set-comment", "set-type", "patch", "create-func",
               "del-func")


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
    try:
        ea2 = db.names.get_at_index(0)
        if ea2:
            pass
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
'''
io.open(r"ops\ida-lib.py", "w", encoding="utf-8").write(SRC)
print("wrote body part 1:", len(SRC))
