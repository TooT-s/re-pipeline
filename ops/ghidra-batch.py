#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
headless Ghidra 驱动 —— 与 ida-batch.py 对称的"第三家 F5"。

为什么是 CLI 而不是 MCP
-----------------------
pyghidra-mcp 的 tools/list 是 21.8 KB / 20 工具 / 冷启动 14.4 s,而 BN(4.5 KB)
+ IDA 已覆盖 ~90% 交互式反编译面。Ghidra 在这栈里的真实定位是「免费、格式覆盖广、
能批处理」—— 全是 CLI 形状,所以做成一次性命令,常驻 schema 归零。

⚠ 定位判据(2026-11-21 实测,这条决定了它的用法边界)
    pyghidra `run_script` 一次冷启动 **146.69 秒**;pyghidra-mcp 常驻冷启 14.4 s。
    单次反编译用 CLI 比常驻慢 10 倍 —— 所以 Ghidra **只值得做批量**(一次进程内
    处理多个函数),单次交互留给 MCP。这不是偏好,是数量级。

本次改造修掉的三件事
--------------------
1. **弃用 API**(实测每次运行都在报警):
     DeprecationWarning: open_program() is deprecated, use open_project() and
     program_context() or program_loader() instead.   @ ghidra-batch.py:183
   新版只走 open_project + program_context,报警消失。
2. **解释器错伪装成工具错**:`D:\\python.exe` 没有 pyghidra 时旧版返回 5,
   用户看不出是"环境没配对"。新版先自检解释器,把**装在哪**直接打出来。
3. **无脚本逃生舱**:新增 script 动词,pyghidra.run_script 可跑任意 Ghidra 脚本。

退出码(旧契约,向后兼容)
    0 成功 / 2 用法错 / 3 输入不存在 / 4 Ghidra 失败 / 5 解释器缺 pyghidra
加 --envelope 后改用证据契约:0 pass / 1 fail / 2 partial|unknown / 3 用法错

用法(必须用装了 pyghidra 的解释器,本机是 re-venv)
    re-venv\\Scripts\\python.exe ops\\ghidra-batch.py funcs     <binary> [--limit N]
    ... decompile <binary> <name|0xaddr>
    ... xrefs     <binary> <name|0xaddr>
    ... imports   <binary>
    ... batch     <binary> [--limit N] [--filter RX] [--out DIR]
    ... script    <binary> <user.py> [--script-arg k=v ...]
"""

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recli import (  # noqa: E402
    Evidence, require_input, reexec_with,
    EXIT_USAGE, AUTHORITY_ARTIFACT,
    UsageParser,
)

GHIDRA_DIR_CANDIDATES = [
    r"C:\Users\20484\tools\ghidra_12.2_PUBLIC",
    r"C:\Program Files\ghidra_12.2_PUBLIC",
]

# 本机已知装了 pyghidra 的解释器(自检失败时直接告诉用户用哪个)
KNOWN_PYGHIDRA_PYTHON = [
    r"C:\Users\20484\tools\re-venv\Scripts\python.exe",
]

VERBS = (
    # ── 读：结构 ────────────────────────────────────────────────────
    "funcs", "methods", "search", "decompile", "disasm", "info",
    "xrefs", "xrefs-from", "callees", "func-at",
    "imports", "exports", "segments", "strings", "data",
    "namespaces", "classes",
    # ── 读：反编译中间表示 / 类型库 / 指令流（2026-12-05 新增）──────
    # ir:      HighFunction 的符号表 + pcode + 基本块（disasm/decompile 都给不出）
    # datatypes: 结构体/联合体成员表（--name / --filter / --kind struct|union|all）
    # insns:   函数体逐条指令 + 操作对象 + pcode 条目数
    "ir", "datatypes", "insns",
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
    # 2026-12-05: ir / insns 都要落到某个函数；datatypes 不需要 target
    # （它是全库类型扫描，用 --name / --filter 定位）。
    "ir", "insns",
)

# 写动词 —— 必须包在 Ghidra 事务里，且必须有回读。
WRITE_VERBS = ("comment", "rename", "rename-var", "set-type", "prototype",
               "data-edit", "type-edit", "func-edit", "bookmark")


def ensure_ghidra_env():
    """pyghidra 靠 GHIDRA_INSTALL_DIR 找 Ghidra;用户环境没设时兜底。"""
    if os.environ.get("GHIDRA_INSTALL_DIR"):
        return os.environ["GHIDRA_INSTALL_DIR"]
    for d in GHIDRA_DIR_CANDIDATES:
        if os.path.isdir(d):
            os.environ["GHIDRA_INSTALL_DIR"] = d
            return d
    return None


def ghidra_version():
    """从安装目录名读版本,读不到返回 None(未知不是"没有")。"""
    d = os.environ.get("GHIDRA_INSTALL_DIR") or ""
    m = re.search(r"ghidra[_-]?(\d+\.\d+(?:\.\d+)?)", os.path.basename(d), re.I)
    return m.group(1) if m else None


# resolve_function 的旁路输出（单次 CLI 运行，无需线程安全）：
# 记录「target 不在函数起点、被 getFunctionContaining 兜住」时的偏移量。
resolve_note = {}


def resolve_function(program, target):
    """名字优先,其次 0x 地址;返回 Function 或 None。

    地址不在函数起点时退化为 `getFunctionContaining` —— 这是有意的
    便利行为（用户常给地址而不知道函数起点），但**必须让调用方知道
    发生了偏移**，否则 payload 里的 `ea`/`name` 看起来就像用户给的那个
    地址真有函数（2026-12-05 反驳审计 A3）。解析出的偏移量记在
    `_resolve_note` 上，由 build_payload 挂到 payload。
    """
    fm = program.getFunctionManager()
    t = (target or "").strip()

    if t.lower().startswith("0x"):
        try:
            addr_int = int(t, 16)
        except ValueError:
            return None
        space = program.getAddressFactory().getDefaultAddressSpace()
        addr = space.getAddress(addr_int)
        f = fm.getFunctionAt(addr)
        if f is None:
            f = fm.getFunctionContaining(addr)
            if f is not None:
                resolve_note["offset_from_entry"] = (
                    int(addr_int) - int(f.getEntryPoint().getOffset()))
        return f

    # 按名字:先查符号表,再退化为线性扫描函数名
    st = program.getSymbolTable()
    for s in st.getSymbols(t):
        f = fm.getFunctionAt(s.getAddress())
        if f is not None:
            return f
    for f in fm.getFunctions(True):
        if f.getName() == t:
            return f
    return None


KUNA_GHIDRA_EXE = os.environ.get(
    "KUNA_GHIDRA_EXE", r"C:\Users\20484\tools\kuna\kuna_ghidra.exe")


def apply_decompiler_core(kind):
    """把 Ghidra 的反编译核换成 kuna(或换回原生)。

    Ghidra 里每一个反编译消费方都经由静态工厂
    ghidra.app.decompiler.DecompileProcessFactory 创建进程, 它把可执行文件路径
    解析一次后缓存进 `private static String exepath`。按 kuna 扩展的 README,
    **没有** property / 环境变量 / ExtensionPoint 可以替换它 —— 唯一的缝就是那个
    用反射写进去的字段。写在构造 DecompInterface 之前, 对下一个进程生效。

    返回 (实际生效的核, 说明)。kind="kuna" 但二进制不存在时返回 ("stock", 原因)。
    """
    if kind != "kuna":
        return "stock", "Ghidra 原生 decompile.exe"
    if not os.path.isfile(KUNA_GHIDRA_EXE):
        return "stock", "kuna_ghidra 不存在: %s" % KUNA_GHIDRA_EXE
    try:
        from ghidra.app.decompiler import DecompileProcessFactory
        field = DecompileProcessFactory.class_.getDeclaredField("exepath")
        field.setAccessible(True)
        field.set(None, KUNA_GHIDRA_EXE)
        current = field.get(None)
        if current != KUNA_GHIDRA_EXE:
            return "stock", "反射写入未生效(读到 %r)" % (current,)
        return "kuna", KUNA_GHIDRA_EXE
    except Exception as exc:  # noqa: BLE001 - 换核失败必须降级成可读结论
        return "stock", "换核失败: %s: %s" % (type(exc).__name__, exc)


def _decompile(program, func, timeout=120):
    """返回 (ok, text_or_error)。"""
    try:
        from ghidra.app.decompiler import DecompInterface
        from ghidra.util.task import ConsoleTaskMonitor
        dec = DecompInterface()
        dec.openProgram(program)
        try:
            res = dec.decompileFunction(func, timeout, ConsoleTaskMonitor())
            if not res.decompileCompleted():
                return False, "decompile failed: %s" % res.getErrorMessage()
            text = res.getDecompiledFunction().getC()
            if not text:
                return False, "decompile returned empty"
            return True, text
        finally:
            try:
                dec.dispose()
            except Exception:
                pass
    except Exception as exc:
        return False, "decompile failed: %s" % exc


def build_payload(mode, target, program, args):
    fm = program.getFunctionManager()
    payload = {"mode": mode, "target": target or "", "provider": "ghidra",
               "decompiler": "pyghidra", "program": program.getName()}

    if mode == "funcs":
        rows = []
        rx = _rx(args)
        lim = _limit(args)
        # ── total / matched / count 三个数必须分开（2026-12-08）────────────
        # `total` 曾在这里的 `payload["total"] = len(rows)` 处取值，而 rows 是
        # **filter 之后**的行 —— 于是 filter 不匹配时 total=0。ACE-BASE.sys 实测：
        #     funcs 无 filter            total=3348  truncated=True
        #     funcs filter=ZZZ_NO_SUCH   total=0     truncated=False  verdict=fail
        # 同一个二进制有 3348 个函数，而这句话向消费者宣布「这里没有函数」。
        # 这是「报的量不是要报的量」的第三个实例（前两个：by_section 只列有函数
        # 的段；rA/bpm 在极小分母上的比值）。与它们同形：**空**被表达成**不存在**。
        #
        # 现在三个数的语义：
        #   scanned  扫描面 —— filter **之前**的函数总数，即这个二进制里有多少函数
        #   matched  filter 之后的匹配数（无 filter 时 == scanned）
        #   count    本次返回数（= min(matched, limit)，再受 rows[:lim] 约束）
        # caps.total 取 scanned（消费者问的是「还有多少没看到」），不是 matched。
        scanned = 0
        # 先数全、再截断：2026-12-06 之前这里是「凑够 lim 就 break」，
        # 于是驱动**根本不知道总数**，而 evaluate 又把 payload["count"]
        # （= limit 之后的数）当成上游总量喂给 ev.cap()，信封就写
        # `caps.total=3, truncated=false` —— 对这个 376 函数的 .so 来说
        # 是一句确定但错误的话。遍历函数表本身很便宜（不反编译），
        # 数完再切比猜一个 total 便宜得多。
        mem = program.getMemory()
        for f in fm.getFunctions(True):
            name = f.getName()
            scanned += 1                  # 扫描面：filter 之前就数，不受 continue 影响
            if rx and not rx.search(name or ""):
                continue
            entry = f.getEntryPoint()
            try:
                size = f.getBody().getNumAddresses()
            except Exception:
                size = None
            block = mem.getBlock(entry)
            rows.append({"ea": entry.getOffset(), "name": name, "size": size,
                         # 段归属：2026-12-07 在 ACE-BASE.sys 上发现，PE 可以有
                         # 非标准命名的可执行段（.tvm0 = 腾讯虚拟化保护段，3 MB）。
                         # 那种段上 <total> 不具可比性：ghidra 认出 279 个、
                         # ida 认出 417 个、交集仅 236，而两边都报 truncated=false。
                         # 下游只读 total 会以为拿到了完整函数表。
                         "section": (block.getName() if block is not None else None)})
        matched = len(rows)               # filter 之后的匹配数
        payload["total"] = scanned        # 扫描面（caps.total 也取这个）
        payload["matched"] = matched
        payload["filter"] = args.get("filter") or None
        # by_section 按**未过滤**的扫描面统计，否则 filter 不匹配时整张表塌成
        # 全 0 —— 那正是「某个段是 0」与「整个程序是 0」不可区分的复现。
        # 代价是要再走一遍 fm.getFunctions()（不反编译，很便宜：ACE-BASE.sys
        # 3348 个函数几十毫秒），换来 by_section 与 total 同口径。
        try:
            scan_rows = []
            for f in fm.getFunctions(True):
                try:
                    b = mem.getBlock(f.getEntryPoint())
                    nm = b.getName() if b is not None else None
                except Exception:
                    nm = None
                scan_rows.append({"section": nm})
        except Exception:
            scan_rows = rows               # 兜底：退回过滤后的行
        bs, skipped, unresolved = _section_inventory(program, scan_rows, "section")
        payload["by_section"] = bs
        # by_section_matched：本次返回里各段多少（与上面全量口径并存）。
        # 两个都报，消费者才不会把「扫描面分布」读成「这次返回的分布」。
        # 显式按计数降序：本文件里 `_count_by` 有两个定义（580 / 1104），
        # 后定义的会遮蔽前者且不排序 —— 调用处自己排，不依赖哪个生效。
        _m = _count_by(rows, "section")
        payload["by_section_matched"] = dict(
            sorted(_m.items(), key=lambda x: -x[1]))
        # 只在**真有段被跳过/量不到**时给键：没有这些情形的样本不该多出恒空
        # 数组，那会让下游「有空数组 = 有盲区」的判据退化。
        #
        # 契约（lead 2026-12-08 定）：skipped_sections **只放 rsize=0** 的段
        # —— 文件里没有原始字节，结构上无法分析。rsize>0 但 0 函数的段不进
        # 这里，它们只在 by_section 里以值 0 出现（见 _section_inventory）。
        if skipped:
            payload["skipped_sections"] = skipped
        if unresolved:
            payload["unresolved_sections"] = unresolved
        if lim:
            rows = rows[:lim]
        payload["count"] = len(rows)
        payload["functions"] = rows
        return payload

    # ── 不需要 target 的读动词 ──────────────────────────────────────
    # 必须放在 `func = resolve_function(...)` 之前 —— 否则 target 为空时
    # 全部被 "target not found" 拦死(BN 那次踩过同一个坑)。
    _NO_TARGET_READERS = {
        "segments": read_segments,
        "strings": read_strings,
        "data": read_data,
        "namespaces": read_namespaces,
        "classes": read_classes,
        "exports": read_exports,
        "info": read_info,
        "methods": None,      # 同 funcs
        "search": None,       # 同 funcs，带 --filter
    }
    if mode in _NO_TARGET_READERS and _NO_TARGET_READERS[mode] is not None:
        payload.update(_NO_TARGET_READERS[mode](program, args))
        return payload
    if mode in ("methods", "search"):
        rows = []
        rx = _rx(args)
        lim = _limit(args)
        for f in fm.getFunctions(True):
            name = f.getName()
            if rx and not rx.search(name or ""):
                continue
            try:
                body_set = f.getBody()
                size = body_set.getNumAddresses()
                min_a = body_set.getMinAddress()
            except Exception:
                size, min_a = None, None
            rows.append({"ea": f.getEntryPoint().getOffset(), "name": name,
                         "size": size,
                         "min": min_a.getOffset() if min_a is not None else None,
                         "thunk": bool(f.isThunk())})
            if lim and len(rows) >= lim:
                break
        payload["count"] = len(rows)
        payload["functions"] = rows
        return payload

    if mode == "imports":
        # Ghidra 的外部符号/导入表 —— 旧版完全没有这个动词。
        #
        # --limit 此前被静默忽略(该分支不读 args)。实测 ACE-IDS64.dll:
        # `imports --limit 3` 返回 156 条。现在收集可以停, 计数不能停。
        lim = _limit(args) or 200
        rows = []
        total = 0
        try:
            st = program.getSymbolTable()
            ext = st.getExternalSymbols()
            for s in ext:
                total += 1
                if len(rows) >= lim:
                    continue
                parent = None
                try:
                    ns = s.getParentNamespace()
                    parent = ns.getName(True) if ns else None
                except Exception:
                    pass
                rows.append({"name": s.getName(), "namespace": parent})
        except Exception as exc:
            payload["error"] = "import enumeration failed: %s" % exc
        payload["total"] = total
        payload["count"] = len(rows)
        payload["truncated"] = total > len(rows)
        payload["modules"] = rows
        return payload

    if mode == "batch":
        rx = _rx(args)
        lim = _limit(args)
        min_size = int(args.get("min_size") or 0)
        candidates = []
        scanned = 0
        for f in fm.getFunctions(True):
            scanned += 1                  # 扫描面：filter/min_size 之前
            name = f.getName()
            if rx and not rx.search(name or ""):
                continue
            try:
                size = f.getBody().getNumAddresses()
            except Exception:
                size = 0
            if min_size and size < min_size:
                continue
            candidates.append((f, name, size))
        total_candidates = len(candidates)
        if lim:
            candidates = candidates[:lim]
        rows = []
        chars = 0
        errors = 0
        for f, name, size in candidates:
            ok, text = _decompile(program, f)
            if ok:
                chars += len(text)
                rows.append({"ea": f.getEntryPoint().getOffset(), "name": name,
                             "size": size, "ok": True,
                             "lines": text.count("\n") + 1, "pseudocode": text})
            else:
                errors += 1
                rows.append({"ea": f.getEntryPoint().getOffset(), "name": name,
                             "size": size, "ok": False, "error": text})
        payload.update({"candidates": total_candidates, "requested": len(candidates),
                        # scanned = filter/min_size **之前**的函数总数。
                        # 没有它，`min_size=999999999` 把所有函数过滤掉时
                        # candidates=requested=0，消费者无法区分「这个二进制没有
                        # 函数」与「我的过滤条件太严」。三个数各司其职：
                        # scanned 扫描面 / candidates 匹配数 / requested 本次处理数。
                        "scanned": scanned,
                        "decompiled": len(rows) - errors, "errors": errors,
                        "chars": chars, "functions": rows})
        return payload

    if mode == "func-at":
        a = _addr(program, target)
        if a is None:
            payload["error"] = "bad address: %r" % (target,)
            return payload
        got = fm.getFunctionAt(a) or fm.getFunctionContaining(a)
        if got is None:
            payload["error"] = "no function at 0x%x" % a.getOffset()
            return payload
        payload.update({"ea": got.getEntryPoint().getOffset(),
                        "name": got.getName(),
                        "signature": str(got.getSignature()),
                        "size": got.getBody().getNumAddresses(),
                        "contains": got.getBody().contains(a),
                        "thunk": bool(got.isThunk()),
                        "callers": [c.getEntryPoint().getOffset()
                                    for c in got.getCallingFunctions(None)][:50]})
        return payload

    if mode == "func-edit":
        # func-edit 可以不带 target（create 只要 --address）。
        payload.update(write_func(program, None, args))
        return payload

    # 清空全局旁路记录（不要在这里重新绑定局部名 —— 那会遮蔽
    # resolve_function 写入的全局 dict，A3 的第一次修复就是这么失效的）。
    resolve_note.clear()
    func = resolve_function(program, target)
    payload["ea"] = func.getEntryPoint().getOffset() if func else None
    payload["name"] = func.getName() if func else None
    # 地址落在函数中间时，把偏移量显式暴露（反驳审计 A3）——
    # 否则 payload 的 ea/name 看起来像用户给的那个地址本身就是函数起点。
    if resolve_note.get("offset_from_entry") is not None:
        payload["target_input"] = target
        payload["offset_from_entry"] = resolve_note["offset_from_entry"]
        payload["resolve_note"] = ("target 不在函数起点，已解析到包含它的函数 %s"
                                   % (func.getName() if func else "?"))

    if func is None:
        payload["error"] = "target not found"
        return payload

    # ── 有 target 的读动词 ──────────────────────────────────────────
    if mode == "disasm":
        payload.update(read_disasm(program, func, args))
        return payload
    if mode == "xrefs-from":
        payload.update(read_xrefs_from(program, func, args))
        return payload
    if mode == "callees":
        payload.update(read_callees(program, func, args))
        return payload
    # ── 反编译中间表示 / 类型库 / 指令流（2026-12-05 新增）────────────
    if mode == "ir":
        payload.update(read_ir(program, func, args))
        return payload
    if mode == "datatypes":
        payload.update(read_datatypes(program, args))
        return payload
    if mode == "insns":
        payload.update(read_insns(program, func, args))
        return payload
    if mode == "mem-read":
        # mem-read 的 target 是**地址**，不是函数 —— 解析失败时不要因为
        # func is None 就提前返回，那条路径在上面已经拦掉了。这里单独处理。
        payload.update(read_mem(program, target, args))
        return payload

    # ── 写动词 ──────────────────────────────────────────────────────
    # 写在前面，读完再写 —— 同一个 program 实例上顺序执行，回读看到的就是
    # 刚写进去的东西。
    if mode == "comment":
        payload.update(write_comment(program, func, args))
        return payload
    if mode == "rename":
        payload.update(write_rename(program, func, args))
        return payload
    if mode == "rename-var":
        payload.update(write_rename_var(program, func, args))
        return payload
    if mode == "set-type":
        payload.update(write_set_type(program, func, args))
        return payload
    if mode == "prototype":
        payload.update(write_prototype(program, func, args))
        return payload
    if mode == "data-edit":
        payload.update(write_data(program, func, args))
        return payload
    if mode == "type-edit":
        payload.update(write_type(program, func, args))
        return payload
    if mode == "bookmark":
        payload.update(write_bookmark(program, func, args))
        return payload

    if mode == "decompile":
        ok, text = _decompile(program, func)
        if ok:
            payload["pseudocode"] = text
            payload["lines"] = text.count("\n") + 1
            payload["chars"] = len(text)
        else:
            payload["error"] = text
        return payload

    # mode == "xrefs"
    #
    # --limit 此前被静默忽略: 该分支不读 args, 永远返回全部入边。实测
    # `xrefs --limit 3` 在 ACE-IDS64.dll 上返回全部。现在支持 limit,
    # 收集可以停、计数不能停。
    lim = _limit(args) or 200
    rows = []
    total = 0
    refmgr = program.getReferenceManager()
    for ref in refmgr.getReferencesTo(func.getEntryPoint()):
        total += 1
        if len(rows) >= lim:
            continue
        frm = ref.getFromAddress()
        ref_type = ref.getReferenceType()
        try:
            is_code = bool(ref_type.isFlow())
        except Exception:
            is_code = None
        caller = fm.getFunctionContaining(frm)
        rows.append({"from": frm.getOffset(),
                     "from_func": caller.getName() if caller else None,
                     "type": str(ref_type),
                     "is_code": is_code})
    payload["total"] = total
    payload["count"] = len(rows)
    payload["truncated"] = total > len(rows)
    payload["xrefs"] = rows
    return payload


def _limit(args):
    try:
        return int(args.get("limit") or 0) or None
    except Exception:
        return None


def _rx(args):
    pat = args.get("filter")
    if not pat:
        return None
    try:
        return re.compile(pat)
    except Exception:
        return None


def _count_by(rows, key):
    """按某个字段计数 —— 用于把「函数总数」拆成「每个段多少」。

    2026-12-07 加。动机是 ACE-BASE.sys 的 .tvm0（腾讯虚拟化保护段，3 MB）：
    在那样的段上，不同引擎得到的函数数差异极大（ghidra 279 / ida 417 / 交集 236），
    而两者都报 truncated=false。一个总数字会掩盖这个事实 ——
    拆到段上，消费者立刻能看出「.tvm0 只认出 279 个」而不是「全程序 3348 个」。
    """
    if not rows:
        return {}
    out = {}
    for r in rows:
        k = r.get(key)
        out[str(k)] = out.get(str(k), 0) + 1
    return dict(sorted(out.items(), key=lambda x: -x[1]))


def _block_file_bytes(block):
    """这一块在**文件**里到底有多少真实字节（对应 PE 的 SizeOfRawData）。

    返回 (rsize, how)：
      (0,    "filebytes") —— 量到了，而答案是 0 = 文件里没有这段字节
      (>0,   "filebytes") —— 量到了
      (None, "<原因>")    —— **量不到**，绝不能当成 0 说

    2026-12-08 加。动机是 DiskGenius.exe（真 VMProtect）的 `.vmp`：
    PE 头写 `rva=0x01ba4000 vsize=11878400 rsize=0`，ghidra 在它上面报 0 个
    函数。那个 0 到底是「结构上没有东西」还是「有 vsize 但没尝试」，只看
    funcs 输出**无法区分**。rsize=0 在 PE 里的含义是文件里没有这段的原始
    字节、loader 把它占位成零页 —— 把这个事实摆出来，「报 0」才从可疑
    变成可解释。

    为什么不是"猜"：2026-12-08 做了单变量对照，只改段头的
    SizeOfRawData/PointerToRawData、给它填同一个文件 `.boot` 的真字节，
    `.vmp` 自己就报出 89 个函数（total 2→341）；填全零则 init=True 但仍是 0。
    所以「有字节 → 会被分析」成立，rsize 是**能决定 0 的那个变量**。

    ⚠ 两个实测坑（2026-12-08，写错过一版）：
      1. `si.getFileBytes()` 返回 **java.util.Optional**，不是 FileBytes 也不是
         None。直接 `if fb is None: continue` 恒为假 → 每一段都被算成"有字节"，
         `.vmp` 的 rsize 报出 11878400（等于 vsize）—— 恰好把要证明的东西证反。
         必须先 isPresent() 再 get()。
      2. FileBytes 的 size 方法是 `getSize()`（不是 getLength()）；
         source info 上那个是 `getLength()` —— 它量的是**映射区间长度**，
         含没有文件字节的零填充尾部（`.boot` 的 si[1] len=3584 就是这种）。
         所以只能对"有 FileBytes 的那些 si"求和，不能对全部 si 求和。

    量到的是**真正映射进来的文件字节数**，当 rsize>vsize 时会被 VirtualSize
    截断（如 GameAssembly.dll 的 `.upx0` vsize=20049500 rsize=20049920）
    —— 对这个用途那正是想要的数。
    """
    try:
        infos = block.getSourceInfos()
    except Exception as exc:
        return None, "getSourceInfos failed: %s" % str(exc)[:60]
    if not infos:
        # 没有来源信息时不能断言"文件里没有字节"
        return None, "no source infos"
    total = 0
    for si in infos:
        try:
            fb = si.getFileBytes()
        except Exception as exc:
            return None, "getFileBytes failed: %s" % str(exc)[:60]
        # Optional 解包 —— 见上面坑 1。有的版本直接给对象，两种都认。
        if fb is not None and hasattr(fb, "isPresent"):
            try:
                fb = fb.get() if fb.isPresent() else None
            except Exception as exc:
                return None, "Optional.get failed: %s" % str(exc)[:60]
        if fb is None:
            # 这一段是零填充（文件里没有），不计入 rsize
            continue
        try:
            total += int(si.getLength())
        except Exception as exc:
            return None, "getLength failed: %s" % str(exc)[:60]
    return total, "filebytes"


def _section_inventory(program, rows, key="section"):
    """把 by_section 从「有函数的段」扩成「有函数的段 ∪ 全部可执行段」。

    返回 (counts, skipped, unresolved) —— 三个量，对应三种「0 函数」：

      counts     全部可执行段。0 函数的段**留键、值 0**。
                 其中「rsize>0 且 ghidra 分析过、没找到入口」的段只在这里出现
                 —— 它不是"被跳过"，是"分析完了，答案是 0"。这两种 0 混在一起
                 就又回到「某段 0 与整程序 0 不可区分」的老毛病（2026-12-08）。
      skipped    **只有 rsize=0** 的段：文件里没有这段的原始字节，结构上无法分析。
                 这是"跳过"的唯一合法含义（lead 2026-12-08 的契约）。
      unresolved 量不到 rsize、或 block 自称未初始化却有文件字节 ——
                 自相矛盾/不可知，属真盲区。单列出来是为了让 skipped 的契约
                 保持纯粹（只放 rsize=0），而不是把这些塞进 skipped 稀释它。

    2026-12-08 加的第二个理由（第一个见 _count_by）是**盲区**，不是精度：
    DiskGenius.exe 的 by_section 原本只有 `{".boot": 2}` —— `.vmp` 根本不在
    里面，而 PE 头明明有 2 个可执行节 `['.boot', '.vmp']`。后果三条：
      · 消费者无法从 funcs 输出得知 `.vmp` 存在（一个 11.9 MB 的可执行区）；
      · `total=2 > 0` 让人分不清「某个段是 0」和「整个程序是 0」；
      · `verdict=pass` + `truncated=false` 让这句话读起来像完整结论。
    这与 hard_samples.py 的 `nsec=13` 却 `sections=[]` 是**同一类缺陷**：
    「空」被表达成「不存在」。

    判据用 Ghidra 的 block.isExecute()，而不是自己解析 Characteristics ——
    ghidra 自己的段划分就是它分析时的输入，用同一份数据才不会有对不齐。

    ⚠ rows 传的是**按 --filter 过滤后**的行（build_payload 里 rows 已过滤）。
    因此这里**不能**用 `name in counts` 判断"这个段有函数"——过滤掉之后
    `.text` 会从 counts 里消失，一个本来有 1780 个函数的段会被误报成
    "分析过、没找到入口"。所以段归属一律按 block 自身算，与 rows 解耦；
    by_section 的计数仍然来自 rows（那是"本次返回里各段多少"，语义不同）
    与"该段内共有多少函数"不是一回事，这里用 block 的存在性补 0 键即可。
    """
    counts = _count_by(rows, key)
    skipped = []
    unresolved = []
    zero = []          # (vsize, name) 用于稳定排序
    try:
        blocks = list(program.getMemory().getBlocks())
    except Exception:
        blocks = []
    for b in blocks:
        try:
            name = str(b.getName())
        except Exception:
            continue
        try:
            exec_ = bool(b.isExecute())
        except Exception:
            exec_ = False
        if not exec_:
            continue
        if name in counts:
            # 本次返回里已经有这个段的函数，不重复计
            continue
        try:
            init = bool(b.isInitialized())
            vsize = int(b.getSize())
        except Exception:
            init, vsize = None, None
        rsize, how = _block_file_bytes(b)
        zero.append((vsize or 0, name))
        entry = {"name": name, "vsize": vsize, "rsize": rsize,
                 "initialized": init, "rsize_source": how}
        if rsize == 0:
            # 唯一的"跳过"：文件里没有这段的原始字节
            entry["reason"] = "rsize=0 (no raw bytes)"
            entry["reason_code"] = "no_raw_bytes"
            skipped.append(entry)
        elif rsize is None:
            entry["reason"] = "rsize unknown (%s)" % how
            entry["reason_code"] = "rsize_unknown"
            unresolved.append(entry)
        elif init is False:
            # 自相矛盾状态：文件里量到有字节，block 却说未初始化
            entry["reason"] = "uninitialized block that does have raw bytes"
            entry["reason_code"] = "uninitialized"
            unresolved.append(entry)
        else:
            # rsize>0 且 ghidra 分析过：**只进 by_section（值 0）**，不进 skipped。
            #
            # 这一档判 unknown 会让 6/24 掉进 partial，语义「没验完」与事实相反：
            # 验完了，结论是「这段里没有可静态识别的函数入口」。
            # 2026-12-08 在 84 个真实加壳 PE 上标定：119 个「可执行且有文件字节」
            # 的节跨 69 文件，加壳器普遍把原代码搬走、给原节留空或留密文：
            #   ASPack   .text ent=7.998 → 原代码在 .aspack
            #   Themida  SECTION.0 → stub 在 .boot，这是密文
            #   Molebox  0_ext/1_data/2_ata → 节名就是嵌入文件的扩展名，是数据
            #
            # 但也**不能**据此说「0 一定是正确结论」：熵无法区分。实测合成代码节
            # ent=3.664（真代码）落在 ASPack .aspack ent=5.987 与 .alien ent=5.960
            # （同样真代码）的中熵带里，而密文节可以低到 3.664 也可以是 7.998 ——
            # 两个方向都重叠。所以这里只陈述「分析过、没找到入口」这个可观测
            # 事实，把"是否可能有代码被漏掉"留给调用方判断。
            counts[name] = 0
    # 0 函数的段按 vsize 降序**跟在**有函数的段后面：大段更该显眼，
    # 而 _count_by 的「按函数数降序」把它们排在末尾是对的（别改变已有顺序）。
    for vsize, name in sorted(zero, key=lambda x: (-x[0], x[1])):
        counts.setdefault(name, 0)
    return counts, skipped, unresolved


def open_and_run(binary, mode, target, args, proj_dir):
    """
    用非弃用 API 打开并处理:open_project + program_loader + analyze。

    旧版用 pyghidra.open_program(),每次运行都打:
      DeprecationWarning: open_program() is deprecated, use open_project() and
      program_context() or program_loader() instead.
    那不是噪音 —— 迁移到新路的**实测收益**(kernel32.dll):

        open_program 路线        146.69 s   (run_script 冷启,旧版实测)
        open_project + loader     15.2 s 导入 + 23.1 s 分析 = 38.3 s
        → 快 3.8 倍,而且没有弃用警告

    关键 API 细节(踩过的坑):
      · `program_context(project, path)` 的 path 是**项目内路径**(必须以 '/' 开头),
        传操作系统绝对路径 → `java.lang.IllegalArgumentException: Absolute path must
        begin with '/'`。所以不用它,直接拿 loader 返回的 Program。
      · `loader.load()` **不接受 monitor 参数**(传 pyghidra.task_monitor() 会
        `TypeError: No matching overloads`),无参调用即可。
      · 导入后只有 2876 个函数(符号表),analyze 后变 4309 —— **必须显式 analyze**,
        否则拿到的是未分析视图。
      · analyze 前后要 acquire/release GhidraScriptUtil bundle host reference,
        否则部分脚本 API 不可用。
    """
    import pyghidra
    from ghidra.app.script import GhidraScriptUtil

    project = pyghidra.open_project(proj_dir, "gb_" + uuid.uuid4().hex[:8], create=True)
    results = None
    GhidraScriptUtil.acquireBundleHostReference()
    try:
        loader = pyghidra.program_loader()
        loader.source(os.path.abspath(binary))
        loader.project(project)
        results = loader.load()
        program = results.getPrimaryDomainObject()
        pyghidra.analyze(program)
        return build_payload(mode, target, program, args)
    finally:
        GhidraScriptUtil.releaseBundleHostReference()
        # 项目是一次性的(驱动跑完就删目录),不需要 save ——
        # 而且 LoadResults.save() 要 monitor 参数,无参调用会 TypeError。
        try:
            if results is not None:
                results.close()
        except Exception:
            pass
        try:
            project.close()
        except Exception:
            pass


def run_script(binary, script_path, args, proj_dir):
    """
    pyghidra.run_script 逃生舱 —— 跑任意 Ghidra 脚本(.java 或 .py)。

    脚本内可用 currentProgram;要回传结果就让脚本自己写 RE_OUT 文件。
    """
    import pyghidra
    out_json = os.path.join(proj_dir, "gh-script-out.json")
    script_args = dict(args)
    script_args["re_out"] = out_json
    proc_args = [("%s=%s" % (k, v)) for k, v in script_args.items() if v is not None]

    pyghidra.run_script(
        os.path.abspath(binary),
        script_path,
        project_location=proj_dir,
        project_name="gs_" + uuid.uuid4().hex[:8],
        script_args=proc_args,
        analyze=True,
    )

    if os.path.isfile(out_json):
        try:
            with open(out_json, encoding="utf-8") as fh:
                return json.load(fh)
        except Exception as exc:
            return {"fatal": "script JSON unreadable: %s" % exc}
    return {"note": "script ran but wrote no RE_OUT", "re_out": out_json}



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

    --limit 此前被静默忽略: 该函数不读 args, 永远返回全部内存块。实测
    `ghidra segments --limit 3` 返回 8 条, 调用方以为拿到前 3 个。
    现在收集可以停, 计数不能停 —— 与 read_data 同一手法。
    """
    lim = _limit(args) or 100
    rows = []
    total = 0
    for b in program.getMemory().getBlocks():
        total += 1
        if len(rows) >= lim:
            continue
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
    return {"total": total, "count": len(rows), "truncated": total > len(rows),
            "segments": rows}


# 命名空间类符号的类型名(Ghidra SymbolType 的 toString)
_NS_TYPES = ("Namespace", "Class", "Library")


def read_namespaces(program, args):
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


def read_classes(program, args):
    """C++ 类命名空间。

    --limit 此前被静默忽略(本函数不读 args)。行为扫描实测 putty.exe:
    `classes --limit 1` 与 `--limit 100000` 都返回 3 条 —— 两种 limit 给出
    同一个答案, 是「参数被接受、被传递、被忽略」的直接证据。
    现在收集可以停, 计数不能停。
    """
    lim = _limit(args) or 200
    st = program.getSymbolTable()
    rows = []
    total = 0
    for ns in st.getClassNamespaces():
        total += 1
        if len(rows) >= lim:
            continue
        try:
            rows.append({"name": str(ns.getName()),
                         "id": ns.getSymbol().getID()
                         if ns.getSymbol() else None})
        except Exception:
            rows.append({"name": str(ns)})
    return {"count": len(rows), "total": total,
            "truncated": total > len(rows), "classes": rows}


def read_exports(program, args):
    """外部入口点（PE 的 AddressOfEntryPoint 集合）。"""
    lim = _limit(args) or 200
    rows = []
    total = 0
    for a in program.getSymbolTable().getExternalEntryPointIterator():
        total += 1
        if len(rows) >= lim:
            continue
        rows.append({"ea": a.getOffset()})
    return {"count": len(rows), "total": total,
            "truncated": total > len(rows), "exports": rows}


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


# ── 反编译中间表示（IR）─────────────────────────────────────────────
# 这是 2026-12-05 清点出的最大缺口：驱动的 29 个动词里，只有 decompile
# 碰到 HighFunction，且只取 .getC() 的文本。HighFunction 的 pcode / 符号表 /
# 基本块 三个维度**完全没暴露**。这些是 Ghidra 独有的数据流信息，
# 纯反汇编（disasm）和伪 C（decompile）都给不出来。
#
# 实测形状（windbg-installer.exe / FUN_140001000，2026-12-05）：
#   LocalSymbolMap.getSymbols()      → 33 个 HighSymbol
#   HighSymbol                       → getName="local_60" getDataType="undefined8"
#                                      getStorage="Stack[-0x60]:8" getHighVariable=HighLocal
#   HighFunction.getPcodeOps()       → 1270 个 PcodeOpAST（**不是 PcodeOp**）
#   PcodeOpAST                       → getMnemonic="PTRSUB" getSeqnum="(ram,0x140001010,2196,0)"
#                                      getNumInputs=2 getInputs() getOutput() getParent()
#   VarnodeAST                       → getSize=8 isConstant/isRegister/isAddress/isUnique
#                                      getAddress="register:00000020" getOffset=32 getHigh()
#   HighFunction.getBasicBlocks()    → 3 个 PcodeBlockBasic
#   PcodeBlockBasic                  → getIndex/getStart/getStop
#   **PcodeBlock.getOut() 要参数**：getOut(int) / getIn(int)，
#   无参调用报 `TypeError: No matching overloads`。


def _ir_symbols(hf, lim):
    """HighFunction → 符号表（局部优先，附带全局）。"""
    rows = []
    try:
        syms = list(hf.getLocalSymbolMap().getSymbols() or [])
    except Exception as exc:
        return rows, "local symbol map failed: %s" % exc
    for s in syms:
        if lim and len(rows) >= lim:
            break
        row = {"name": str(s.getName()), "storage": str(s.getStorage()),
               "datatype": str(s.getDataType()), "scope": "local"}
        try:
            hv = s.getHighVariable()
            row["high_class"] = None if hv is None else str(hv.getClass().getSimpleName())
            row["instances"] = 0 if hv is None else len(list(hv.getInstances() or []))
        except Exception as exc:
            row["high_error"] = str(exc)[:80]
        rows.append(row)
    try:
        gsyms = list(hf.getGlobalSymbolMap().getSymbols() or [])
        for s in gsyms:
            if lim and len(rows) >= lim:
                break
            rows.append({"name": str(s.getName()), "storage": str(s.getStorage()),
                         "datatype": str(s.getDataType()), "scope": "global"})
    except Exception:
        pass
    return rows, None


def _ir_ops(hf, lim):
    """HighFunction → pcode 指令流。"""
    rows = []
    try:
        ops = list(hf.getPcodeOps() or [])
    except Exception as exc:
        return rows, "getPcodeOps failed: %s" % exc
    for op in ops:
        if lim and len(rows) >= lim:
            break
        row = {"mnemonic": str(op.getMnemonic()), "seqnum": str(op.getSeqnum()),
               "num_inputs": int(op.getNumInputs())}
        try:
            ins = list(op.getInputs() or [])
            row["inputs"] = [_vn_brief(v) for v in ins]
        except Exception as exc:
            row["inputs_error"] = str(exc)[:80]
        try:
            o = op.getOutput()
            row["output"] = None if o is None else _vn_brief(o)
        except Exception as exc:
            row["output_error"] = str(exc)[:80]
        try:
            row["block"] = str(op.getParent())
        except Exception:
            pass
        rows.append(row)
    return rows, None


def _vn_brief(vn):
    """Varnode → 紧凑描述。`getAddress()` 对 unique/constant 会抛，要分层降级。"""
    d = {"size": int(vn.getSize())}
    for flag in ("isConstant", "isRegister", "isAddress", "isUnique",
                 "isPersistent", "isInput"):
        if hasattr(vn, flag):
            try:
                # **必须用 flag[2:] 而不是 flag.replace("is","")** ——
                # replace 会把中间的 "is" 也吃掉：isRegister → regter，
                # isPersistent → perstent（2026-12-05 实测踩到）。
                d[flag[2:].lower()] = bool(getattr(vn, flag)())
            except Exception:
                pass
    try:
        d["address"] = str(vn.getAddress())
    except Exception:
        d["offset"] = int(vn.getOffset())
    return d


def _ir_blocks(hf):
    """HighFunction → 基本块 CFG。

    **PcodeBlock 的出边 API 是 `getOut(int)` + `getOutSize()`**，不是
    `getOut()`（无参调用报 `TypeError: No matching overloads`）。
    入边同理：`getIn(int)` / `getInSize()`。
    另有 `getTrueOut()`（条件分支的 true 边）与 `getType()`。
    """
    rows = []
    try:
        blocks = list(hf.getBasicBlocks() or [])
    except Exception as exc:
        return rows, "getBasicBlocks failed: %s" % exc
    for b in blocks:
        row = {"index": int(b.getIndex()), "start": str(b.getStart()),
               "stop": str(b.getStop())}
        try:
            row["type"] = str(b.getType())
        except Exception:
            pass
        for side in ("Out", "In"):
            getter = getattr(b, "get" + side, None)
            sizer = getattr(b, "get" + side + "Size", None)
            if getter is None or sizer is None:
                continue
            try:
                n = int(sizer())
                row[side.lower()] = [int(getter(i).getIndex()) for i in range(n)]
                row[side.lower() + "_size"] = n
            except Exception as exc:
                row[side.lower() + "_error"] = str(exc)[:80]
        try:
            to = b.getTrueOut()
            row["true_out"] = int(to.getIndex())
        except Exception:
            pass
        rows.append(row)
    return rows, None


def read_ir(program, func, args):
    """反编译中间表示：符号 + pcode + 基本块。"""
    lim = _limit(args) or 0
    raw_kind = (args.get("kind") or "all").strip().lower()
    # **2026-12-05 反驳审计 A1 修的真 bug**：原实现直接 `what = raw_kind`，
    # 传 `--kind ZZZ` 时三个 if 全不命中 → payload 里既没有 symbols 也没有
    # pcode/blocks，且 kind 字段写的是 "zzz" —— 调用方看到 rc=0 会以为成功。
    # 现在：未知值显式降级为 all，并把原值留在 kind_input 里可追溯。
    allowed = ("all", "symbols", "vars", "pcode", "ops", "ir", "blocks", "cfg")
    what = raw_kind if raw_kind in allowed else "all"
    out = {"func": func.getName()}
    if what != raw_kind:
        out["kind_input"] = raw_kind
        out["kind_note"] = "未知 --kind %r，已降级为 all（可选: %s）" % (
            raw_kind, "/".join(allowed))
    hf = _high_function(program, func)
    if hf is None:
        out["error"] = "decompile failed: no HighFunction"
        out["kind"] = what
        return out
    try:
        out["signature"] = str(hf.getFunction().getSignature())
    except Exception:
        pass
    if what in ("all", "symbols", "vars"):
        rows, err = _ir_symbols(hf, lim)
        out["symbols"] = rows
        out["symbol_count"] = len(rows)
        if err:
            out["symbols_error"] = err
    if what in ("all", "pcode", "ops", "ir"):
        rows, err = _ir_ops(hf, lim)
        out["pcode"] = rows
        out["pcode_count"] = len(rows)
        if err:
            out["pcode_error"] = err
    if what in ("all", "blocks", "cfg"):
        rows, err = _ir_blocks(hf)
        out["blocks"] = rows
        out["block_count"] = len(rows)
        if err:
            out["blocks_error"] = err
    out["kind"] = what
    return out


def read_datatypes(program, args):
    """类型库：结构体/联合体 + 成员。`--kind struct|union|all`，`--name` 精确过滤。"""
    lim = _limit(args) or 200
    raw_kind = (args.get("kind") or "struct").strip().lower()
    # 同 read_ir：未知 --kind 不能静默落到某个分支还不说。
    allowed = ("struct", "structure", "union", "all", "composite")
    want = raw_kind if raw_kind in allowed else "struct"
    name_rx = _rx(args)
    name_eq = (args.get("name") or "").strip()
    dtm = program.getDataTypeManager()
    out = {"total": int(dtm.getDataTypeCount(True))}
    if want != raw_kind:
        out["kind_input"] = raw_kind
        out["kind_note"] = "未知 --kind %r，已降级为 struct（可选: %s）" % (
            raw_kind, "/".join(("struct", "union", "all")))
    try:
        if want in ("all", "composite"):
            pool = [d for d in dtm.getAllComposites() if d is not None]
        elif want == "union":
            from ghidra.program.model.data import Union
            pool = [d for d in dtm.getAllComposites() if d is not None
                    and isinstance(d, Union)]
        else:
            from ghidra.program.model.data import Structure
            pool = [d for d in dtm.getAllComposites() if d is not None
                    and isinstance(d, Structure)]
    except Exception as exc:
        out["error"] = "type scan failed: %s" % exc
        return out
    out["matched_total"] = len(pool)
    rows = []
    truncated = False
    for dt in pool:
        nm = str(dt.getName())
        if name_eq and nm != name_eq:
            continue
        if name_rx and not name_rx.search(nm):
            continue
        if len(rows) >= lim:
            # 这里才是真截断。注意不能把 count < matched_total 当截断判据：
            # name/kind 过滤同样会让 count 变小，两者形状相同、原因不同。
            truncated = True
            break
        row = {"name": nm, "length": int(dt.getLength()),
               "path": str(dt.getPathName())}
        comps = []
        try:
            for c in (dt.getComponents() or []):
                if c is None:
                    continue
                comps.append({"name": str(c.getFieldName()),
                              "offset": int(c.getOffset()),
                              "datatype": str(c.getDataType()),
                              "length": int(c.getLength())})
                if _limit(args) and len(comps) >= _limit(args):
                    break
        except Exception as exc:
            row["components_error"] = str(exc)[:80]
        row["component_count"] = len(comps)
        row["components"] = comps
        rows.append(row)
    out["count"] = len(rows)
    out["truncated"] = truncated
    out["datatypes"] = rows
    out["kind"] = want
    return out


def read_insns(program, func, args):
    """函数体内的指令流（带操作对象 + 每条指令的 pcode 条目数）。"""
    lim = _limit(args) or 200
    lst = program.getListing()
    body = func.getBody()
    rows = []
    it = body.getAddressRanges()
    for rng in it:
        a = rng.getMinAddress()
        while a is not None and a.compareTo(rng.getMaxAddress()) <= 0:
            ins = lst.getInstructionAt(a)
            if ins is None:
                a = a.next()
                continue
            row = {"ea": a.getOffset(), "text": str(ins),
                   "mnemonic": str(ins.getMnemonicString()),
                   "num_operands": int(ins.getNumOperands())}
            ops = []
            for i in range(int(ins.getNumOperands())):
                try:
                    objs = list(ins.getOpObjects(i) or [])
                    ops.append([{"class": str(o.getClass().getSimpleName()),
                                 "text": str(o)} for o in objs])
                except Exception:
                    ops.append([])
            row["operand_objects"] = ops
            try:
                row["pcode_count"] = len(list(ins.getPcode() or []))
            except Exception:
                pass
            rows.append(row)
            if len(rows) >= lim:
                return {"func": str(func.getName()), "count": len(rows),
                        "truncated": True, "instructions": rows}
            a = ins.getMaxAddress().next()
    return {"func": str(func.getName()), "count": len(rows),
            "truncated": False, "instructions": rows}


def _high_function(program, func, timeout=120):
    """DecompileInterface → HighFunction（带缓存，同一 func 只解一次）。"""
    if func is None:
        return None
    cache = getattr(_high_function, "_cache", None)
    if cache is None:
        cache = {}
        _high_function._cache = cache
    key = (str(func.getEntryPoint()), str(func.getName()))
    if key in cache:
        return cache[key]
    hf = None
    try:
        from ghidra.app.decompiler import DecompInterface
        from ghidra.util.task import ConsoleTaskMonitor
        dec = DecompInterface()
        dec.openProgram(program)
        try:
            res = dec.decompileFunction(func, timeout, ConsoleTaskMonitor())
            if res.decompileCompleted():
                hf = res.getHighFunction()
        finally:
            try:
                dec.dispose()
            except Exception:
                pass
    except Exception:
        hf = None
    cache[key] = hf
    return hf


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
    raw_len = args.get("length")
    try:
        # 允许 "0x40" —— argparse 是 int, 但聚合器传进来的是原样字符串
        length = int(str(raw_len), 0) if raw_len not in (None, "") else 0x40
    except (TypeError, ValueError):
        return {"error": "bad --length: %r" % (raw_len,)}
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


def evaluate(ev, mode, payload, out_dir=None):
    """把 payload 翻译成断言 —— 产物自证,不是可选项。"""
    if payload.get("fatal"):
        ev.assert_unknown("脚本产出结论", payload["fatal"])

    if mode == "funcs":
        # ── filter 未匹配 ≠ 二进制没有函数（2026-12-08）───────────────────
        # 判据分三档，因为三种"空"的病因完全不同：
        #   matched > 0            → 正常判定（非空 / count>=1 / cap）
        #   matched == 0 且有 filter → **合法结论**：过滤条件没匹配到东西。
        #                            报 not_applicable 并写明扫描面有多大 ——
        #                            用 unknown 会掉进 partial 把"不适用"错报成
        #                            "没验完"；用 fail 则是把用户输入的选择错误
        #                            报成工具失败（这正是本缺陷）。
        #   matched == 0 且无 filter → 真结论：这个二进制里没有可识别的函数。
        #                            保持 fail —— 那是工具无从下手，不是过滤问题。
        scanned = payload.get("total")
        matched = payload.get("matched")
        flt = payload.get("filter")
        # `scanned > 0` 这个额外条件是必需的（2026-12-08 用 tmp/pe_zero_funcs_noentry.exe
        # ——手拼的合法 PE64、AddressOfEntryPoint=0、.text 全 0 实测 total=0 证实）：
        # 一个**本身就没有函数**的二进制带上 filter 时，matched==0 的病因不是 filter
        # —— 用 filter 去解释它，就是拿一个次要原因盖住真结论，与我正在修的
        # 「空被表达成不存在」完全同形，只是方向反过来。所以：
        #   scanned>0 且 matched==0 且有 filter → not_applicable（filter 没命中）
        #   scanned==0                          → fail（二进制里确实没有函数，与 filter 无关）
        if matched == 0 and flt and (scanned or 0) > 0:
            ev.assert_not_applicable(
                "filter 匹配到函数",
                "filter=%r 在 %s 个函数里匹配到 0 个 —— 是过滤条件没命中, "
                "不是这个二进制没有函数" % (flt, scanned))
        else:
            ev.assert_nonempty(payload.get("functions"), "函数表非空")
            ev.assert_count(payload.get("count"), 1, "函数数 >= 1")
        # total=扫描面(已含 filter 前的全量)、count=本次返回 —— 两个数分开喂，
        # caps.truncated 才能被推导出来。此前 total 在 filter 之后重算，于是
        # filter 不匹配时 caps.total=0 / truncated=False，等于宣布「这里没有函数」。
        ev.cap(payload.get("total"), payload.get("count"))
        # 段分解：单靠 total 会掩盖「某个可执行段基本没扫」。
        # ACE-BASE.sys 的 .tvm0（3 MB 虚拟化保护段）实测只认出 279 个函数，
        # 换成 ida 是 417、交集 236 —— 两边都报 truncated=false。
        bs = payload.get("by_section") or {}
        if bs:
            # verdict 必须显式给：record() 在缺省 verdict 时按 "equal" 拿
            # observed(dict) 跟第三个参数(中文说明)比，恒假 —— 实测把整条
            # envelope 打成 fail(2026-12-07)。这条是纯记录，不是断言。
            ev.record("函数按段分布", bs, "by_section", verdict="pass")
            ev.limit("by_section: %s" % json.dumps(bs, ensure_ascii=False))
        # 被跳过的可执行段 —— 这才是 by_section 里 0 值的出处。
        #
        # 断言强度按 lead 2026-12-08 定的契约分档：
        #   · skipped_sections（**只有 rsize=0**）：文件里没有这段的原始字节，
        #     PE loader 把它占位成零页。这里"报 0"是**正确且完整**的结论 ——
        #     用 unknown 会把「查了，答案是空的」误报成「没查完」
        #     （AGENTS.md §0.4.5：not_applicable 与 unknown 不许混用）。
        #     一个只有 .text + 一个 rsize=0 的 .vmp 的样本，"跳过 .vmp"是正常
        #     结论，不该降级 —— 这是 lead 明确要求的。
        #   · unresolved_sections（量不到 rsize / 有字节却自称未初始化）：
        #     前提没建立或自相矛盾，是真盲区 —— 必须 unknown。
        #   · rsize>0 且 0 函数：**不进这两个列表**，只在 by_section 里值 0。
        #     它既不是"跳过"也不是"没验完"，是"验完了，这段没有入口"。
        skipped = payload.get("skipped_sections") or []
        unresolved = payload.get("unresolved_sections") or []
        if skipped:
            ev.limit("skipped_sections: %s" % json.dumps(skipped, ensure_ascii=False))
            ev.assert_not_applicable(
                "可执行段的原始字节",
                "; ".join("%s rsize=0 vsize=%s (%s)"
                          % (s["name"], s.get("vsize"), s.get("reason"))
                          for s in skipped))
        if unresolved:
            ev.limit("unresolved_sections: %s"
                     % json.dumps(unresolved, ensure_ascii=False))
            for s in unresolved:
                ev.assert_unknown(
                    "可执行段 %s 的函数识别" % s["name"],
                    "%s (vsize=%s rsize=%s initialized=%s)"
                    % (s.get("reason"), s.get("vsize"), s.get("rsize"),
                       s.get("initialized")))

    elif mode == "decompile":
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err:
                ev.assert_unknown("目标函数可解析", err)
            else:
                ev.record("反编译成功", err, "pseudocode", verdict="fail")
        else:
            ev.assert_nonempty(payload.get("pseudocode"), "伪代码非空")
            ev.assert_count(payload.get("chars"), 1, "伪代码字符数 >= 1")

    elif mode == "xrefs":
        if payload.get("error"):
            ev.assert_unknown("目标函数可解析", payload["error"])
        else:
            ev.assert_note("入边条数", payload.get("count"))
            # 双参: total 是上游全量, count 是本次返回。单参会把
            # min(limit, real) 报成"一共这么多", truncated 也恒 None。
            ev.cap(payload.get("total"), payload.get("count"))

    elif mode == "imports":
        # Ghidra 对剥离过的二进制可能真的没有外部符号 —— 0 是合法结论,
        # 所以 0 不判 fail; 但枚举本身抛异常(ghidra-batch.py:179 写 payload["error"])
        # 必须登记为 unknown, 否则"枚举失败"与"确实没有导入"同形 —— 这是审计 F1。
        if payload.get("error"):
            ev.assert_unknown("外部符号枚举成功", payload["error"])
        else:
            ev.assert_note("外部符号条数", payload.get("count"))
        # 双参: total 是上游全量, count 是本次返回。此前 imports 分支不读
        # --limit（永远全量）, 所以单参碰巧不出错; 现在该分支支持 limit,
        # 单参就会把 min(limit, real) 报成"一共这么多"。
        ev.cap(payload.get("total"), payload.get("count"))

    # ── 新增读动词 ────────────────────────────────────────────────
    elif mode in ("methods", "search", "funcs"):
        ev.assert_nonempty(payload.get("functions"), "函数表非空")
        ev.assert_count(payload.get("count"), 1, "函数数 >= 1")

    elif mode == "segments":
        ev.assert_nonempty(payload.get("segments"), "段表非空")
        ev.assert_count(payload.get("count"), 1, "段数 >= 1")
        # 该分支此前完全没有 ev.cap —— 即使 payload 带 total/count/truncated,
        # caps 四个字段仍是 None, 调用方无法判断段表是全量还是被截过。
        ev.cap(payload.get("total"), payload.get("count"))
        # 段必须真的带地址范围 —— 只回一个名字不算读到了段
        segs = payload.get("segments") or []
        ok_addr = [s for s in segs if isinstance(s.get("start"), int)
                   and isinstance(s.get("end"), int) and s["end"] >= s["start"]]
        ev.record("段地址范围可读", "%d/%d" % (len(ok_addr), len(segs)),
                  "全部可读", verdict="pass" if ok_addr and len(ok_addr) == len(segs)
                  else ("partial" if ok_addr else "fail"))

    elif mode == "strings":
        # 0 条字符串是合法结论（剥离样本），但"枚举本身失败"必须区分开
        ev.assert_note("字符串总数", payload.get("total"))
        ev.assert_count(payload.get("count"), 0, "返回条数 >= 0")
        ss = payload.get("strings") or []
        # 此前只有 note 没有 cap: 实测 putty.exe `strings --limit 1`
        # 返回 1 条, caps 全 None —— total 明明在 payload 里, 没登记。
        ev.cap(payload.get("total"), payload.get("count"))
        if ss:
            ok_v = [s for s in ss if s.get("value")]
            ev.record("字符串带值", "%d/%d" % (len(ok_v), len(ss)),
                      "全部带值", verdict="pass" if len(ok_v) == len(ss) else "partial")

    elif mode == "data":
        ev.assert_note("数据项总数", payload.get("total"))
        dd = payload.get("data") or []
        # 同 strings: 会截断却不登记 caps, 调用方看不出被截。
        ev.cap(payload.get("total"), payload.get("count"))
        if dd:
            ok_t = [d for d in dd if d.get("type")]
            ev.record("数据项带类型", "%d/%d" % (len(ok_t), len(dd)),
                      "全部带类型", verdict="pass" if len(ok_t) == len(dd) else "partial")

    elif mode == "namespaces":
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
        # 该分支此前只有 assert_note(total) —— note 不进 caps,
        # 于是 `namespaces --limit 1` 的 caps 四个字段全 None:
        # 返回 1 条而真实 117 条, 调用方却没有任何字段能看出被截过。
        ev.cap(payload.get("total"), len(ns))

    elif mode in ("classes", "exports"):
        # 这两个动词现在都会截断, 所以必须走 caps 而不是 assert_note ——
        # note 不进 caps, 消费者无从判断「3 条是全部还是被 limit 砍的」。
        ev.assert_note("%s 条数" % mode, payload.get("total", payload.get("count")))
        ev.cap(payload.get("total"), payload.get("count"))

    elif mode == "info":
        # 元信息必须至少拿到名字、语言、格式三个硬事实
        need = ("name", "language", "format")
        got = [k for k in need if payload.get(k)
               and not str(payload.get(k)).startswith("ERR:")]
        ev.record("元信息关键字段", "%d/%d" % (len(got), len(need)),
                  "全部可读", verdict="pass" if len(got) == len(need) else "partial")

    elif mode == "disasm":
        ev.assert_nonempty(payload.get("instructions"), "指令表非空")
        ev.assert_count(payload.get("total"), 1, "指令数 >= 1")
        # 每条指令都必须是"助记符 + 操作数"的形状,空串不算反汇编成功
        ins = payload.get("instructions") or []
        ok_t = [i for i in ins if (i.get("text") or "").strip()]
        ev.record("指令文本非空", "%d/%d" % (len(ok_t), len(ins)), "全部非空",
                  verdict="pass" if ok_t and len(ok_t) == len(ins) else "fail")

    elif mode in ("xrefs-from", "callees", "func-at"):
        if payload.get("error"):
            ev.assert_unknown("目标可解析", payload["error"])
        else:
            ev.assert_note("条数", payload.get("count", len(payload.get("callers") or [])))

    elif mode == "mem-read":
        # 空 hex 或不存在的地址绝不算成功；fault 必须计入 partial/fail
        h = (payload.get("hex") or "").strip()
        if not h:
            ev.record("内存字节非空", "空", "至少 1 字节", verdict="fail")
        else:
            ev.record("内存字节数", "%d" % (len(h) // 2), "== 请求长度",
                      verdict="pass" if len(h) // 2 == payload.get("length") else "fail")
        fc = payload.get("fault_count") or 0
        ev.record("越界/不可读字节", "%d" % fc, "0",
                  verdict="pass" if fc == 0 else "partial")

    # ── 反编译中间表示 / 类型库 / 指令流（2026-12-05 新增）────────────
    elif mode == "ir":
        # 判据要点：HighFunction 拿不到时一定 fail —— 不能因为 decompile
        # 在别的动词里成功就默认它也成功。
        #
        # **2026-12-05 修的真 bug**：原判据无条件要求 symbols/pcode/blocks
        # 三者都非空。但 `--kind symbols` 只取符号，另两个维度根本没被采集
        # （payload 里是 None）→ 判据必然 fail。判据必须按 kind 分支，
        # 否则等于把"用户只要一个维度"判成驱动失败。
        if payload.get("error"):
            ev.assert_unknown("取到 HighFunction", payload["error"])
        else:
            want = (payload.get("kind") or "all").lower()
            ev.assert_nonempty(payload.get("signature"), "函数签名可读")
            if want in ("all", "symbols", "vars"):
                sym = payload.get("symbols") or []
                ev.assert_count(payload.get("symbol_count"), 1, "符号表非空")
                nost = [s for s in sym if not (s.get("storage") or "").strip()]
                ev.record("符号存储位置完整", "%d 缺 / %d" % (len(nost), len(sym)), "0 缺",
                          verdict="pass" if sym and not nost else "fail")
            if want in ("all", "pcode", "ops", "ir"):
                ops = payload.get("pcode") or []
                ev.assert_count(payload.get("pcode_count"), 1, "pcode 非空")
                bad = [o for o in ops if not (o.get("mnemonic") or "").strip()]
                ev.record("pcode 助记符完整", "%d 坏 / %d" % (len(bad), len(ops)), "0 坏",
                          verdict="pass" if ops and not bad else "fail")
            if want in ("all", "blocks", "cfg"):
                blk = payload.get("blocks") or []
                ev.assert_count(payload.get("block_count"), 1, "基本块非空")
                edges = sum(len(b.get("out") or []) for b in blk)
                ev.record("CFG 边数", "%d" % edges, ">= 1",
                          verdict="pass" if edges >= 1 else "fail")

    elif mode == "datatypes":
        if payload.get("error"):
            ev.assert_unknown("类型库可读", payload["error"])
        else:
            ev.assert_count(payload.get("total"), 1, "类型总数 >= 1")
            rows = payload.get("datatypes") or []
            ev.assert_count(len(rows), 1, "命中结构体 >= 1")
            # ⚠ 维度陷阱(实测 putty.exe 抓出来的):
            #   payload.total         = getDataTypeCount(True) = 554  ← 全部数据类型
            #   payload.matched_total = 按 kind 过滤后的复合类型数 = 112
            # 拿 554 当分母会让 `truncated` 恒 True(112 < 554), 而驱动自己
            # 算的 truncated 是 False(112 个 struct 全给了, 没截)。
            # caps 的两个数必须描述**同一个集合**: 集合 = 本次 kind 过滤后的 pool。
            # 过滤让 count 变小是筛选, 不是截断 —— 两者形状相同、原因不同。
            matched = payload.get("matched_total")
            ev.cap(matched if isinstance(matched, int) else payload.get("total"),
                   len(rows))
            # 每个结构体的成员必须是"名字 + 偏移 + 类型"三件套齐全。
            bad = [r for r in rows if (r.get("component_count") or 0) > 0
                   and any(not (c.get("name") or "").strip()
                           or not (c.get("datatype") or "").strip()
                           for c in (r.get("components") or []))]
            ev.record("结构体成员完整", "%d 坏 / %d" % (len(bad), len(rows)), "0 坏",
                      verdict="pass" if rows and not bad else "fail")
            # 驱动知道自己在 lim 处断的 —— 这是 ev.truncated() 的用处：
            # cap() 只能从 total/returned 推导，而这里 count < matched_total
            # 还可能是 name/kind 过滤的结果，推导会误报。明知就直说。
            if payload.get("truncated") is not None:
                ev.truncated(payload["truncated"])

    elif mode == "insns":
        rows = payload.get("instructions") or []
        ev.assert_count(payload.get("count"), 1, "指令数 >= 1")
        bad = [r for r in rows if not (r.get("mnemonic") or "").strip()]
        ev.record("助记符完整", "%d 坏 / %d" % (len(bad), len(rows)), "0 坏",
                  verdict="pass" if rows and not bad else "fail")
        # 至少要有一条指令带操作对象 —— 全空说明 getOpObjects 用错了层。
        withops = [r for r in rows if any(r.get("operand_objects") or [])]
        ev.record("带操作对象的指令", "%d / %d" % (len(withops), len(rows)), ">= 1",
                  verdict="pass" if withops else "fail")
        # read_insns 一直在返回 truncated 字段，而这里从没读过它 ——
        # 于是「这函数有 1200 条指令，我只给了 200 条」在信封里看不出来。
        if payload.get("truncated") is not None:
            ev.truncated(payload["truncated"])

    # ── 写动词：回读一致是唯一判据 ──────────────────────────────────
    elif mode == "comment":
        if payload.get("error"):
            ev.assert_unknown("注释写入成功", payload["error"])
        else:
            ev.record("写入回读一致", "%r" % (payload.get("read_back"),),
                      "%r" % (payload.get("wrote"),),
                      verdict="pass" if payload.get("ok") else "fail")

    elif mode == "rename":
        if payload.get("error"):
            ev.assert_unknown("改名成功", payload["error"])
        else:
            ev.record("写入回读一致", str(payload.get("after")),
                      str(payload.get("wrote")),
                      verdict="pass" if payload.get("read_back_ok") else "fail")

    elif mode in ("rename-var", "set-type"):
        if payload.get("error"):
            ev.assert_unknown("变量可解析", payload["error"])
        else:
            checks = []
            if payload.get("name_ok") is not None:
                checks.append(payload["name_ok"])
            if payload.get("type_ok") is not None:
                checks.append(payload["type_ok"])
            ev.record("写入回读一致", str(payload.get("name") or "") + "/" +
                      str(payload.get("type") or ""), "全部一致",
                      verdict="pass" if checks and all(checks)
                      else ("fail" if checks else "partial"))

    elif mode == "prototype":
        if payload.get("error"):
            ev.assert_unknown("原型可设置", payload["error"])
        else:
            ev.record("原型已变更", str(payload.get("after"))[:80],
                      "!= %s" % str(payload.get("before"))[:60],
                      verdict="pass" if payload.get("read_back_ok") else "fail")
            ev.assert_count(payload.get("params"), 0, "参数表可读")

    elif mode == "data-edit":
        if payload.get("error"):
            ev.assert_unknown("数据定义成功", payload["error"])
        else:
            ev.record("回读有类型", str(payload.get("type")), "非空",
                      verdict="pass" if payload.get("read_back_ok") else "fail")

    elif mode == "type-edit":
        if payload.get("error"):
            ev.assert_unknown("类型操作成功", payload["error"])
        elif payload.get("types") is not None:
            ev.assert_note("类型条数", payload.get("count"))
        elif payload.get("removed") is not None:
            ev.record("类型已删除", str(payload.get("removed")), "True",
                      verdict="pass" if payload.get("removed") else "fail")
        else:
            ev.record("结构回读一致", str(payload.get("name")), str(payload.get("name")),
                      verdict="pass" if payload.get("read_back_ok") else "fail")
            ev.assert_note("字段数", len(payload.get("components") or []))

    elif mode == "func-edit":
        if payload.get("error"):
            ev.assert_unknown("函数操作成功", payload["error"])
        elif payload.get("removed") is not None:
            ev.record("函数已删除", str(payload.get("removed")), "True",
                      verdict="pass" if payload.get("removed") else "fail")
        else:
            ev.record("函数回读一致", str(payload.get("name")), str(payload.get("name")),
                      verdict="pass" if payload.get("read_back_ok") else "fail")
            ev.assert_count(payload.get("size"), 1, "函数体 >= 1 字节")

    elif mode == "bookmark":
        if payload.get("error") or not payload.get("ok"):
            ev.assert_unknown("书签操作成功",
                              payload.get("error") or "operation failed")
        else:
            ev.assert_note("书签类别", payload.get("category") or "removed")

    elif mode == "batch":
        cands = payload.get("candidates")
        scanned = payload.get("scanned")
        if not payload.get("requested"):
            # 候选数 0 有两种病因，必须分开：
            #   (a) scanned>0 且全被 filter/min_size 过滤 → 过滤条件没命中
            #   (b) scanned==0                            → 二进制里确实没有函数
            # (b) 是失败，(a) 不是。原来一律不动，靠下面的
            # assert_count(0,1) 判 fail → 两种都被读成「反编译失败」。
            why = ("扫描面 %s 个函数，全部被 filter/min_size 过滤掉"
                   % (scanned if scanned is not None else "?"))
            if (scanned or 0) > 0:
                ev.assert_not_applicable("反编译错误率", "候选数 0（%s）" % why)
            else:
                ev.assert_unknown("反编译错误率",
                                  "候选数 0 且扫描面为 0（%s）—— 二进制里没有函数"
                                  % why)
        else:
            ev.assert_count(payload.get("decompiled"), 1, "至少反编译成功 1 个")
        req = payload.get("requested") or 0
        errs = payload.get("errors") or 0
        if req:
            ratio = errs / float(req)
            ev.record("反编译错误率", "%.1f%% (%d/%d)" % (ratio * 100, errs, req),
                      "<=20%", verdict="pass" if ratio <= 0.20 else "fail")
        # 「总字符数 >= 1」只在**真的处理过候选**时才是判据：requested=0 时
        # chars 必然 0，再拿它判 fail 就等于把「没有候选」重复计一次失败
        # （实测 ghidra batch min_size=999999999 修完前一轮后仍 fail，
        # 病因就是这条）。候选数 0 的病因已由上面那条断言表达，这里不重复。
        if payload.get("requested"):
            ev.assert_count(payload.get("chars"), 1, "总字符数 >= 1")
        # candidates = 截断前的真实候选总数, requested = 本次实际处理数。
        # 原来只传 candidates -> caps.returned 缺失 -> truncated 恒 None。
        # 第一个参数改喂 scanned（扫描面）：candidates 在过滤后可能是 0，
        # 那会让 caps.total=0 再次宣布「二进制里没有函数」。scanned 缺省
        # （老版本）时退回 candidates，保持向后可读。
        ev.cap(scanned if scanned is not None else cands,
               payload.get("requested"))

        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
            written = 0
            combined = []
            for fn in payload.get("functions", []):
                if not fn.get("ok"):
                    continue
                safe = re.sub(r"[^A-Za-z0-9_.-]", "_", fn.get("name") or "sub_%x" % (fn.get("ea") or 0))
                with open(os.path.join(out_dir, "%s.c" % safe), "w", encoding="utf-8") as fh:
                    fh.write("// %s @ 0x%x (%s bytes) [ghidra]\n"
                             % (fn.get("name"), fn.get("ea") or 0, fn.get("size")))
                    fh.write(fn["pseudocode"])
                    fh.write("\n")
                written += 1
                combined.append("// ══ %s @ 0x%x ══\n%s\n"
                                % (fn.get("name"), fn.get("ea") or 0, fn["pseudocode"]))
            with open(os.path.join(out_dir, "_all.c"), "w", encoding="utf-8") as fh:
                fh.write("// ghidra-batch: %d functions, %d chars\n\n"
                         % (written, payload.get("chars") or 0))
                fh.write("\n".join(combined))
            ev.assert_count(written, payload.get("decompiled") or 1,
                            "落盘 .c 文件数与反编译成功数一致")

    elif mode == "script":
        if payload.get("fatal"):
            ev.record("用户脚本执行完成", str(payload["fatal"]), "no exception", verdict="fail")
        else:
            ev.assert_note("用户脚本产出键", sorted(payload.keys()))


def selfcheck_pyghidra():
    """
    解释器自检。返回 (ok, pyghidra_or_None, hint_or_None)。

    这是修「解释器错伪装成工具错」的地方:`D:\\python.exe` 跑旧版直接 exit 5,
    用户看不出是环境没配对还是 Ghidra 坏了。
    """
    try:
        import pyghidra
    except ImportError as exc:
        hint = ["当前解释器(%s)没有 pyghidra: %s" % (sys.executable, exc)]
        found = [p for p in KNOWN_PYGHIDRA_PYTHON if os.path.isfile(p)]
        if found:
            hint.append("本机已知装了 pyghidra 的解释器(换这个跑):")
            for p in found:
                hint.append("    %s" % p)
        hint.append("安装: <python> -m pip install pyghidra")
        return False, None, "\n".join(hint)
    ver = None
    try:
        ver = getattr(pyghidra, "__version__", None)
    except Exception:
        pass
    return True, pyghidra, ver


def main(argv=None):
    # pyghidra 只装在 re-venv 里。用别的解释器敲这个脚本时自己换过去 ——
    # 环境错不该变成使用者的知识负担。必须早于 argparse 与任何 Ghidra import。
    reexec_with(KNOWN_PYGHIDRA_PYTHON[0], "pyghidra", "RECLI_REEXEC_GHIDRA")
    ap = UsageParser(
        description="headless Ghidra 驱动(%d 动词 + 脚本逃生舱 + 产物自证)" % len(VERBS))
    ap.add_argument("mode", choices=list(VERBS))
    ap.add_argument("binary")
    ap.add_argument("target", nargs="?", default="",
                    help="函数名或 0x 地址;script 模式是脚本路径")
    ap.add_argument("--out", help="结果输出路径(batch/decompile 是目录/文件)")
    ap.add_argument("--envelope", action="store_true",
                    help="输出证据信封(改证据契约退出码 0/1/2/3)")
    ap.add_argument("--raw", action="store_true", help="只输出 payload(退出码仍由 verdict 决定)")
    ap.add_argument("--keep", action="store_true", help="保留临时项目目录")
    # 这里**没有** --timeout，是有意的：本驱动走 `import pyghidra`（jpype 在
    # 本进程内起 JVM），Python 侧的 timeout 无法打断正在执行的 JVM 方法。
    # 实测 2026-12-08：曾声明 `--timeout 5`，实际墙钟 55.9 s 且 verdict=pass
    # timed_out=False —— 一个「接受了但永不生效」的开关比不提供更坏：
    # 不提供时调用方知道要自己管控，提供了却静默忽略会让人以为有保护。
    # 真正的超时守门人是外层 `cli_backends.cli_call(timeout=)`：它到点
    # kill 整棵进程树（见 run_backend），那才打得断 JVM。
    ap.add_argument("--limit", type=int, default=0, help="funcs/batch 的结果上限")
    ap.add_argument("--filter", default="", help="按函数名正则过滤")
    ap.add_argument("--min-size", type=int, default=0, help="batch 只反编译不小于该字节数的函数")
    ap.add_argument("--text", help="comment/bookmark 要写的文本")
    ap.add_argument("--comment-kind", default="pre",
                    choices=("pre", "eol", "post", "plate", "repeatable"),
                    help="注释种类")
    ap.add_argument("--name", help="rename/type-edit/func-edit 的新名字")
    ap.add_argument("--var", help="rename-var/set-type 的目标变量名")
    ap.add_argument("--var-type", help="rename-var/set-type 的新类型,如 /undefined8")
    ap.add_argument("--sig", help="prototype 的新签名,如 'int f(int a, char *b)'")
    ap.add_argument("--address", help="data-edit/bookmark/func-edit 的地址")
    ap.add_argument("--data-type", help="data-edit/type-edit 的数据类型名")
    ap.add_argument("--fields", help='type-edit 的字段,如 "n1:4,n2:8"')
    ap.add_argument("--length", type=int, default=0, help="mem-read/data-edit/func-edit 的长度")
    ap.add_argument("--action", default="", help="type-edit/func-edit/bookmark 的动作")
    ap.add_argument("--category", default="", help="bookmark 的类别")
    # 2026-12-05: ir / datatypes 的维度选择
    ap.add_argument("--kind", default="",
                    help="ir: all|symbols|pcode|blocks  /  datatypes: struct|union|all")
    ap.add_argument("--script-arg", action="append", default=[], metavar="K=V",
                    help="script 模式传给脚本的参数(可多次)")
    ap.add_argument("--decompiler", choices=("stock", "kuna"), default="stock",
                    help="用哪个反编译核: stock=Ghidra 原生, kuna=反射换成 kuna_ghidra")
    args = ap.parse_args(argv)

    # ── 输入校验 ───────────────────────────────────────────────────────
    if not os.path.isfile(args.binary):
        print("not a file: %s" % args.binary, file=sys.stderr)
        return 3 if not args.envelope else EXIT_USAGE

    if args.mode in NEEDS_TARGET and not args.target:
        print("%s 需要 <name|0xaddr>" % args.mode, file=sys.stderr)
        return 2 if not args.envelope else EXIT_USAGE

    user_script = None
    if args.mode == "script":
        if not args.target:
            print("script 需要 <script.py|script.java> 路径", file=sys.stderr)
            return 2 if not args.envelope else EXIT_USAGE
        if not os.path.isfile(args.target):
            print("not a file: %s" % args.target, file=sys.stderr)
            return 3 if not args.envelope else EXIT_USAGE
        user_script = os.path.abspath(args.target)

    # ── 环境自检(先于一切重活) ───────────────────────────────────────
    gdir = ensure_ghidra_env()
    if not gdir:
        print("找不到 Ghidra 安装;设置 GHIDRA_INSTALL_DIR 或改 GHIDRA_DIR_CANDIDATES",
              file=sys.stderr)
        return 5 if not args.envelope else EXIT_USAGE

    ok, pyghidra, hint = selfcheck_pyghidra()
    if not ok:
        print(hint, file=sys.stderr)
        return 5 if not args.envelope else EXIT_USAGE

    script_args = {}
    for kv in args.script_arg:
        if "=" in kv:
            k, v = kv.split("=", 1)
            script_args[k.strip()] = v
        else:
            script_args[kv.strip()] = True

    backend_args = {"limit": args.limit or 0, "filter": args.filter,
                    "min_size": args.min_size,
                    "text": args.text, "comment_kind": args.comment_kind,
                    "name": args.name, "var": args.var, "var_type": args.var_type,
                    "sig": args.sig, "address": args.address,
                    "data_type": args.data_type, "fields": args.fields,
                    "length": args.length, "action": args.action,
                    "category": args.category,
                    # 2026-12-05: ir / datatypes 的维度选择
                    "kind": args.kind}
    backend_args.update(script_args)

    ev = Evidence(provider="ghidra", provider_version=ghidra_version(),
                  operation=args.mode, subject=args.binary,
                  authority=AUTHORITY_ARTIFACT)

    pyghidra.start()

    # 换核必须在 pyghidra.start() 之后(那之前 Java 类还不可见), 且必须早于
    # 任何 DecompInterface 构造 —— 已打开的进程不会因换核而重启。
    core_kind, core_detail = apply_decompiler_core(args.decompiler)
    if args.decompiler == "kuna" and core_kind != "kuna":
        print("换 kuna 核失败: %s" % core_detail, file=sys.stderr)
        return 5 if not args.envelope else EXIT_USAGE

    proj_dir = tempfile.mkdtemp(prefix="ghidra-batch-")
    payload = None
    try:
        if args.mode == "script":
            payload = run_script(args.binary, user_script, backend_args, proj_dir)
        else:
            payload = open_and_run(args.binary, args.mode, args.target,
                                   backend_args, proj_dir)
    except Exception as exc:
        import traceback
        payload = {"mode": args.mode, "target": args.target or "", "provider": "ghidra",
                   "fatal": "open/analyze failed: %s" % exc,
                   "traceback": traceback.format_exc()[-1500:]}
    finally:
        if not args.keep:
            shutil.rmtree(proj_dir, ignore_errors=True)

    if payload is None:
        payload = {"mode": args.mode, "fatal": "no payload"}
    payload.setdefault("_host", "pyghidra headless")
    # `decompiler` 只回答「这段反编译文本是谁渲染的」。funcs / imports / xrefs
    # / script 根本不产出反编译文本, 报成 "kuna" 就是撒谎 —— 换核确实发生了,
    # 但那个动词的结论与它无关。要看换核有没有生效, 读 `decompiler_core`。
    if args.mode in ("decompile", "batch"):
        payload["decompiler"] = core_kind      # stock | kuna
    else:
        payload["decompiler"] = None           # 本动词没有反编译文本
    payload["decompiler_core"] = core_detail
    if not payload.get("_provider_version"):
        payload["_provider_version"] = ghidra_version()

    if args.mode in ("decompile", "batch"):
        ev.assert_note("反编译核(仅记录)", core_kind)
    else:
        ev.assert_note("反编译核(本动词不产反编译文本,仅记录)", core_kind)
    evaluate(ev, args.mode, payload, out_dir=args.out if args.mode == "batch" else None)

    # ── 输出 ───────────────────────────────────────────────────────────
    if args.mode == "batch" and args.out and not payload.get("fatal"):
        summary = {k: v for k, v in payload.items() if k != "functions"}
        summary["output_dir"] = args.out   # 产物落到哪 —— 消费方不必去猜
        payload["output_dir"] = args.out   # 信封里的 payload 也要有
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "_summary.json"), "w", encoding="utf-8") as fh:
            json.dump(summary, fh, ensure_ascii=False, indent=2)
        print("wrote %s (%s functions, %s chars)"
              % (args.out, payload.get("decompiled"), payload.get("chars")), file=sys.stderr)
        # 文件照写,但 stdout 也要给一份 summary —— 否则 `--out` 之后
        # `json.loads(stdout)` 拿到空串,自动化消费方只能去猜文件路径。
        if not args.envelope:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
    elif args.mode == "decompile" and args.out:
        code = payload.get("pseudocode") or ("/* %s */\n" % payload.get("error", "no output"))
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(code)
        print("wrote %s (%s lines)" % (args.out, payload.get("lines")), file=sys.stderr)
    elif args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        print("wrote %s" % args.out, file=sys.stderr)
    elif not args.envelope:
        print(json.dumps(payload, ensure_ascii=False, indent=2))

    if args.envelope:
        return ev.emit(payload, raw=args.raw)

    # 旧契约
    if payload.get("fatal") or payload.get("error"):
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
