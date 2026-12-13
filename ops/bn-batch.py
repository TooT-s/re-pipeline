#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
headless Binary Ninja 驱动 —— 本栈里**唯一没有 CLI 层**的逆向器,补上。

为什么必须补
------------
2026-11-21 端口实测:24642(bn-mcp)/ 24643(bnbridge)**全 DOWN**。
也就是说 BN 在当前栈里只有 MCP 注册、没有活着的后端 —— 而 BN 恰恰是
**边际成本最低**的那一款:

    bn.load(notepad.exe)           12.58 s  (一次性)
    500 个函数 HLIL 全量反编译      1.99 s  (边际 4 ms/函数)
    1475299 字符伪代码

4 ms/函数意味着"把整个二进制全量反编译"在 BN 上是**秒级**操作,
而 IDA/Ghidra 要走进程批处理。这条能力此前完全没被 CLI 暴露。

三个实测坑(踩过,写进代码)
--------------------------
1. **stdout 会等 stdin**:插件 NativePredicateSolver 打
   `You are using outdated version of this plugin and it must be updated manually
   … Press enter to continue...`
   不关 stdin 就静默挂死 → 本文件所有后端调用都走 recli.run_backend(devnull)。
2. **binaryninja 必须手动加 sys.path**:`D:\\python.exe` 直接 import 会
   ModuleNotFoundError。安装目录见 BN_PYTHON_CANDIDATES。
3. **API 不是想当然**:
     · BinaryView **没有** .callgraph 属性
     · BinaryView **没有** get_analysis_info() 方法 —— 是属性 bv.analysis_info
     · notepad.exe 里**没有** WinMain —— 别硬编名字

用法
----
    D:\\python.exe ops\\bn-batch.py info      <binary>
    ... funcs     <binary> [--limit N] [--filter RX]
    ... decompile <binary> <name|0xaddr>
    ... batch     <binary> [--limit N] [--filter RX] [--min-size N] [--out DIR]
    ... strings   <binary> [--limit N] [--filter RX] [--min-len N]
    ... data      <binary> [--limit N]
    ... types     <binary> [--limit N]
    ... script    <binary> <user.py> [--script-arg k=v ...]

退出码  0 成功 / 2 用法错 / 3 输入不存在 / 4 BN 失败 / 5 找不到 binaryninja
        --envelope 后改用证据契约 0 pass / 1 fail / 2 partial|unknown / 3 用法错
"""

import argparse
import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recli import (  # noqa: E402
    Evidence, require_input, pick_first,
    EXIT_USAGE, AUTHORITY_ARTIFACT,
    UsageParser,
    stage_copy,
)

# binaryninja 包的候选位置(实测两处都有,取第一个能 import 的)
BN_PYTHON_CANDIDATES = [
    r"C:\Users\20484\Documents\Default Project\bn_personal\python",
    r"C:\Users\20484\AppData\Local\Programs\Vector35\BinaryNinja\python",
]

VERBS = ("info", "funcs", "decompile", "batch", "strings", "data", "types",
         "ssa", "mlil", "report", "script",
         # 调用图三件套: 原生 MCP 的 bn_function_callers/callees/xrefs_* 对应面。
         # 这三件是审计的起点 —— 没有它们只能逐个函数读伪代码,读不出传播路径。
         "xrefs", "callers", "callees",
         # ── 写侧（binja 原生 MCP 的 bn_comment/symbol/type/variable/section 面）──
         # 分组理由: 这 34 项在原生 MCP 里是分开的 34 个工具,但底层只有 6 类
         # 原语 —— 注释、符号、类型、变量、段/节、数据变量。按原语实现,
         # 每组用 items 列表承载多条操作,避免再造 34 个近乎重复的 verb。
         "comment", "symbol", "type-edit", "variable", "section", "data-edit",
         # ── 读侧补齐 ──
         "relocs", "segments", "sections", "mem-read", "stack-layout",
         "complexity", "calling-conv", "prototype", "project",
         # ── 2026-12-04 全 API 面清点所得（dump 416+241+193 个方法后取差集）──
         # defuse: MLIL/SSA 定义-使用链, 污点传播的证据
         # refs-from: 反向引用（我引用了谁）, 补 xrefs 只有正向的缺口
         # tags: BN 标注系统（list/at/add）
         # metadata: query/store/remove
         # cfg: BN 自己的 CFG（此前 complexity 是手算节点/边）
         # expr: 地址表达式求值
         "defuse", "refs-from", "tags", "metadata", "cfg", "expr",
         # regval: 常量传播（get_reg_value_at/after + get_stack_contents_at）
         "regval")
# 只有"必须给一个函数/地址才能开工"的 verb 在这里。
# 写侧那 6 个（comment/symbol/type-edit/section/data-edit/calling-conv）的地址
# 在 --filter 的 JSON items 里逐条给，且都支持 op=list（完全不需要 target），
# 所以不能列进来 —— 列进来会让 `bn-batch.py section notepad.exe` 直接被
# CLI 拦下（实测 "section 需要 <name|0xaddr>"）。
NEEDS_TARGET = ("decompile", "ssa", "mlil", "report", "xrefs", "callers", "callees",
                "variable", "mem-read", "stack-layout", "complexity", "prototype",
                "defuse", "cfg", "regval")
NEEDS_SCRIPT = ("script",)


def _silence_native_stdout():
    """
    把进程级 fd 1 临时改道到文件,只为压住原生插件的 banner。

    为什么必须做到 fd 级
    --------------------
    实测(`ops/logs/bn-out.txt` 424 字节 / `ops/logs/bn-err.txt` 0 字节):

        You are using outdated version of this plugin and it must be updated manually
        1. download the latest version from https://github.com/...
        2. close Binary Ninja
        3. replace the outdated plugin with the newly downloaded file in ...
        Press enter to continue... LOAD funcs= 528

    这段是 **C++ 插件(NativePredicateSolver)直接写 fd 1**,不是 Python 的
    `sys.stdout`。所以 `contextlib.redirect_stdout` 之类**根本拦不住**它 ——
    它会把 424 字节垃圾插在 JSON 前面,`json.loads(stdout)` 直接失败。

    做法:把 fd 1 dup 到临时文件(同时保底把 sys.stdout 也指过去),
    用完再 dup2 还原。这样中途任何 C 层写 fd 1 的文字都落进临时文件,
    真正的 payload 由本函数退出后再写。
    """
    saved_fd = os.dup(1)
    tmp = tempfile.NamedTemporaryFile(prefix="bn-noise-", suffix=".log", delete=False)
    os.dup2(tmp.fileno(), 1)
    saved_stdout = sys.stdout
    sys.stdout = tmp
    return saved_fd, saved_stdout, tmp


def _restore_native_stdout(state):
    saved_fd, saved_stdout, tmp = state
    try:
        sys.stdout = saved_stdout
    finally:
        try:
            os.dup2(saved_fd, 1)
        except OSError:
            pass
        try:
            os.close(saved_fd)
        except OSError:
            pass
        try:
            tmp.close()
        except Exception:
            pass


# 探针二进制:只用来验证 license,必须足够小且一定存在
_BN_PROBE_BINARY = r"C:\Windows\System32\notepad.exe"


def _probe_license(bn, binary):
    """
    用一次真实 load 验证 license —— 这是唯一可靠的判据。
    `bn.core_version()` 在无版权安装上**也会成功**,不能用来判断。
    返回 (ok, message)。
    """
    if not os.path.exists(binary):
        return True, None      # 没有探针文件就假定可用,由后续真实 load 暴露问题
    bv = None
    try:
        bv = bn.load(binary, update_analysis=False)
        return True, None
    except Exception as exc:
        return False, "%s: %s" % (type(exc).__name__, exc)
    finally:
        try:
            if bv is not None:
                bv.file.close()
        except Exception:
            pass


def load_bn(verbose=False):
    """
    返回 (binaryninja 模块, 错误信息)。找不到就返回 (None, hint)。

    自检是必要的:`D:\\python.exe` import 不到 binaryninja 时,用户看到的应是
    "把哪条路径加进 sys.path",不是"A module named binaryninja is not installed"。

    **候选顺序 = 优先级,必须逐个试到能真加载为止**
    ---------------------------------------------------
    实测坑:本机装了**两份** BN 6.0.10601 Personal ——
        C:\\Users\\20484\\Documents\\Default Project\\bn_personal\\python        ← 有 license,能 load
        C:\\Users\\20484\\AppData\\Local\\Programs\\Vector35\\BinaryNinja\\python ← 无 license
    两份都能 `import binaryninja`、`core_version()` 都返回 "6.0.10601 Personal",
    只有 `bn.load()` 时才分出胜负(无版权的抛
    `RuntimeError: License is not valid. Please supply a valid license.`)。

    所以这里**不是**"把候选全插进 sys.path 就完事" —— 那样最后一个候选会排
    到 sys.path[0] 抢占,行为取决于列表顺序且报错信息误导。正确做法:逐个候选
    单独试 import + 一次真实 load,第一个成功的即为命中。
    """
    errors = []
    for cand in BN_PYTHON_CANDIDATES:
        if not os.path.isdir(cand):
            errors.append("%s  (不存在)" % cand)
            continue
        # 确保本次尝试只用这一个候选(把其余候选剔除,避免交叉污染)
        saved = list(sys.path)
        for other in BN_PYTHON_CANDIDATES:
            while other in sys.path:
                sys.path.remove(other)
        sys.modules.pop("binaryninja", None)
        sys.path.insert(0, cand)
        try:
            import binaryninja as bn
            ver = None
            try:
                ver = str(bn.core_version())
            except Exception:
                pass
            lic_ok, lic_msg = _probe_license(bn, _BN_PROBE_BINARY)
            if lic_ok:
                if verbose:
                    print("bn-batch: using %s (%s)" % (cand, ver), file=sys.stderr)
                return bn, None
            errors.append("%s  (import 成功,版本 %s,但 load 失败: %s)"
                          % (cand, ver, lic_msg))
        except Exception as exc:
            errors.append("%s  (import 失败: %s)" % (cand, exc))
        finally:
            sys.path[:] = saved

    lines = ["当前解释器(%s)没有可用的 binaryninja。逐个候选实测结果:" % sys.executable]
    for e in errors:
        lines.append("    %s" % e)
    lines.append("→ 全部候选失败。改 BN_PYTHON_CANDIDATES 或设 PYTHONPATH 指向")
    lines.append("  含有 binaryninja/ 子目录且带有效 license 的那一份。")
    return None, "\n".join(lines)


def _limit(args):
    try:
        v = int(args.get("limit") or 0)
        return v or None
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


def _pairs(obj, key="name"):
    """把 BN 里"可能是 dict 也可能是 list"的容器统一成 (name, item) 序列。

    实测坑（BN 6.0.10601）：
      bv.sections  -> dict  {name: Section}
      bv.segments  -> list  [Segment]   ← 不是 dict！写 .items() 直接
                      AttributeError: 'list' object has no attribute 'items'
    两处都按同一种写法处理会踩这个坑，所以统一走这里。
    """
    try:
        if hasattr(obj, "items"):
            return list(obj.items())
    except Exception:
        pass
    out = []
    try:
        for it in obj:
            nm = None
            try:
                nm = getattr(it, key, None)
            except Exception:
                nm = None
            if nm is None:
                try:
                    nm = str(it)
                except Exception:
                    nm = "?"
            out.append((str(nm), it))
    except Exception:
        pass
    return out


def _syms_at(bv, ea):
    """取某地址上的全部符号。

    实测坑:BinaryView **没有** `get_symbols_at`(早期写成那样,
    `symbol define` 一写入就 `AttributeError: 'BinaryView' object has no
    attribute 'get_symbols_at'`)。BN 6.0 只有:
        get_symbol_at(ea)              -> Symbol | None
        get_symbols(start, length)     -> list[Symbol]  (区间)
        get_symbols_of_type(t, s, l)   -> list[Symbol]
        symbols                        -> SymbolMapping
    这里用区间查询取该地址上的全部符号(含 auto + user)。
    """
    out = []
    try:
        one = bv.get_symbol_at(ea)
        if one is not None:
            out.append(one)
    except Exception:
        pass
    try:
        for s in bv.get_symbols(ea, 1):
            if s is not None and s not in out:
                out.append(s)
    except Exception:
        pass
    return out


def _items(args):
    """把 items(列表) / item(单条) / --filter 兜底成操作列表。

    统一入口的理由：这 6 个 verb 每个都支持"一条"和"一批"，
    若各写一遍 JSON 解析，参数形状会漂移。
    """
    raw = args.get("items")
    if raw is None:
        raw = args.get("item")
    if raw is None:
        f = args.get("filter")
        if f and f.strip().startswith("{"):
            raw = f
        elif f:
            return [{"target": f}]
        else:
            return [{"op": "list"}]
    if isinstance(raw, (list, tuple)):
        return [dict(x) if isinstance(x, dict) else {"target": x} for x in raw]
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, str):
        try:
            import json as _json
            v = _json.loads(raw)
            if isinstance(v, list):
                return [dict(x) if isinstance(x, dict) else {"target": x} for x in v]
            if isinstance(v, dict):
                return [v]
        except Exception:
            pass
        return [{"target": raw}]
    return [{"op": "list"}]


def _addr(bv, v):
    """把 "0x1234" / 十进制 / 符号名 / 函数名 解析成地址；失败返回 None。"""
    if v is None:
        return None
    if isinstance(v, int):
        return v
    t = str(v).strip()
    if not t:
        return None
    try:
        return int(t, 16) if t.lower().startswith("0x") else int(t)
    except ValueError:
        pass
    fn = _resolve(bv, t)
    if fn is not None:
        return fn.start
    try:
        syms = bv.get_symbols_by_name(t)
        if syms:
            return syms[0].address
    except Exception:
        pass
    return None


def _as_int(v):
    """纯字面量转 int（0x 十六进制 / 十进制 / int 直通），**不做符号解析**。

    与 _addr(bv, v) 的分工：需要 bv 去查符号时用 _addr；只想要个字面地址时用
    这个 —— 新加的 expr / refs-from / tags 三个动词都只需要字面量，而
    _addr 会先把 "notepad+0x10" 当符号名去查，反而不对。
    """
    if v is None:
        return None
    if isinstance(v, int):
        return v
    t = str(v).strip()
    if not t:
        return None
    try:
        return int(t, 16) if t.lower().startswith("0x") else int(t)
    except ValueError:
        return None


def _resolve(bv, target):
    """名字优先,其次地址（0x 十六进制 / 纯十进制）。

    实测缺口（2026-12-04 回归发现）：原实现只认 `0x` 前缀，`5368713824`
    这种十进制地址会被当成函数名去查，直接 `target not found`。而 BN 自己的
    `funcs` 输出的 `ea` 就是十进制 —— 用户把那个数字原样传回来必然失败。
    """
    t = (target or "").strip()
    if not t:
        return None
    ea = None
    if t.lower().startswith("0x"):
        try:
            ea = int(t, 16)
        except ValueError:
            return None
    else:
        # 纯十进制（可带前导 +）：只在全字符都是数字时才当地址，
        # 否则 "123abc" 这类合法符号名会被误判。
        if t.lstrip("+").isdigit():
            ea = int(t)
    if ea is not None:
        f = bv.get_function_at(ea)
        if f is None:
            funcs = bv.get_functions_containing(ea)
            f = funcs[0] if funcs else None
        return f
    cands = list(bv.get_functions_by_name(t))
    if cands:
        return cands[0]
    for f in bv.functions:
        if f.name == t:
            return f
    return None


def _bb_text(b):
    """BasicBlock 的反汇编文本。

    disassembly_text 是 List[InstructionTextToken]（实测类型），每个 token 有
    .text 与 .type。直接 str() 会得到 `[<InstructionTextToken: ...>, ...]`，
    所以按 token 拼。异常时退回 hex(start)。
    """
    try:
        lines = b.disassembly_text
    except Exception:
        return ""
    if isinstance(lines, str):
        return lines
    parts = []
    try:
        for ln in list(lines)[:400]:
            # 实测(2026-12-04)类型是 List[DisassemblyTextLine], 不是
            # List[InstructionTextToken]。每行的 str() 形如
            # "<DisassemblyTextLine 0x140013154: push    rbp {__saved_rbp}>",
            # 真正可读文本在 .tokens(List[InstructionTextToken].text 拼接)。
            toks = getattr(ln, "tokens", None)
            if toks:
                parts.append("".join(str(getattr(t, "text", "") or "")
                                     for t in toks))
            else:
                parts.append(str(ln))
    except Exception:
        return ""
    return "\n".join(parts).strip()


def _hlil_ok(func):
    """
    取 HLIL 文本,返回 (ok, text_or_error)。

    BN 在 Personal 版对某些函数拿不到 HLIL(要么 IL 层级不足,要么函数太大),
    这里把"没有伪代码"和"报错"分开表达 —— 前者是已知限制,不是崩了。
    """
    try:
        hlil = func.hlil
    except Exception as exc:
        return False, "hlil unavailable: %s" % exc
    if hlil is None:
        return False, "hlil is None (IL level insufficient?)"
    try:
        text = str(hlil)
    except Exception as exc:
        return False, "hlil render failed: %s" % exc
    if not text.strip():
        return False, "hlil rendered empty"
    return True, text


def _container_kind(path):
    """按 magic 判断这是不是一个**可执行映像**，而不是容器/归档。

    为什么需要它（2026-12-13 实测）：把一个 APK（`PK\\x03\\x04`，2.2 MB zip）
    喂给 `cli-bn info`，BN 6.0.10601 的反应是 `view_type="Mapped"`、
    `arch="x86"`，然后报出 488 个「函数」、24575 条「字符串」，信封
    `verdict=pass`（断言只有一句「函数数 >= 1」）。同一份 APK 上
    ghidra 与 idalib 各自走 DEX 加载器，都报 14997 —— 而 androguard
    独立数出「有 code_item 的方法」正是 14997。

    也就是说 BN 不是"解析失败"，是**解析成功但对象错了**：它对 zip 的
    原始字节猜了一个指令集。`view_type="Mapped"` 已经是它自己的诚实
    自述，但 payload 里的 `arch` 与 `function_count` 会把这句话淹掉。

    返回 (kind, detail)：
      "image"   可执行映像（ELF / PE / Mach-O）→ 正常路径
      "archive" zip/apk/jar 等容器 → 调用方必须报 not_applicable
      "other"   其它 → 交给 BN 自己判断，不在这里下结论
    """
    try:
        with open(path, "rb") as fh:
            head = fh.read(8)
    except OSError as exc:
        return "other", "read failed: %s" % exc
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        # 再确认它真的是 zip 而不是恰好以 PK 开头的二进制
        try:
            import zipfile as _zf
            if _zf.is_zipfile(path):
                return "archive", "zip container (magic %s)" % head[:4].hex()
        except Exception:
            pass
        return "other", "PK magic 但不是可读 zip"
    if head[:4] == b"\x7fELF":
        return "image", "ELF"
    if head[:2] == b"MZ":
        return "image", "PE/MZ"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                    b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
                    b"\xca\xfe\xba\xbe"):
        return "image", "Mach-O"
    return "other", "magic %s" % head[:4].hex()


def build_payload(bn, bv, mode, target, args, binary=None):
    payload = {"mode": mode, "target": target or "", "provider": "binaryninja",
               "version": _bn_version(bn), "view": bv.view_type,
               "arch": str(bv.arch), "platform": str(bv.platform)}

    # 容器（zip/apk/jar）在 BN 里会被当成裸字节流猜一个 arch，产出的
    # function_count / string_count 全部是猜出来的。把这件事**显式标注**，
    # 而不是让下游从 view="Mapped" 自己去推断。
    #
    # 路径来源顺序很重要：`target` 是**第二个位置参数**（decompile 的函数名、
    # script 的脚本路径），对 info/funcs 等动词它是空串 —— 2026-12-13 第一次
    # 修这里时就是拿了 `target`，于是 `_container_kind("")` 报
    # `read failed: No such file or directory: ''`，缺陷原地不动。
    # 真路径在 `binary`（args.binary）里。
    kind, detail = "other", "no binary path"
    for cand in (binary, getattr(getattr(bv, "file", None), "filename", None)):
        if cand and os.path.isfile(str(cand)):
            kind, detail = _container_kind(str(cand))
            break
    if kind != "image":
        payload["container"] = {"kind": kind, "detail": detail}
        if kind == "archive" and str(bv.view_type) == "Mapped":
            payload["not_an_image"] = (
                "%s 是被 BN 当作裸字节流映射的（view_type=Mapped），"
                "下面的 arch / function_count / string_count 是对原始字节"
                "猜测的产物，不是可执行映像的结构。用 cli-jeb / cli-jadx / "
                "cli-ghidra / cli-idalib 读容器。" % detail)

    if mode == "info":
        # 坑:BinaryView 没有 get_analysis_info() 方法 —— analysis_info 是属性
        info = {}
        try:
            ai = bv.analysis_info
            info = {k: str(getattr(ai, k, None)) for k in ("state", "analysis_time", "active_info")}
        except Exception as exc:
            info = {"error": "analysis_info unavailable: %s" % exc}
        payload.update({
            "function_count": len(list(bv.functions)),
            "symbol_count": len(list(bv.get_symbols())),
            "data_var_count": len(list(bv.data_vars)),
            "type_count": len(list(bv.types)),
            "string_count": len(list(bv.get_strings())),
            "entry_point": bv.entry_point,
            "analysis": info,
        })
        return payload

    if mode == "funcs":
        rows = []
        rx, lim = _rx(args), _limit(args)
        # ── total / matched / count 三个数必须分开（2026-12-08）────────────
        # 与 ghidra-batch.py 同形缺陷：`total = len(rows)` 取的是 filter **之后**
        # 的行数，于是 filter 不匹配时 total=0。ACE-BASE.sys 实测：
        #     funcs 无 filter            total=3348
        #     funcs filter=ZZZ_NO_SUCH   total=0   verdict=fail
        # 扫描面（scanned）与匹配数（matched）被混成一个数，消费者读到的
        # 「这里没有函数」实际上是「我的 filter 没命中」。
        scanned = 0
        # 先数全、再截断（同 ghidra-batch.py 的理由）：凑够 lim 就 break 会让
        # 驱动不知道总数，而信封仍会声称一个 total —— 那是假信息，不是 unknown。
        #
        # 段归属：2026-12-07 在 ACE-BASE.sys 上发现，PE 可以有非标准命名的
        # 可执行段（.tvm0 = 腾讯虚拟化保护段，2976 KB）。在那样的段上
        # <total> 不具可比性（ghidra 279 / ida 417 / 交集 236，两边都报
        # truncated=false），一个总数字会让消费者以为函数表是完整的。
        #
        # BN 6.0.10601: bv.segments 是 **list** 不是 dict（见 _pairs 的注释），
        # 且 get_segment_at 在本环境返回 None —— 所以一次性用 _pairs 建
        # (start, end, name) 索引再二分，别在函数循环里逐个遍历 bv.segments。
        import bisect as _bisect
        _segs = []
        for nm, sg in _pairs(bv.segments):
            try:
                _segs.append((int(sg.start), int(sg.end), str(nm)))
            except Exception:
                continue
        _segs.sort()
        _starts = [s[0] for s in _segs]

        def _sect_of(ea):
            if not _segs:
                return None
            i = _bisect.bisect_right(_starts, int(ea)) - 1
            if i < 0:
                return None
            lo, hi, nm = _segs[i]
            return nm if lo <= int(ea) < hi else None

        for f in bv.functions:
            scanned += 1                  # 扫描面：filter 之前就数
            if rx and not rx.search(f.name or ""):
                continue
            rows.append({"ea": f.start, "name": f.name,
                         "size": (f.total_bytes if hasattr(f, "total_bytes") else None),
                         "basic_blocks": len(list(f.basic_blocks)),
                         "section": _sect_of(f.start)})
        total = len(rows)                 # filter 之后的匹配数
        by_section = {}
        for r in rows:
            k = str(r.get("section"))
            by_section[k] = by_section.get(k, 0) + 1
        by_section = dict(sorted(by_section.items(), key=lambda x: -x[1]))
        if lim:
            rows = rows[:lim]
        payload["total"] = scanned         # 扫描面（caps.total 也取这个）
        payload["matched"] = total
        payload["filter"] = args.get("filter") or None
        # by_section 按扫描面统计（不是 filter 之后的 rows）—— 否则 filter
        # 不匹配时整张表塌成空/全 0，与「整个程序没有函数」不可区分。
        # BN 的段索引 _sect_of 已在上面建好，重走一遍 bv.functions 很便宜。
        scan_bs = {}
        for f in bv.functions:
            k = str(_sect_of(f.start))
            scan_bs[k] = scan_bs.get(k, 0) + 1
        payload["by_section"] = dict(sorted(scan_bs.items(), key=lambda x: -x[1]))
        payload["by_section_matched"] = by_section
        payload["count"] = len(rows)
        payload["functions"] = rows
        return payload

    if mode == "strings":
        rows = []
        rx, lim = _rx(args), _limit(args)
        minlen = int(args.get("min_len") or 4)
        for s in bv.get_strings():
            try:
                text = s.value if isinstance(s.value, str) else str(s)
            except Exception:
                continue
            if len(text) < minlen:
                continue
            if rx and not rx.search(text):
                continue
            rows.append({"ea": s.start, "len": len(text), "text": text,
                         # 不能写 `x and str(x)`：Python 的 and 返回的是**操作数本身**，
                         # x 为假值（b'' / '' / 0）时原样返回 x，bytes 就进了 payload，
                         # json.dumps 直接 TypeError: Object of type bytes is not
                         # JSON serializable —— 整个 verb 的输出不可解析。
                         # 2026-12-06 实测：limit=5 时恰好没走到那条空 type 的记录，
                         # 改成「先数全再截断」之后才暴露出来。
                         "type": (str(s.type)
                                  if getattr(s, "type", None) is not None else None)})
        # 先数全、再截断（同 funcs）：否则 caps.total 会把返回数当总量。
        total = len(rows)
        if lim:
            rows = rows[:lim]
        payload["count"] = len(rows)
        payload["total"] = total
        payload["min_len"] = minlen
        payload["strings"] = rows
        return payload

    if mode == "data":
        rows = []
        lim = _limit(args)
        for addr, var in bv.data_vars.items():
            rows.append({"ea": addr, "name": var.name, "type": str(var.type),
                         "size": var.type.width if hasattr(var.type, "width") else None})
        total = len(rows)
        if lim:
            rows = rows[:lim]
        payload["count"] = len(rows)
        payload["total"] = total
        payload["data_vars"] = rows
        return payload

    if mode == "types":
        rows = []
        lim = _limit(args)
        for name, t in bv.types.items():
            rows.append({"name": str(name), "type": str(t),
                         "width": t.width if hasattr(t, "width") else None})
        total = len(rows)
        if lim:
            rows = rows[:lim]
        payload["count"] = len(rows)
        payload["total"] = total
        payload["types"] = rows
        return payload

    if mode == "batch":
        rx, lim = _rx(args), _limit(args)
        min_size = int(args.get("min_size") or 0)
        candidates = []
        scanned = 0
        for f in bv.functions:
            scanned += 1                  # 扫描面：filter/min_size 之前
            if rx and not rx.search(f.name or ""):
                continue
            size = f.total_bytes if hasattr(f, "total_bytes") else 0
            if min_size and (size or 0) < min_size:
                continue
            candidates.append((f, size))
        total_candidates = len(candidates)
        if lim:
            candidates = candidates[:lim]

        rows = []
        chars = 0
        errors = 0
        for f, size in candidates:
            ok, text = _hlil_ok(f)
            if ok:
                chars += len(text)
                rows.append({"ea": f.start, "name": f.name, "size": size, "ok": True,
                             "lines": text.count("\n") + 1, "hlil": text})
            else:
                errors += 1
                rows.append({"ea": f.start, "name": f.name, "size": size, "ok": False,
                             "error": text})
        payload.update({"candidates": total_candidates, "requested": len(candidates),
                        # scanned = filter/min_size **之前**的函数总数（同 ghidra）。
                        "scanned": scanned,
                        "decompiled": len(rows) - errors, "errors": errors,
                        "chars": chars, "functions": rows})
        return payload

    # ══════════════════════════════════════════════════════════════════════
    # 写侧六原语 —— 对应 binja 原生 MCP 的 34 个 bn_* 工具
    # ══════════════════════════════════════════════════════════════════════
    # 设计: 每个 verb 收一个 items 列表(或单条), 操作由 op 字段区分。
    # 这样 34 个工具落在 6 个 verb 上, 而不是 34 个近乎重复的子命令。

    if mode == "comment":
        # bn_comment_get / set / delete
        # 实测: bv.get_comment_at(ea) 读; bv.set_comment_at(ea, txt) 写(空串=删)。
        # 走 bv 而非 Function, 因为函数外的地址(数据/跳板)也要能注释。
        items = _items(args)
        rows = []
        for it in items:
            op = (it.get("op") or "get").lower()
            # list 不需要地址：bv.address_comments 是 dict{ea: text}，
            # 直接枚举即可（实测 notepad.exe 上 len=0，合法空集）。
            # 早期版本漏了这个分支，导致 `comment --filter '{"op":"list"}'`
            # 落到 _addr(bv, "") 报 "地址不可解析"。
            if op == "list":
                lim = _limit(args) or 500
                flt = args.get("filter") or ""
                if flt.strip().startswith("{"):
                    flt = ""
                found = []
                try:
                    for a, txt in list(bv.address_comments.items()):
                        if flt and flt not in str(txt):
                            continue
                        found.append({"ea": a, "addr_hex": "0x%x" % a,
                                      "comment": str(txt)})
                        if len(found) >= lim:
                            break
                except Exception as exc:
                    rows.append({"op": "list",
                                 "error": "%s: %s" % (type(exc).__name__, exc)})
                    continue
                rows.append({"op": "list", "comments": found,
                             "count": len(found)})
                continue
            ea = _addr(bv, it.get("ea") or it.get("target") or target)
            rec = {"ea": ea, "op": op, "addr_hex": "0x%x" % ea if ea is not None else None}
            if ea is None:
                rec["error"] = "地址不可解析"
                rows.append(rec)
                continue
            try:
                if op == "get":
                    rec["comment"] = bv.get_comment_at(ea)
                    fn = bv.get_function_at(ea)
                    if fn is not None:
                        rec["function"] = fn.name
                elif op == "set":
                    txt = it.get("text")
                    if txt is None:
                        rec["error"] = "set 需要 text"
                    else:
                        bv.set_comment_at(ea, txt)
                        rec["comment"] = bv.get_comment_at(ea)
                        rec["read_back_ok"] = (bv.get_comment_at(ea) == txt)
                elif op == "delete":
                    bv.set_comment_at(ea, "")
                    rec["comment"] = bv.get_comment_at(ea)
                    rec["read_back_ok"] = not bv.get_comment_at(ea)
                else:
                    rec["error"] = "未知 op: %s" % op
            except Exception as exc:
                rec["error"] = "%s: %s" % (type(exc).__name__, exc)
            rows.append(rec)
        payload["op_count"] = len(rows)
        payload["ops"] = rows
        payload["all_ok"] = all("error" not in r for r in rows)
        return payload

    if mode == "symbol":
        # bn_symbol_define / rename / undefine
        # 实测坑: CoreSymbol.name 是只读 property(AttributeError: no setter),
        # 改名唯一路径是 define_user_symbol(Symbol(type, ea, newname))。
        items = _items(args)
        rows = []
        for it in items:
            op = (it.get("op") or "list").lower()
            rec = {"op": op}
            try:
                if op == "list":
                    lim = _limit(args) or 200
                    flt = args.get("filter") or ""
                    out = []
                    for s in bv.get_symbols():
                        if flt and flt not in str(s.name):
                            continue
                        out.append({"ea": s.address, "name": str(s.name),
                                    "type": str(s.type), "namespace": str(s.namespace)})
                        if len(out) >= lim:
                            break
                    rec["symbols"] = out
                    rec["count"] = len(out)
                    rows.append(rec)
                    continue
                ea = _addr(bv, it.get("ea") or it.get("target") or target)
                rec["ea"] = ea
                rec["addr_hex"] = "0x%x" % ea if ea is not None else None
                if ea is None:
                    rec["error"] = "地址不可解析"
                    rows.append(rec)
                    continue
                if op in ("define", "rename"):
                    name = it.get("name")
                    if not name:
                        rec["error"] = "%s 需要 name" % op
                    else:
                        st = it.get("symbol_type") or "FunctionSymbol"
                        stype = getattr(bn.SymbolType, st, bn.SymbolType.FunctionSymbol)
                        bv.define_user_symbol(bn.Symbol(stype, ea, name))
                        syms = _syms_at(bv, ea)
                        rec["symbols_after"] = [str(s.name) for s in syms]
                        rec["read_back_ok"] = any(str(s.name) == name for s in syms)
                elif op == "undefine":
                    syms = _syms_at(bv, ea)
                    rec["before"] = [str(s.name) for s in syms]
                    for s in syms:
                        try:
                            bv.undefine_user_symbol(s)
                        except Exception:
                            bv.undefine_auto_symbol(s)
                    rec["after"] = [str(s.name) for s in _syms_at(bv, ea)]
                else:
                    rec["error"] = "未知 op: %s" % op
            except Exception as exc:
                rec["error"] = "%s: %s" % (type(exc).__name__, exc)
            rows.append(rec)
        payload["op_count"] = len(rows)
        payload["ops"] = rows
        payload["all_ok"] = all("error" not in r for r in rows)
        return payload

    if mode == "type-edit":
        # bn_type_define / delete / rename / struct_create / struct_modify /
        # union_create / union_modify / enum_create / enum_modify
        # 实测: 解析靠 bv.parse_type_string("struct __s { int a; }") -> (Type, name)
        #       —— 是 tuple; binaryninja.parse_type_string 与 B.Structure 都不存在。
        items = _items(args)
        rows = []
        for it in items:
            op = (it.get("op") or "list").lower()
            rec = {"op": op}
            try:
                if op == "list":
                    lim = _limit(args) or 100
                    flt = args.get("filter") or ""
                    out = []
                    for name, t in bv.types.items():
                        if flt and flt not in str(name):
                            continue
                        out.append({"name": str(name), "width": getattr(t, "width", None),
                                    "kind": type(t).__name__})
                        if len(out) >= lim:
                            break
                    rec["types"] = out
                    rec["count"] = len(out)
                    rows.append(rec)
                    continue
                if op in ("define", "struct_create", "union_create", "enum_create"):
                    decl = it.get("decl") or it.get("type") or it.get("text")
                    if not decl:
                        rec["error"] = "%s 需要 decl(如 'struct __s { int a; }')" % op
                    else:
                        parsed = bv.parse_type_string(decl)
                        t, tname = parsed[0], parsed[1]
                        bv.define_user_type(tname, t)
                        got = bv.get_type_by_name(tname)
                        rec["type_name"] = str(tname)
                        rec["width"] = getattr(t, "width", None)
                        rec["read_back_ok"] = got is not None
                elif op == "delete":
                    name = it.get("name")
                    if not name:
                        rec["error"] = "delete 需要 name"
                    else:
                        bv.undefine_user_type(name)
                        rec["read_back_ok"] = bv.get_type_by_name(name) is None
                elif op in ("struct_modify", "union_modify", "enum_modify", "rename"):
                    # modify 语义 = 用新 decl 重定义同名类型
                    name = it.get("name")
                    decl = it.get("decl") or it.get("type")
                    if not (name and decl):
                        rec["error"] = "%s 需要 name + decl" % op
                    else:
                        t, _ = bv.parse_type_string(decl)
                        bv.define_user_type(name, t)
                        got = bv.get_type_by_name(name)
                        rec["type_name"] = name
                        rec["width"] = getattr(got, "width", None) if got else None
                        rec["read_back_ok"] = got is not None
                else:
                    rec["error"] = "未知 op: %s" % op
            except Exception as exc:
                rec["error"] = "%s: %s" % (type(exc).__name__, exc)
            rows.append(rec)
        payload["op_count"] = len(rows)
        payload["ops"] = rows
        payload["all_ok"] = all("error" not in r for r in rows)
        return payload

    if mode == "variable":
        # bn_variable_rename / bn_variable_set_type
        # 实测坑: `Variable.name = x` 赋值不报错但不写回 MLIL(str(f.mlil) 里查不到);
        # 唯一可靠路径是 Function.create_user_var(var, type, name)。
        items = _items(args)
        rows = []
        for it in items:
            op = (it.get("op") or "list").lower()
            rec = {"op": op}
            try:
                fn = _resolve(bv, it.get("function") or target)
                if fn is None:
                    rec["error"] = "函数不可解析"
                    rows.append(rec)
                    continue
                rec["function"] = fn.name
                if op == "list":
                    vs = []
                    for i, v in enumerate(list(fn.vars)):
                        vs.append({"index": i, "name": str(v.name), "type": str(v.type),
                                   "storage": int(v.storage) if hasattr(v, "storage") else None})
                    rec["variables"] = vs
                    rec["count"] = len(vs)
                    rows.append(rec)
                    continue
                vname = it.get("name") or it.get("var")
                if not vname:
                    rec["error"] = "%s 需要 name(变量名)" % op
                    rows.append(rec)
                    continue
                var = None
                try:
                    var = fn.get_variable_by_name(vname)
                except Exception:
                    var = None
                if var is None:
                    for v in fn.vars:
                        if str(v.name) == str(vname):
                            var = v
                            break
                if var is None:
                    rec["error"] = "变量未找到: %s" % vname
                    rows.append(rec)
                    continue
                rec["old_name"] = str(var.name)
                rec["old_type"] = str(var.type)
                want_name = it.get("new_name") or vname
                want_type = it.get("new_type")
                if want_type:
                    t = bv.parse_type_string(want_type)[0]
                else:
                    t = var.type
                fn.create_user_var(var, t, want_name)
                after = [str(v.name) for v in fn.vars]
                rec["new_name"] = want_name
                rec["new_type"] = str(t)
                rec["vars_after"] = after
                rec["read_back_ok"] = want_name in after
            except Exception as exc:
                rec["error"] = "%s: %s" % (type(exc).__name__, exc)
            rows.append(rec)
        payload["op_count"] = len(rows)
        payload["ops"] = rows
        payload["all_ok"] = all("error" not in r for r in rows)
        return payload

    if mode == "section":
        # bn_section_create / delete / list / modify  +  bn_segment_list
        # 实测: bv.sections 是 dict; add_user_section(name, start, length, ...) 可用;
        #       remove_user_section(name) 可用; bv.segments 是 dict; get_segment_at 可用。
        items = _items(args)
        rows = []
        for it in items:
            op = (it.get("op") or "list").lower()
            rec = {"op": op}
            try:
                if op == "list" and (it.get("kind") or "section") == "section":
                    lim = _limit(args) or 200
                    out = []
                    for name, sec in _pairs(bv.sections):
                        out.append({"name": str(name), "start": sec.start,
                                    "end": sec.end,
                                    "length": getattr(sec, "length", sec.end - sec.start),
                                    "type": str(getattr(sec, "type", "")),
                                    "arch": str(getattr(sec, "arch", ""))})
                        if len(out) >= lim:
                            break
                    rec["sections"] = out
                    rec["count"] = len(out)
                elif op == "segments":
                    lim = _limit(args) or 200
                    out = []
                    for name, seg in _pairs(bv.segments):
                        out.append({"name": str(name), "start": seg.start,
                                    "end": seg.end,
                                    "start_hex": "0x%x" % seg.start,
                                    "size": seg.end - seg.start,
                                    "readable": bool(getattr(seg, "readable", False)),
                                    "writable": bool(getattr(seg, "writable", False)),
                                    "executable": bool(getattr(seg, "executable", False))})
                        if len(out) >= lim:
                            break
                    rec["segments"] = out
                    rec["count"] = len(out)
                elif op == "create":
                    name = it.get("name")
                    start = _addr(bv, it.get("start"))
                    length = it.get("length")
                    if not (name and start is not None and length):
                        rec["error"] = "create 需要 name + start + length"
                    else:
                        bv.add_user_section(name, start, int(length))
                        got = bv.get_section_by_name(name)
                        rec["name"] = name
                        rec["start"] = start
                        rec["length"] = int(length)
                        rec["read_back_ok"] = got is not None
                        rec["section_count_after"] = len(bv.sections)
                elif op == "delete":
                    name = it.get("name")
                    if not name:
                        rec["error"] = "delete 需要 name"
                    else:
                        n0 = len(bv.sections)
                        bv.remove_user_section(name)
                        rec["section_count_before"] = n0
                        rec["section_count_after"] = len(bv.sections)
                        rec["read_back_ok"] = bv.get_section_by_name(name) is None
                elif op in ("modify", "rename"):
                    name = it.get("name")
                    new = it.get("new_name")
                    if not (name and new):
                        rec["error"] = "%s 需要 name + new_name" % op
                    else:
                        src = bv.get_section_by_name(name)
                        if src is None:
                            rec["error"] = "节不存在: %s" % name
                        else:
                            bv.add_user_section(new, src.start, src.end - src.start)
                            bv.remove_user_section(name)
                            rec["read_back_ok"] = bv.get_section_by_name(new) is not None
                else:
                    lim = _limit(args) or 200
                    out = []
                    for name, sec in _pairs(bv.sections):
                        out.append({"name": str(name), "start": sec.start,
                                    "end": sec.end,
                                    "length": getattr(sec, "length", sec.end - sec.start)})
                        if len(out) >= lim:
                            break
                    rec["sections"] = out
                    rec["count"] = len(out)
            except Exception as exc:
                rec["error"] = "%s: %s" % (type(exc).__name__, exc)
            rows.append(rec)
        payload["op_count"] = len(rows)
        payload["ops"] = rows
        payload["all_ok"] = all("error" not in r for r in rows)
        return payload

    if mode == "data-edit":
        # bn_data_variable_define / bn_data_variable_undefine
        # 实测: bv.define_user_data_var(addr, type) / bv.undefine_data_var(addr) /
        #       bv.get_data_var_at(addr) 都可用; type 必须来自 bv.parse_type_string()[0]。
        items = _items(args)
        rows = []
        for it in items:
            op = (it.get("op") or "list").lower()
            rec = {"op": op}
            try:
                if op == "list":
                    lim = _limit(args) or 100
                    flt = args.get("filter") or ""
                    out = []
                    for addr, var in bv.data_vars.items():
                        if flt and flt not in str(var.name):
                            continue
                        out.append({"ea": addr, "name": str(var.name),
                                    "type": str(var.type),
                                    "size": getattr(var.type, "width", None)})
                        if len(out) >= lim:
                            break
                    rec["data_vars"] = out
                    rec["count"] = len(out)
                    rows.append(rec)
                    continue
                ea = _addr(bv, it.get("ea") or it.get("target") or target)
                rec["ea"] = ea
                rec["addr_hex"] = "0x%x" % ea if ea is not None else None
                if ea is None:
                    rec["error"] = "地址不可解析"
                    rows.append(rec)
                    continue
                if op == "define":
                    tdecl = it.get("type") or it.get("decl") or "int32_t"
                    t = bv.parse_type_string(tdecl)[0]
                    name = it.get("name")
                    if name:
                        try:
                            bv.define_user_data_var(ea, t, name)
                        except TypeError:
                            bv.define_user_data_var(ea, t)
                    else:
                        bv.define_user_data_var(ea, t)
                    got = bv.get_data_var_at(ea)
                    rec["type"] = tdecl
                    rec["read_back_ok"] = got is not None
                    rec["read_back_type"] = str(got.type) if got else None
                    rec["read_back_name"] = str(got.name) if got else None
                elif op == "undefine":
                    before = bv.get_data_var_at(ea) is not None
                    bv.undefine_data_var(ea)
                    rec["existed_before"] = before
                    rec["read_back_ok"] = bv.get_data_var_at(ea) is None
                else:
                    rec["error"] = "未知 op: %s" % op
            except Exception as exc:
                rec["error"] = "%s: %s" % (type(exc).__name__, exc)
            rows.append(rec)
        payload["op_count"] = len(rows)
        payload["ops"] = rows
        payload["all_ok"] = all("error" not in r for r in rows)
        return payload

    # ══════════════════════════════════════════════════════════════════════
    # 读侧补齐
    # ══════════════════════════════════════════════════════════════════════

    if mode == "relocs":
        # bn_relocation_list —— 实测 bv.relocation_ranges 的元素是 (start,end) tuple,
        # 不是对象, 没有 .start/.end 属性 —— 写 r.start 直接 AttributeError。
        lim = _limit(args) or 500
        out = []
        # 计数不能停: 原来 count = len(out) 在 break 之后取, 于是
        # `relocs --limit 2` 报 count=2 而真实有几百条 —— 消费者读到
        # "这文件只有 2 个重定位"这句假话, 而且 caps 一路上是 pass。
        total = 0
        try:
            for r in bv.relocation_ranges:
                total += 1
                if len(out) >= lim:
                    continue
                out.append({"start": r[0], "end": r[1],
                            "start_hex": "0x%x" % r[0], "end_hex": "0x%x" % r[1]})
        except Exception as exc:
            payload["error"] = "%s: %s" % (type(exc).__name__, exc)
        payload["count"] = len(out)
        payload["total"] = total
        payload["truncated"] = total > len(out)
        payload["relocations"] = out
        try:
            ea = _addr(bv, target) if target else None
            if ea is not None:
                payload["at"] = "0x%x" % ea
                payload["relocs_at"] = [{"address": x.address, "symbol": str(x.symbol),
                                         "type": str(x.type),
                                         "width": getattr(x, "width", None)}
                                        for x in bv.relocations_at(ea)]
        except Exception:
            pass
        return payload

    if mode == "segments":
        lim = _limit(args) or 500
        out = []
        # 同 relocs: count 必须在截断前数, 否则 --limit 2 会报"只有 2 个段"。
        total = 0
        for name, seg in _pairs(bv.segments):
            total += 1
            if len(out) >= lim:
                continue
            out.append({"name": str(name), "start": seg.start, "end": seg.end,
                        "start_hex": "0x%x" % seg.start, "end_hex": "0x%x" % seg.end,
                        "readable": bool(getattr(seg, "readable", False)),
                        "writable": bool(getattr(seg, "writable", False)),
                        "executable": bool(getattr(seg, "executable", False)),
                        "size": seg.end - seg.start})
        payload["count"] = len(out)
        payload["total"] = total
        payload["truncated"] = total > len(out)
        payload["segments"] = out
        return payload

    if mode == "sections":
        lim = _limit(args) or 500
        out = []
        total = 0
        for name, sec in _pairs(bv.sections):
            total += 1
            if len(out) >= lim:
                continue
            out.append({"name": str(name), "start": sec.start, "end": sec.end,
                        "start_hex": "0x%x" % sec.start,
                        "length": getattr(sec, "length", sec.end - sec.start),
                        "type": str(getattr(sec, "type", "")),
                        "arch": str(getattr(sec, "arch", ""))})
        payload["count"] = len(out)
        payload["total"] = total
        payload["truncated"] = total > len(out)
        payload["sections"] = out
        return payload

    if mode == "mem-read":
        # bn_memory_read —— 实测 bv.read(addr, len) 在无效地址返回 b"" 而不抛异常。
        ea = _addr(bv, target)
        if ea is None:
            payload["error"] = "地址不可解析: %s" % target
            return payload
        n = _limit(args) or 64
        payload["ea"] = ea
        payload["ea_hex"] = "0x%x" % ea
        payload["length"] = n
        try:
            buf = bv.read(ea, n)
            payload["bytes_read"] = len(buf)
            payload["hex"] = "".join("%02x" % b for b in buf)
            payload["ascii"] = "".join(chr(b) if 32 <= b < 127 else "." for b in buf)
            try:
                seg = bv.get_segment_at(ea)
                payload["segment"] = str(seg.name) if seg else None
            except Exception:
                pass
            try:
                sec = bv.get_sections_at(ea)
                payload["sections_at"] = [str(s.name) for s in list(sec)[:5]]
            except Exception:
                pass
            try:
                fn = bv.get_function_at(ea)
                payload["function"] = fn.name if fn else None
            except Exception:
                pass
        except Exception as exc:
            payload["error"] = "%s: %s" % (type(exc).__name__, exc)
        return payload

    if mode == "stack-layout":
        # bn_function_stack_layout
        func = _resolve(bv, target)
        if func is None:
            payload["error"] = "函数不可解析: %s" % target
            return payload
        payload["function"] = func.name
        payload["function_ea"] = func.start
        try:
            raw = func.stack_layout
            # 真实语义（实测 notepad.exe/memset）：`Function.stack_layout`
            # 是 **Variable 列表** —— 即栈上的局部变量，不是
            # offset -> type 的映射。元素 repr 形如
            #   <var void* const __return_addr>
            # 所以既不能 .items()（AttributeError: 'list' object has no
            # attribute 'items'），也不能把元素当 (offset, type) 二元组拆。
            layout = []
            elems = raw if isinstance(raw, (list, tuple)) else (
                list(raw.values()) if isinstance(raw, dict) else [])
            for el in elems:
                row = {"repr": repr(el)[:200], "cls": type(el).__name__}
                for attr in ("name", "type", "storage", "source_type"):
                    try:
                        row[attr] = str(getattr(el, attr))
                    except Exception:
                        pass
                layout.append(row)
            payload["stack_layout"] = layout
            payload["slot_count"] = len(layout)
            payload["stack_layout_kind"] = type(raw).__name__
        except Exception as exc:
            payload["error"] = "stack_layout: %s: %s" % (type(exc).__name__, exc)

        # 栈变量之外，把 MLIL 里真实参与运算的变量也列出来（含参数别名与
        # 寄存器视图），这才是"这个函数的栈/寄存器布局"的可用形态。
        try:
            mv = []
            for v in func.mlil.vars:
                row = {"name": None, "type": None, "storage": None}
                for attr in ("name", "type", "storage"):
                    try:
                        row[attr] = str(getattr(v, attr))
                    except Exception:
                        pass
                mv.append(row)
            payload["mlil_vars"] = mv[:200]
            payload["mlil_var_count"] = len(mv)
        except Exception as exc:
            payload["mlil_vars_error"] = "%s: %s" % (type(exc).__name__, exc)

        try:
            payload["params"] = [{"name": str(p.name), "type": str(p.type)}
                                 for p in func.parameter_vars]
        except Exception:
            pass

        try:
            sa = func.stack_adjustment
            payload["stack_adjustment"] = int(sa)
        except Exception:
            try:
                payload["stack_adjustment"] = str(func.stack_adjustment)
            except Exception:
                pass
        return payload

    if mode == "complexity":
        # bn_function_complexity —— Function 上没有 cyclomatic_complexity 属性,
        # 自算: 边数 - 点 + 2, 用 mlil.basic_blocks。memset 实测 3。
        func = _resolve(bv, target)
        if func is None:
            payload["error"] = "函数不可解析: %s" % target
            return payload
        payload["function"] = func.name
        payload["function_ea"] = func.start
        for level in ("mlil", "llil"):
            try:
                ir = getattr(func, level)
                blocks = list(ir.basic_blocks)
                n_nodes = len(blocks) + 2          # ENTRY + EXIT
                n_edges = 2                        # entry->first, last->exit
                for b in blocks:
                    n_edges += len(b.outgoing_edges)
                payload["%s_nodes" % level] = n_nodes
                payload["%s_edges" % level] = n_edges
                payload["%s_cyclomatic" % level] = n_edges - n_nodes + 2
            except Exception as exc:
                payload["%s_error" % level] = "%s: %s" % (type(exc).__name__, exc)
        try:
            payload["instruction_count"] = sum(1 for _ in func.instructions)
        except Exception:
            pass
        try:
            payload["call_site_count"] = sum(1 for _ in func.call_sites)
        except Exception:
            pass
        return payload

    if mode == "calling-conv":
        # bn_calling_convention_list / set
        # 实测: binaryninja 模块级没有 calling_conventions;
        #       bv.default_calling_convention 与 Function.function_type 也都不存在。
        items = _items(args)
        rows = []
        for it in items:
            op = (it.get("op") or "list").lower()
            rec = {"op": op}
            try:
                if op == "list":
                    cands = []
                    for path in ("calling_conventions", "arch.calling_conventions"):
                        try:
                            obj = bv
                            for part in path.split("."):
                                obj = getattr(obj, part)
                            if hasattr(obj, "items"):
                                cands = [str(k) for k in obj.keys()]
                            elif hasattr(obj, "__iter__"):
                                cands = [str(x) for x in obj]
                            if cands:
                                rec["source"] = path
                                break
                        except Exception:
                            continue
                    if not cands:
                        rec["note"] = "无法枚举 calling convention 表"
                    rec["calling_conventions"] = cands
                    rec["count"] = len(cands)
                elif op == "set":
                    func = _resolve(bv, it.get("function") or target)
                    cc = it.get("calling_convention") or it.get("cc")
                    if func is None or not cc:
                        rec["error"] = "set 需要 function + calling_convention"
                    else:
                        t = func.type
                        newt = (t.with_call_convention(cc)
                                if hasattr(t, "with_call_convention") else None)
                        if newt is None:
                            rec["error"] = "FunctionType 不支持 with_call_convention"
                        else:
                            func.set_user_type(newt)
                            rec["function"] = func.name
                            rec["requested_cc"] = cc
                            rec["read_back_cc"] = str(func.calling_convention)
                            rec["read_back_ok"] = (
                                str(func.calling_convention).lower().startswith(cc.lower()))
                else:
                    rec["error"] = "未知 op: %s" % op
            except Exception as exc:
                rec["error"] = "%s: %s" % (type(exc).__name__, exc)
            rows.append(rec)
        payload["op_count"] = len(rows)
        payload["ops"] = rows
        payload["all_ok"] = all("error" not in r for r in rows)
        return payload

    if mode == "prototype":
        # bn_function_prototype_set
        func = _resolve(bv, target)
        if func is None:
            payload["error"] = "函数不可解析: %s" % target
            return payload
        payload["function"] = func.name
        payload["function_ea"] = func.start
        try:
            payload["current_type"] = str(func.type)
            payload["calling_convention"] = str(func.calling_convention)
            payload["return_type"] = str(func.return_type)
            payload["parameter_count"] = len(func.parameter_vars)
            payload["parameters"] = [{"name": str(p.name), "type": str(p.type)}
                                     for p in func.parameter_vars]
        except Exception as exc:
            payload["read_error"] = "%s: %s" % (type(exc).__name__, exc)
        decl = args.get("filter") or ""
        if decl:
            # --filter "<decl>" 形式: 直接给完整 C 声明
            try:
                t = bv.parse_type_string(decl)[0]
                func.set_user_type(t)
                payload["requested_decl"] = decl
                payload["read_back_type"] = str(func.type)
                payload["read_back_ok"] = str(func.type) == str(t)
            except Exception as exc:
                payload["set_error"] = "%s: %s" % (type(exc).__name__, exc)
        return payload

    if mode == "project":
        # bn_open_item_save / bn_project_file_list / bn_project_file_open
        items = _items(args)
        rows = []
        for it in items:
            op = (it.get("op") or "list").lower()
            rec = {"op": op}
            try:
                if op == "save":
                    bv.save()
                    rec["saved"] = True
                    rec["file"] = str(bv.file.filename) if bv.file else None
                    rec["read_back_ok"] = True
                elif op == "list":
                    # 实测坑:binaryninja.Project **没有** get_loaded_projects /
                    # list_projects / get_all_projects(三个都测过,全 False)。
                    # Project 只有路径入口 create_project(path,name) /
                    # open_project(path) / open()。想"列出项目"只能扫盘上的
                    # .bnpr 目录 —— BN 本身没有项目注册表。
                    out = []
                    roots = []
                    f0 = args.get("filter") or ""
                    if f0 and not f0.strip().startswith("{"):
                        roots.append(f0)
                    for it_path in (it.get("roots") or []):
                        roots.append(str(it_path))
                    if not roots:
                        rec["note"] = ("BN 没有项目注册表; 用 "
                                       "--filter <dir> 指定要扫描的根目录, "
                                       "或 op=open --filter <x.bnpr> 直接开项目")
                    for root in roots:
                        try:
                            for dirpath, dirnames, _files in os.walk(root):
                                for dn in list(dirnames):
                                    if dn.endswith(".bnpr"):
                                        out.append({"name": dn[:-5],
                                                    "path": os.path.join(dirpath, dn)})
                                if len(out) >= 200:
                                    break
                        except Exception as exc:
                            rec.setdefault("walk_errors", []).append(
                                "%s: %s" % (root, type(exc).__name__))
                    rec["projects"] = out
                    rec["count"] = len(out)
                elif op == "open":
                    path = it.get("path") or args.get("filter")
                    if not path:
                        rec["error"] = "open 需要 path"
                    else:
                        try:
                            proj = bn.Project(path)
                            proj.open()
                            rec["project"] = str(proj.name)
                            rec["file_count"] = len(list(proj.files))
                            rec["opened"] = True
                        except Exception as exc:
                            rec["error"] = "%s: %s" % (type(exc).__name__, exc)
                else:
                    rec["error"] = "未知 op: %s" % op
            except Exception as exc:
                rec["error"] = "%s: %s" % (type(exc).__name__, exc)
            rows.append(rec)
        payload["op_count"] = len(rows)
        payload["ops"] = rows
        payload["all_ok"] = all("error" not in r for r in rows)
        return payload

    # ══ 6 个新读者（2026-12-04 全 API 面清点所得，均在 func=_resolve 之前）══
    # 依据：dump 了 BinaryView(416)/Function(241)/MLIL(193) 的完整方法表，
    # 减去已封装的 29 verb 用到的 API，剩下的高价值缺口就是这 6 组。
    if mode == "defuse":
        # MLIL/SSA 的定义-使用链 —— 审计污点传播的直接证据。
        # 真实签名（实测 inspect.signature）：
        #   get_var_definitions(var: CoreVariable) -> List[MLILInstruction]
        #   get_var_uses(var: CoreVariable) -> List[MLILInstruction]
        #   get_ssa_var_definition(ssa_var) -> Optional[MLILInstruction]
        #   get_ssa_var_uses(ssa_var) -> List[MLILInstruction]
        func = _resolve(bv, target)
        if func is None:
            payload["error"] = "target not found"
            return payload
        var_name = str(args.get("var") or "").strip()
        ssa_on = bool(args.get("ssa"))
        il_level = str(args.get("il") or "mlil").lower()
        try:
            il = func.mlil if il_level == "mlil" else func.hlil
        except Exception as exc:
            payload["error"] = "%s unavailable: %s" % (il_level, exc)
            return payload
        if il is None:
            payload["error"] = "%s is None" % il_level
            return payload
        if ssa_on:
            try:
                il = il.ssa_form
            except Exception as exc:
                payload["error"] = "ssa_form unavailable: %s" % exc
                return payload
        payload["il_level"] = il_level
        payload["ssa"] = ssa_on

        def _pick_vars(ilobj):
            """按名字挑变量；没给名字就返回全部（仅 list 模式）。"""
            try:
                allv = list(ilobj.vars)
            except Exception:
                return []
            if not var_name:
                return allv
            hits = []
            for v in allv:
                try:
                    if str(v.name) == var_name or str(v) == var_name:
                        hits.append(v)
                except Exception:
                    pass
            return hits

        if ssa_on:
            try:
                svs = list(il.vars)
            except Exception:
                svs = []
            if var_name:
                svs = [v for v in svs
                       if str(getattr(v, "name", "")) == var_name]
            if not var_name and not args.get("all"):
                if not svs:
                    payload["error"] = "no SSA vars"
                    return payload
                svs = svs[:1]
            rows = []
            for sv in svs[:200]:
                rec = {"var": str(sv)}
                try:
                    d = il.get_ssa_var_definition(sv)
                    rec["def"] = (hex(d.address) if d is not None else None)
                    rec["def_text"] = (str(d) if d is not None else None)
                except Exception as exc:
                    rec["def_error"] = "%s: %s" % (type(exc).__name__, exc)
                try:
                    us = list(il.get_ssa_var_uses(sv))
                    rec["use_count"] = len(us)
                    rec["uses"] = [{"ea": hex(u.address), "text": str(u)}
                                   for u in us[:20]]
                except Exception as exc:
                    rec["uses_error"] = "%s: %s" % (type(exc).__name__, exc)
                rows.append(rec)
            payload["ssa_vars"] = rows
            payload["var_count"] = len(rows)
        else:
            vs = _pick_vars(il)
            if not var_name and not args.get("all"):
                if not vs:
                    payload["error"] = "no vars"
                    return payload
                vs = vs[:1]
            rows = []
            for v in vs[:200]:
                rec = {"var": str(v)}
                try:
                    ds = list(il.get_var_definitions(v))
                    rec["def_count"] = len(ds)
                    rec["defs"] = [{"ea": hex(d.address), "text": str(d)}
                                   for d in ds[:20]]
                except Exception as exc:
                    rec["def_error"] = "%s: %s" % (type(exc).__name__, exc)
                try:
                    us = list(il.get_var_uses(v))
                    rec["use_count"] = len(us)
                    rec["uses"] = [{"ea": hex(u.address), "text": str(u)}
                                   for u in us[:20]]
                except Exception as exc:
                    rec["uses_error"] = "%s: %s" % (type(exc).__name__, exc)
                rows.append(rec)
            payload["vars"] = rows
            payload["var_count"] = len(rows)
        payload["ok"] = True
        return payload

    if mode == "regval":
        # 常量传播：某指令点上寄存器/栈槽的真实值。
        # 实测签名：
        #   get_reg_value_at(addr, reg:RegisterType, arch=None) -> RegisterValue
        #   get_reg_value_after(addr, reg) -> RegisterValue
        #   get_stack_contents_at(addr, offset:int, size:int, arch=None)
        #   get_parameter_at(addr, func_type, i, arch=None)
        # 返回 RegisterValue，str() 是语义标签而非裸数字：
        #   "<stack frame offset -0xd8>" / "<return address>" / "<undetermined>"
        #   / "<entry rax>"
        # 属性：type(RegisterValueType 枚举值) / value(int) / offset / size /
        #      confidence(0-255)
        # 坑：MLIL 指令**没有** regs_read / regs_written（那是 LLIL 的），
        # 所以寄存器名必须由调用方给，或从 LLIL 侧取。
        func = _resolve(bv, target)
        if func is None:
            payload["error"] = "target not found"
            return payload
        ea = _as_int(args.get("address"))
        if ea is None:
            ea = func.start
        payload["ea"] = hex(ea)
        reg = str(args.get("var") or "").strip()

        def _rv(v):
            """RegisterValue -> 可序列化记录。"""
            rec = {"repr": str(v)}
            for a in ("type", "value", "offset", "size", "confidence"):
                try:
                    rec[a] = str(getattr(v, a))
                except Exception:
                    pass
            # type 是 RegisterValueType 枚举值，转成人能读的名字
            try:
                import binaryninja as _bn2
                for nm in dir(_bn2.enums.RegisterValueType):
                    if nm.startswith("_"):
                        continue
                    if getattr(_bn2.enums.RegisterValueType, nm) == v.type:
                        rec["type_name"] = nm
                        break
            except Exception:
                pass
            return rec

        if reg:
            after = bool(args.get("all"))
            try:
                fn = (func.get_reg_value_after if after
                      else func.get_reg_value_at)
                payload["register"] = reg
                payload["when"] = "after" if after else "at"
                payload["value"] = _rv(fn(ea, reg))
                payload["ok"] = True
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
        else:
            # 没给 --var: 报一份各通用寄存器的快照（取 regs 列表）
            rows = []
            for rn in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
                       "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
                       "r14", "r15"):
                try:
                    rows.append({"reg": rn,
                                 "value": _rv(func.get_reg_value_at(ea, rn))})
                except Exception as exc:
                    rows.append({"reg": rn,
                                 "error": "%s" % (type(exc).__name__)})
            payload["registers"] = rows
            payload["register_count"] = len(rows)
            # 栈槽抽样：让调用方知道这个 API 真的是常量传播而不是抄帧布局
            slots = []
            for off in (0, 8, 0x10, 0x18, -8, -0x10):
                try:
                    slots.append({"offset": off,
                                  "value": _rv(
                                      func.get_stack_contents_at(ea, off, 8))})
                except Exception as exc:
                    slots.append({"offset": off,
                                  "error": "%s" % (type(exc).__name__)})
            payload["stack_slots"] = slots
            payload["ok"] = True
        return payload

    if mode == "refs-from":
        # 反向引用：我引用了谁。已有 xrefs 只给"谁引用我"。
        # get_code_refs_from(addr, func=None, arch=None, length=None) -> List[int]
        # get_data_refs_from(addr, length=None) -> Generator[int]
        ea = _as_int(args.get("address") or target)
        if ea is None:
            func = _resolve(bv, target)
            if func is None:
                payload["error"] = "需要有效地址或函数"
                return payload
            ea = func.start
        payload["ea"] = hex(ea)
        try:
            cr = list(bv.get_code_refs_from(ea))
            payload["code_ref_count"] = len(cr)
            payload["code_refs"] = []
            for a in cr[:200]:
                f = bv.get_function_at(a)
                rec = {"ea": hex(a), "func": (f.name if f else None)}
                # 实测(2026-12-04): get_code_refs_from 的语义是"从 addr 出发
                # 引用到了谁", 返回的是**被引用的目标地址**。对 __tailcall
                # thunk(如 notepad 的 memset)来说目标是 IAT/跳转槽, 位于数据区,
                # 对它调 get_disassembly 会把数据当指令, 得到 `test al, 0x9d`
                # 这种纯噪音。所以只在目标确实落在某个函数体内时才给反汇编,
                # 否则给该地址的 bytes + 符号, 并显式标 kind。
                if f is not None:
                    rec["kind"] = "code"
                    rec["disasm"] = bv.get_disassembly(a)
                else:
                    rec["kind"] = "data"
                    try:
                        rec["bytes"] = bv.read(a, 8).hex()
                    except Exception:
                        rec["bytes"] = None
                    try:
                        syms = _syms_at(bv, a)
                        rec["symbol"] = syms[0]["name"] if syms else None
                    except Exception:
                        rec["symbol"] = None
                payload["code_refs"].append(rec)
        except Exception as exc:
            payload["code_refs_error"] = "%s: %s" % (type(exc).__name__, exc)
        try:
            dr = list(bv.get_data_refs_from(ea))
            payload["data_ref_count"] = len(dr)
            payload["data_refs"] = []
            for a in dr[:200]:
                rec = {"ea": hex(a)}
                try:
                    sym = _syms_at(bv, a)
                    rec["symbol"] = sym[0]["name"] if sym else None
                except Exception:
                    pass
                try:
                    sv = bv.get_string_at(a)
                    if sv is not None:
                        rec["string"] = str(sv)
                except Exception:
                    pass
                payload["data_refs"].append(rec)
        except Exception as exc:
            payload["data_refs_error"] = "%s: %s" % (type(exc).__name__, exc)
        payload["ok"] = True
        return payload

    if mode == "tags":
        # BN 的标注系统。get_tags(auto=None) -> List[(addr, Tag)]
        # add_tag(addr, tag_type_name, data, user=True)
        # ── 实测真语义（2026-12-04，notepad.exe 逐条验证）──────────────────
        # 1) tag_type_name **必须是已注册类型**（bv.tag_types，notepad 有 21 个：
        #    Bookmark/Bugs/Crashes/WARP/Unimplemented Instruction (MLIL)...）。
        #    传 "Note"/"User"/"user" 时 add_tag **不抛异常但什么也不写** ——
        #    这正是旧实现 read_back_ok=False 的原因。
        # 2) 有两套独立命名空间：BinaryView 的 data tag（bv.get_tags() 返回
        #    List[(addr, Tag)]）与 Function 的 function tag（f.tags）。
        #    往 bv 加的数据标签在 f.tags 里看不到，反之亦然。
        # 3) tags_for_data / tags_for_address / tags_all_scopes / tags /
        #    tags_by_type 是**属性(list)**而不是方法 —— 调用会得到
        #    `TypeError: 'list' object is not callable`。
        # 4) Tag 对象：.type 是 TagType（str() 得 "<tag type Bookmarks: 🔖>"）、
        #    .data 是字符串、.auto 是布尔。
        op = str(args.get("action") or "list").lower()
        rows = []
        try:
            avail = sorted(str(t) for t in bv.tag_types) if bv.tag_types else []
        except Exception:
            avail = []
        payload["tag_types_available"] = avail
        payload["tag_types_count"] = len(avail)

        if op == "list":
            try:
                for addr, t in list(bv.get_tags())[:500]:
                    rows.append({"ea": hex(addr), "type": str(t.type),
                                 "data": str(t.data), "auto": bool(t.auto)})
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
                return payload
            payload["tag_count"] = len(rows)
            payload["tags"] = rows
            payload["tag_types"] = sorted(set(r["type"] for r in rows))
            if avail:
                payload["note"] = ("add 的 --text 必须是 tag_types_available "
                                   "里的名字，否则 BN 静默忽略")
        elif op == "at":
            ea = _as_int(args.get("address") or target)
            if ea is None:
                payload["error"] = "tags at 需要地址"
                return payload
            for t in list(bv.get_tags_at(ea))[:100]:
                rows.append({"ea": hex(ea), "type": str(t.type),
                             "data": str(t.data), "auto": bool(t.auto)})
            payload["tags"] = rows
            payload["tag_count"] = len(rows)
        elif op == "add":
            ea = _as_int(args.get("address") or target)
            # --text 指定类型名（位置参数 target 常被地址占用），--name 是数据
            tt = str(args.get("text") or "").strip()
            if not tt:
                # 没指定就用第一个已注册类型，并把选择理由写出来
                tt = avail[0] if avail else "Bookmark"
                payload["type_chosen"] = "default-first-available"
            if avail and tt not in avail:
                payload["error"] = ("类型 %r 未注册；可用: %s"
                                    % (tt, ", ".join(avail[:8])))
                payload["added"] = False
                return payload
            data = str(args.get("name") or "bncli")
            if ea is None:
                payload["error"] = "tags add 需要地址"
                return payload
            try:
                bv.add_tag(ea, tt, data, True)
                back = list(bv.get_tags_at(ea))
                payload["added"] = True
                payload["tag_type"] = tt
                # 回读判据：同地址同类型同 data 的标签出现在 get_tags_at 里
                payload["read_back_ok"] = any(
                    str(t.data) == data and tt in str(t.type) for t in back)
                payload["tag_count"] = len(back)
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
                payload["added"] = False
        elif op == "func-list":
            # Function 命名空间（与 data tag 互不相见）
            func = _resolve(bv, target)
            if func is None:
                payload["error"] = "target not found"
                return payload
            try:
                for t in list(func.tags)[:200]:
                    rows.append({"type": str(t.type), "data": str(t.data),
                                 "auto": bool(t.auto)})
                payload["func_tags"] = rows
                payload["tag_count"] = len(rows)
                payload["namespace"] = "function"
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
                return payload
        elif op == "func-add":
            func = _resolve(bv, target)
            if func is None:
                payload["error"] = "target not found"
                return payload
            tt = str(args.get("text") or "").strip()
            if not tt:
                tt = avail[0] if avail else "Bookmark"
                payload["type_chosen"] = "default-first-available"
            data = str(args.get("name") or "bncli")
            try:
                func.add_tag(tt, data, True)
                back = list(func.tags)
                payload["added"] = True
                payload["tag_type"] = tt
                payload["read_back_ok"] = any(str(t.data) == data
                                              for t in back)
                payload["tag_count"] = len(back)
                payload["namespace"] = "function"
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
                payload["added"] = False
        else:
            payload["error"] = "未知 action: %s" % op
            return payload
        payload["ok"] = True
        return payload

    if mode == "metadata":
        # query_metadata(key)/store_metadata(key, val)/remove_metadata(key)
        op = str(args.get("action") or "query").lower()
        key = str(args.get("name") or "__bncli__")
        try:
            if op == "query":
                # 实测: query_metadata 对不存在的 key 抛 KeyError（不是返回 None）。
                # 这是"不存在"的正常答复，不是失败 —— 归到 exists=False。
                try:
                    payload["value"] = str(bv.query_metadata(key))
                    payload["exists"] = True
                except KeyError:
                    payload["value"] = None
                    payload["exists"] = False
            elif op == "store":
                val = str(args.get("text") or "1")
                bv.store_metadata(key, val)
                payload["stored"] = True
                payload["value"] = str(bv.query_metadata(key))
                payload["read_back_ok"] = payload["value"] == val
            elif op == "remove":
                bv.remove_metadata(key)
                payload["removed"] = True
                try:
                    payload["value"] = str(bv.query_metadata(key))
                    payload["still_present"] = True
                except Exception:
                    payload["still_present"] = False
            else:
                payload["error"] = "未知 action: %s" % op
                return payload
        except Exception as exc:
            payload["error"] = "%s: %s" % (type(exc).__name__, exc)
            if op == "query":
                payload["exists"] = False
            return payload
        payload["ok"] = True
        return payload

    if mode == "cfg":
        # 真实 CFG（此前 complexity 是手工数字节点/边，这里是 BN 自己的图）
        # create_graph(graph_type=FunctionGraphType.NormalFunctionGraph,
        #              settings=None) -> CoreFlowGraph
        func = _resolve(bv, target)
        if func is None:
            payload["error"] = "target not found"
            return payload
        gtype = str(args.get("il") or "normal").lower()
        payload["graph_type"] = gtype
        try:
            # 实测坑（2026-12-04）：Function.create_graph() 返回 CoreFlowGraph，
            # 但它的 .nodes 在 Python 侧**恒为空** —— 取 notepad 最大函数
            # ?NPInit@@（1620 个 basic block）实测 normal 与 mlil 两种图都是
            # nodes=0 / edges=0，且不抛异常。所以这条路走不通。
            # 基本块图是真的：func.basic_blocks 有实体，边在
            # BasicBlock.outgoing_edges / incoming_edges 上。
            bbs = list(func.basic_blocks)
            rows = []
            edges_out = 0
            edges_in = 0
            for b in bbs:
                try:
                    outs = list(b.outgoing_edges)
                except Exception:
                    outs = []
                try:
                    ins = list(b.incoming_edges)
                except Exception:
                    ins = []
                edges_out += len(outs)
                edges_in += len(ins)
                if len(rows) < 300:
                    rows.append({
                        "start": hex(b.start),
                        "end": hex(b.end),
                        "ins": len(ins),
                        "outs": len(outs),
                        "succ": [hex(e.target.start) for e in outs][:8],
                        "pred": [hex(e.source.start) for e in ins][:8],
                        # 实测(2026-12-04): BasicBlock.disassembly_text 是
                        # List[InstructionTextToken], 不是 str —— 旧的
                        # isinstance(...,str) 判断恒假, text 字段永远为空。
                        # 每个 token 有 .text, 拼起来才是可读反汇编。
                        "text": _bb_text(b)[:300],
                    })
            payload["node_count"] = len(bbs)
            payload["edge_count"] = edges_out
            payload["edge_in_count"] = edges_in
            # 回边 = 目标地址 <= 源地址的后继
            back = 0
            for b in bbs:
                try:
                    for e in b.outgoing_edges:
                        if e.target.start <= b.start:
                            back += 1
                except Exception:
                    pass
            payload["back_edges"] = back
            payload["nodes"] = rows
            payload["ok"] = True
        except Exception as exc:
            payload["error"] = "%s: %s" % (type(exc).__name__, exc)
        return payload

    if mode == "expr":
        # 地址表达式求值：parse_expression(expression: str, here: int = 0) -> int
        # 位置参数 target 就是表达式本身（bn-batch 只有 binary/target 两个位置参数，
        # 没有单独的 expression 位），--text 可覆盖。
        expr = str(args.get("text") or target or "")
        if not expr:
            payload["error"] = "expr 需要表达式"
            return payload
        here = _as_int(args.get("address")) or 0
        try:
            val = bv.parse_expression(expr, here)
            payload["expression"] = expr
            payload["value"] = val
            payload["hex"] = hex(val)
            # 变量名求值失败会抛异常，成功就顺带报告该地址的符号
            try:
                s2 = _syms_at(bv, val)
                payload["symbol"] = s2[0]["name"] if s2 else None
            except Exception:
                pass
            payload["ok"] = True
        except Exception as exc:
            payload["error"] = "%s: %s" % (type(exc).__name__, exc)
        return payload

    func = _resolve(bv, target)
    payload["ea"] = func.start if func else None
    payload["name"] = func.name if func else None

    if func is None:
        payload["error"] = "target not found"
        return payload

    # ── 下面三个是 GUI / BN-MCP 都拿不到的面 ──────────────────────────────
    # 依据:BN 的 MCP 只有 binaryninja/bnbridge 两个桥,共 19 个工具,全是
    # 函数/反编译/交叉引用;实测 bn_mcp_proxy 的 15 工具里没有 SSA、没有
    # MLIL、没有结构化报告。而 headless 下 mlil.ssa_form / hlil.ssa_form
    # 都是 true(实测),def-use 链可直接算 —— 这是审计污点传播的证据级材料。
    if mode == "ssa":
        il_level = str(args.get("il") or "mlil").lower()
        try:
            il = func.mlil if il_level == "mlil" else func.hlil
        except Exception as exc:
            payload["error"] = "%s unavailable: %s" % (il_level, exc)
            return payload
        if il is None:
            payload["error"] = "%s is None" % il_level
            return payload
        try:
            ssa = il.ssa_form
        except Exception as exc:
            payload["error"] = "ssa_form failed: %s" % exc
            return payload
        if ssa is None:
            payload["error"] = "ssa_form is None"
            return payload
        lim = _limit(args)
        rows = []
        for var in ssa.vars:
            defs = []
            uses = []
            # 坑(实测):get_ssa_var_definition() 返回**单个指令对象**,
            # 不是列表 —— 直接 for 会 TypeError: 'MediumLevelILSetVarSsa'
            # object is not iterable。而 get_ssa_var_uses() 返回**可迭代**。
            # 两个 API 形状不对称,这里分别处理。
            try:
                d = ssa.get_ssa_var_definition(var)
                if d is not None:
                    defs.append({"instr": d.instr_index if hasattr(d, "instr_index") else None,
                                 "addr": d.address if hasattr(d, "address") else None,
                                 "op": str(getattr(d, "operation", ""))})
            except Exception as exc:
                payload.setdefault("def_errors", []).append(repr(exc)[:100])
            try:
                for u in ssa.get_ssa_var_uses(var):
                    uses.append({"instr": u.instr_index if hasattr(u, "instr_index") else None,
                                 "addr": u.address if hasattr(u, "address") else None})
            except Exception as exc:
                payload.setdefault("use_errors", []).append(repr(exc)[:100])
            rows.append({"var": getattr(var, "name", str(var)),
                         "var_index": getattr(var, "index", None),
                         "type": str(getattr(var, "var_type", "") or ""),
                         "def_count": len(defs), "use_count": len(uses),
                         "defs": defs, "uses": uses})
            if lim and len(rows) >= lim:
                break
        payload["il"] = il_level
        payload["var_count"] = len(list(ssa.vars))
        payload["vars"] = rows
        try:
            payload["ssa_text"] = str(ssa)[:20000]
        except Exception:
            pass
        return payload

    if mode == "mlil":
        try:
            mlil = func.mlil
        except Exception as exc:
            payload["error"] = "mlil unavailable: %s" % exc
            return payload
        if mlil is None:
            payload["error"] = "mlil is None"
            return payload
        # 不限量 = 全量, 不加默认上限 —— 这一条是 mlil 原有的行为, 改 caps
        # 真值不该顺手把「不限量」变成「默认 100」(M1/M7 就是为抓这个回归写的)。
        lim = _limit(args)
        rows = []
        block_total = 0
        insn_total = 0
        for bb in mlil.basic_blocks:
            # 计数不能停。2026-12-06 实测 sub_41b2f4 真有 358 个基本块,
            # 而 --limit 1 时 payload.block_count 与 caps.total 都变成 1,
            # 信封还是 pass —— 消费者读到"这个函数只有 1 个基本块"。
            # 这句假话比 unknown 更坏: unknown 会让人去查, 假话不会。
            block_total += 1
            blk_insns = 0
            insns = []
            for i in bb:
                blk_insns += 1
                insn_total += 1
                if lim and (len(rows) >= lim or len(insns) >= lim):
                    continue
                txt = ""
                try:
                    txt = str(i)
                except Exception:
                    txt = "<unprintable>"
                insns.append({"addr": i.address, "op": str(getattr(i, "operation", "")),
                              "text": txt})
            if lim and len(rows) >= lim:
                continue
            rows.append({"start": bb.start, "end": bb.end,
                         "insn_count": blk_insns, "returned_insns": len(insns),
                         "insns": insns})
        payload["blocks"] = rows
        # block_count / insn_count 是真值; returned* 是本次收集到的。
        payload["block_count"] = block_total
        payload["returned"] = len(rows)
        payload["insn_count"] = insn_total
        payload["insn_returned"] = sum(len(b.get("insns") or []) for b in rows)
        payload["truncated"] = block_total > len(rows)
        return payload

    if mode in ("xrefs", "callers", "callees"):
        # BN 的引用图 API 不在 Function 上,而在 BinaryView 上(实测):
        #   Function 无 get_xrefs_from —— 那是 BinaryView 的方法
        #   bv.get_code_refs(ea)      -> ReferenceSource 对象列表
        #   bv.get_code_refs_from(ea) -> 纯整数地址列表(不对称!)
        # ReferenceSource 的属性是 .function(不是 .func)、.address、
        # .hlil/.mlil/.llil、.hlils/.mlils/.llils(多架构)。
        # 名字取得对不上不会报错,只会静默返回 None —— 所以下面用
        # getattr(x, "function", None) 而不是 x.func。
        lim = _limit(args)

        def _fn_row(c):
            return {"ea": c.start, "name": c.name,
                    "size": (c.total_bytes if hasattr(c, "total_bytes") else None)}

        if mode == "callers":
            all_rows = [_fn_row(c) for c in func.callers]
            rows = all_rows[:lim] if lim else all_rows
            payload["target_ea"] = func.start
            payload["target_name"] = func.name
            # 全量数与被截断的数必须分开记 —— 否则 caps 会把 min(limit, real)
            # 当成「上游一共就这么多」。实测 __cxa_get_globals_fast 真实 7 个
            # 调用者, --limit 2 时 caps.total 曾报 2（一句确定的假话）。
            payload["caller_total"] = len(all_rows)
            payload["count"] = len(rows)
            payload["callers"] = rows
            return payload

        if mode == "callees":
            all_rows = [_fn_row(c) for c in func.callees]
            rows = all_rows[:lim] if lim else all_rows
            payload["target_ea"] = func.start
            payload["target_name"] = func.name
            payload["callee_total"] = len(all_rows)
            payload["count"] = len(rows)
            payload["callees"] = rows
            return payload

        # xrefs: 进出两个方向都给,因为"谁引用了这个字符串"和
        # "这个函数引用了什么"是两类不同的问题,合并会丢信号。
        def _ref_row(r):
            fn = getattr(r, "function", None)
            row = {"address": getattr(r, "address", None),
                   "arch": str(getattr(r, "arch", "") or ""),
                   "function": (fn.name if fn is not None else None),
                   "function_ea": (fn.start if fn is not None else None)}
            # 三段 IL 都试着给:HLIL 最接近源码,LLIL 最能定位真实指令。
            for lvl in ("hlil", "mlil", "llil"):
                try:
                    txt = getattr(r, lvl, None)
                    if txt is not None and str(txt).strip():
                        row[lvl] = str(txt)
                except Exception:
                    pass
            return row

        limit_msg = None
        to_rows = []
        to_total = 0
        try:
            raw_to = list(bv.get_code_refs(func.start))
            to_total = len(raw_to)
            if lim:
                raw_to = raw_to[:lim]
            to_rows = [_ref_row(r) for r in raw_to]
        except Exception as exc:
            limit_msg = payload.setdefault("errors", {})
            limit_msg["code_refs_to"] = repr(exc)[:200]

        from_rows = []
        from_total = 0
        try:
            raw_from = list(bv.get_code_refs_from(func.start))
            from_total = len(raw_from)
            if lim:
                raw_from = raw_from[:lim]
            for ea in raw_from:
                # get_code_refs_from 给的是裸整数,不是 ReferenceSource ——
                # 想拿到 HLIL 文本必须再回查一次。
                row = {"address": int(ea) if isinstance(ea, int) else ea}
                try:
                    ho = bv.get_hlil_at(row["address"]) if hasattr(bv, "get_hlil_at") else None
                    if ho is not None:
                        row["hlil"] = str(ho)
                except Exception:
                    pass
                from_rows.append(row)
        except Exception as exc:
            payload.setdefault("errors", {})["code_refs_from"] = repr(exc)[:200]

        data_to = []
        data_total = 0
        try:
            raw_d = list(bv.get_data_refs(func.start))
            data_total = len(raw_d)
            if lim:
                raw_d = raw_d[:lim]
            data_to = [int(d) if isinstance(d, int) else d for d in raw_d]
        except Exception as exc:
            payload.setdefault("errors", {})["data_refs"] = repr(exc)[:200]

        payload.update({
            "target_ea": func.start,
            "target_name": func.name,
            # *_count 是**本次返回**条数(受 limit 影响); *_total 是上游真实条数。
            # 旧版只有前者, caps 只能拿它当"上游一共这么多" —— 一句确定的假话。
            "code_refs_to_count": len(to_rows),
            "code_refs_to_total": to_total,
            "code_refs_to": to_rows,
            "code_refs_from_count": len(from_rows),
            "code_refs_from_total": from_total,
            "code_refs_from": from_rows,
            "data_refs_to_count": len(data_to),
            "data_refs_to_total": data_total,
            "data_refs_to": data_to,
            "caller_count": len(list(func.callers)),
            "callee_count": len(list(func.callees)),
        })
        return payload

    if mode == "report":
        # BN 的 interaction 模块在 headless 下可导入、可调用(实测
        # show_markdown_report(title, contents) 返回 None 且把正文打到 stdout)。
        # 它不弹窗、不阻塞 —— 所以对 headless 无害;但没有 GUI 时也看不到,
        # 这里只把渲染结果落盘成文件,让"报告"变成可交付产物。
        text = ""
        ok, text = _hlil_ok(func)
        if not ok:
            payload["error"] = text
            return payload
        title = "bn %s @ 0x%x" % (func.name, func.start)
        md = []
        md.append("# %s\n" % title)
        md.append("```c\n%s\n```\n" % text)
        out = args.get("out")
        if out:
            try:
                with open(out, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(md))
                payload["report_path"] = out
                payload["report_chars"] = len("\n".join(md))
            except Exception as exc:
                payload["error"] = "write failed: %s" % exc
        else:
            payload["report_markdown"] = "\n".join(md)
        return payload

    ok, text = _hlil_ok(func)
    if ok:
        payload["hlil"] = text
        payload["pseudocode"] = text      # 与 ida/ghidra 的键名对齐,便于对比
        payload["lines"] = text.count("\n") + 1
        payload["chars"] = len(text)
    else:
        payload["error"] = text
    return payload


def _bn_version(bn):
    try:
        v = bn.core_version()
        return str(v) if v else None
    except Exception:
        return None


def _needs_ascii_stage(path):
    """BN 的 BinaryView 用文件名做 view 名, 非 ASCII 名会 `Unable to create
    new BinaryView`(实测 `记事本 样本.exe` rc=4, 同字节的 `np.exe` rc=0)。
    判据是 basename; 中文目录本身没问题。"""
    try:
        os.path.basename(path).encode("ascii")
        return False
    except UnicodeEncodeError:
        return True


def _open_view(bn, binary, args):
    """
    打开 BinaryView。返回 (bv, None) 或 (None, error)。

    update_analysis_and_wait 会跑完整分析 —— 这是拿到 528 个函数(而不是符号表)
    的必要步骤。

    ── 为什么不能"优化掉"这一步(2026-12-05 实测, 不要凭直觉改) ──
    样本 samples/_libs/mcp_unlocked__libcore.so (1.4 MB):

        原始字节扫描          2125 条字符串   0.012 s
        bn.load(no analysis)     0 条字符串   0.64  s
        update_analysis_and_wait 7580 条      373.46 s   <- 30688 倍成本

    两个容易踩错的结论:
      1. **懒加载拿不到 strings**: `bv.strings` 是分析产物, 不是文件内容。
         只 load 不分析时它是 0, 连 `bv.functions` 也是 0 —— 所以"跳过分析
         省时间"对任何依赖符号/函数的动词都是**功能失效**, 不是优化。
      2. 多出来的 5455 条**不是** BN 更会找字符串。是它从代码里提取了
         **引用**(数据段里没有连续 ASCII 的那些), 并把这些字符串挂到了
         函数/基本块上。要 xref/归属就必须付这个分析成本。
    因此: 纯"列字符串"用字节扫描(毫秒级); 要归属关系才用本驱动, 并接受
    大文件上数百秒的分析。不要给本函数加 --no-analysis 之类的开关去
    "加速" —— 那只会让 strings/funcs 静默返回空。
    """
    target = binary
    if _needs_ascii_stage(binary):
        work = os.path.join(tempfile.gettempdir(), "bnwork")
        os.makedirs(work, exist_ok=True)
        ext = os.path.splitext(binary)[1]
        try:
            ext.encode("ascii")
        except UnicodeEncodeError:
            ext = ".bin"
        target = stage_copy(binary, work,
                            name="sample-%d%s" % (os.getpid(), ext))
        print("bn-batch: 文件名非 ASCII, 用暂存副本 %s" % target, file=sys.stderr)
    try:
        bv = bn.load(target, update_analysis=False)
    except Exception as exc:
        return None, "bn.load failed: %s" % exc
    try:
        bv.update_analysis_and_wait()
    except Exception as exc:
        return None, "analysis failed: %s" % exc
    return bv, None


def evaluate(ev, mode, payload, out_dir=None):
    if payload.get("fatal"):
        ev.assert_driver_fatal(payload)

    # ── 写侧六原语 + 读侧七 verb 的证据段 ────────────────────────────────
    # 设计要点：BN 的写操作全部是"调了不报错，但可能静默不生效"，
    # 所以判定不能只看有没有异常，必须看 **回读**（read_back_ok /
    # symbols_after / 包归属）—— 这是唯一能证明写入真的落地的证据。
    if mode in ("comment", "symbol", "type-edit", "variable", "section",
                "data-edit", "calling-conv"):
        ops = payload.get("ops") or []
        if not ops and payload.get("error"):
            ev.assert_unknown("操作已执行", payload["error"])
        else:
            ev.assert_nonempty(ops, "操作结果非空")
            ev.assert_count(len(ops), 1, "至少 1 条操作")
            ok_n = sum(1 for r in ops if not r.get("error"))
            err_n = len(ops) - ok_n
            ev.record("操作成功率", "%d/%d" % (ok_n, len(ops)), "100%",
                      verdict="pass" if err_n == 0 else "fail")
            # 回读验证：凡是带 read_back 字段的操作，回读必须与写入一致。
            rb = [r for r in ops if "read_back_ok" in r]
            if rb:
                rb_ok = sum(1 for r in rb if r.get("read_back_ok"))
                ev.record("写入回读一致", "%d/%d" % (rb_ok, len(rb)), "100%",
                          verdict="pass" if rb_ok == len(rb) else "fail")
            # 写操作必须报 prepare/execute 双真（有这两个字段时）。
            pe = [r for r in ops if "execute" in r]
            if pe:
                pe_ok = sum(1 for r in pe if r.get("execute"))
                ev.record("executeAction 成功", "%d/%d" % (pe_ok, len(pe)), "100%",
                          verdict="pass" if pe_ok == len(pe) else "fail")
            if err_n:
                ev.assert_note("失败操作", [r.get("error") for r in ops
                                            if r.get("error")][:3])

    elif mode == "prototype":
        # bn_function_prototype_set。
        # 读侧（current_type/calling_convention/parameters）必须齐；
        # 写侧（给了 --filter 声明）必须回读一致 —— set_user_type 是
        # 典型的"调了不报错但可能没生效"。
        if payload.get("read_error"):
            ev.assert_unknown("当前原型可读", payload["read_error"])
        else:
            ev.assert_nonempty(payload.get("current_type"), "当前原型非空")
            ev.assert_nonempty(payload.get("calling_convention"), "调用约定非空")
            ev.assert_count(payload.get("parameter_count"), 0,
                            "参数个数可读（可为 0）")
        if payload.get("set_error"):
            ev.record("原型写入", payload["set_error"], "no exception",
                      verdict="fail")
        elif payload.get("requested_decl"):
            ev.record("原型回读一致",
                      "yes" if payload.get("read_back_ok") else "no",
                      "read_back_ok", verdict="pass" if payload.get("read_back_ok")
                      else "fail")

    elif mode == "project":
        # bn_open_item_save / bn_project_file_list / bn_project_file_open
        ops = payload.get("ops") or []
        if payload.get("error"):
            ev.assert_unknown("Project 操作", payload["error"])
        else:
            ev.assert_nonempty(ops, "操作结果非空")
            ok_n = sum(1 for r in ops if not r.get("error"))
            ev.record("操作成功率", "%d/%d" % (ok_n, len(ops)), "100%",
                      verdict="pass" if ok_n == len(ops) else "fail")
            saves = [r for r in ops if r.get("op") == "save"]
            if saves:
                ev.record("保存成功", str(saves[0].get("saved")), "True",
                          verdict="pass" if saves[0].get("saved") else "fail")

    # ══ 6 个新动词的判据（2026-12-04）══
    # 原则: 读者判"拿到的本体是否可用", 写者判"回读一致"。
    elif mode == "defuse":
        if payload.get("error"):
            ev.assert_unknown("定义-使用链可算", payload["error"])
        else:
            vc = payload.get("var_count") or 0
            ev.assert_count(vc, 1, "至少枚举到一个变量")
            rows = (payload.get("ssa_vars") if payload.get("ssa")
                    else payload.get("vars")) or []
            # 关键判据: 至少有一个变量能给出 def 或 use —— 全空说明 IL 取错了层
            with_def = 0
            with_use = 0
            for r in rows:
                if r.get("def") or r.get("def_count"):
                    with_def += 1
                if (r.get("use_count") or 0) > 0:
                    with_use += 1
            ev.assert_count(with_def, 1, "至少一条定义可定位")
            # ge 比较的 actual 必须是**纯数字** —— _compare 用
            # re.match(r"[-+]?\d+", ...) 取前导数字再 float(), 传 "3/3"
            # 会解析失败导致恒 fail（实测第一轮就是这么红的）。
            ev.record("有定义变量数", str(with_def), ">=1", mode="ge",
                      verdict="pass" if with_def >= 1 else "fail")
            ev.assert_note("定义/使用分布",
                           "def=%d use=%d of %d" % (with_def, with_use,
                                                    len(rows)))

    elif mode == "refs-from":
        if payload.get("error"):
            ev.assert_unknown("反向引用可算", payload["error"])
        else:
            # 反向引用可以为 0（叶子函数不引用任何东西），但两个面都必须探到
            ev.assert_note("代码引用面可读",
                           "%s" % ("error" if payload.get("code_refs_error")
                                   else "ok"))
            if payload.get("code_refs_error"):
                ev.assert_unknown("代码反向引用", payload["code_refs_error"])
            else:
                ev.record("代码反向引用可枚举",
                          str(payload.get("code_ref_count")), ">=0",
                          mode="ge")
            if payload.get("data_refs_error"):
                ev.assert_unknown("数据反向引用", payload["data_refs_error"])
            else:
                ev.record("数据反向引用可枚举",
                          str(payload.get("data_ref_count")), ">=0",
                          mode="ge")

    elif mode == "tags":
        # action 分流: list/at 给 tags 列表; add/func-add 给 added+read_back_ok;
        # func-list 给 func_tags。旧写法一律查 payload["tags"] 非空,
        # 于是 add 成功(added=True, read_back_ok=True)也被判 fail。
        act = (payload.get("namespace") == "function")
        if payload.get("error"):
            ev.assert_unknown("标签系统可读写", payload["error"])
        elif payload.get("added") is not None:
            ev.record("标签写入已提交", str(payload.get("added")), "True",
                      verdict="pass" if payload.get("added") else "fail")
            ev.record("标签回读一致", str(payload.get("read_back_ok")), "True",
                      verdict="pass" if payload.get("read_back_ok")
                      else "fail")
            ev.assert_note("命名空间",
                           ("function" if act else "data")
                           + " / type=" + str(payload.get("tag_type")))
        else:
            lst = payload.get("func_tags") if act else payload.get("tags")
            ev.record("标签表可读", str(lst is not None), "True",
                      verdict="pass" if lst is not None else "fail")
            ev.assert_count(payload.get("tag_count") or 0, 0,
                            "标签数可读(可为 0)")

    elif mode == "metadata":
        if payload.get("error") and not payload.get("exists") is False:
            # query 不存在是正常结果，不算失败；其它 error 才算
            if payload.get("stored") is False:
                ev.assert_unknown("元数据可写", payload["error"])
            elif payload.get("removed") is None:
                ev.assert_unknown("元数据可读", payload["error"])
        else:
            ev.record("元数据接口可达", "True", "True", verdict="pass")
            if payload.get("read_back_ok") is not None:
                ev.record("元数据写入回读一致",
                          str(payload.get("read_back_ok")), "True",
                          verdict="pass" if payload.get("read_back_ok")
                          else "fail")
            if payload.get("removed") is not None:
                ev.record("删除后不再存在",
                          str(not payload.get("still_present")), "True",
                          verdict="pass" if not payload.get("still_present")
                          else "fail")

    elif mode == "cfg":
        if payload.get("error"):
            ev.assert_unknown("CFG 可构建", payload["error"])
        else:
            nc = payload.get("node_count") or 0
            ev.assert_count(nc, 1, "CFG 至少一个节点")
            ec = payload.get("edge_count")
            ev.record("边数可读", str(ec), ">=0", mode="ge")
            # 节点 >=2 时必须有边 —— 无边说明图类型取错
            if nc >= 2:
                ev.record("多节点图必有边", str(ec), ">=1", mode="ge",
                          verdict="pass" if (ec or 0) >= 1 else "fail")

    elif mode == "regval":
        # 常量传播的判据不是"有输出", 而是"给出的是 RegisterValue 语义标签
        # 而不是崩溃" —— <undetermined> 也是有效答案（真不能确定）。
        if payload.get("error"):
            ev.assert_unknown("常量传播可算", payload["error"])
        elif payload.get("value") is not None:
            rv = payload["value"]
            ev.record("寄存器值已解析",
                      "True" if rv.get("repr") else "False", "True",
                      verdict="pass" if rv.get("repr") else "fail")
            ev.assert_note("该点上的值",
                           "%s = %s (%s)" % (payload.get("register"),
                                             rv.get("repr"),
                                             rv.get("type_name")))
        else:
            regs = payload.get("registers") or []
            ev.assert_count(len(regs), 1, "至少一个寄存器有值")
            resolved = sum(1 for r in regs
                           if (r.get("value") or {}).get("repr"))
            ev.record("可解析的寄存器数", str(resolved), ">=1", mode="ge",
                      verdict="pass" if resolved >= 1 else "fail")
            slots = payload.get("stack_slots") or []
            ev.assert_note("栈槽抽样",
                           "%d 个, 首个=%s" % (
                               len(slots),
                               (slots[0].get("value") or {}).get("repr")
                               if slots else None))

    elif mode == "expr":
        if payload.get("error"):
            ev.assert_unknown("表达式可求值", payload["error"])
        else:
            v = payload.get("value")
            ev.record("表达式求值返回整数", str(isinstance(v, int)), "True",
                      verdict="pass" if isinstance(v, int) else "fail")
            ev.assert_note("求值结果", "%s (%s)" % (payload.get("hex"),
                                                   payload.get("symbol")))

    elif mode == "complexity":
        cc = payload.get("mlil_cyclomatic")
        if cc is None:
            cc = payload.get("llil_cyclomatic")
        if payload.get("error"):
            ev.assert_unknown("圈复杂度可算", payload["error"])
        else:
            ev.assert_count(cc, 1, "圈复杂度 >= 1")
            if payload.get("mlil_nodes") is not None:
                ev.assert_count(payload.get("mlil_nodes"), 2, "MLIL 基本块 >= 2")

    elif mode in ("relocs", "segments", "sections", "mem-read",
                  "stack-layout"):
        if payload.get("error"):
            ev.assert_unknown("查询可完成", payload["error"])
        cnt = payload.get("count")
        if cnt is not None:
            ev.assert_count(cnt, 0, "条目数可读（可为 0，合法空集）")
            # relocs/segments/sections 读 --limit 且 count 是截断后的数,
            # total 才是真值(见 build_payload 里的 total 计数);
            # mem-read/stack-layout 不要 total, 走 else 分支补 returned。
            if payload.get("total") is not None:
                ev.cap(payload.get("total"), cnt)
                if payload.get("truncated"):
                    ev.assert_note("已截断", "本次只返回 %d / %d 条" % (cnt, payload["total"]))
            else:
                ev.cap(cnt, cnt)
        if mode == "mem-read":
            # bv.read() 对无效地址返回 b"" 而不抛 —— 空 hex 必须判 fail，
            # 否则"读了个洞"会被当成成功。
            hexs = payload.get("hex") or ""
            ev.assert_count(len(hexs) // 2, 1, "读到的字节数 >= 1")
            ev.record("非全零/全cc", "yes" if hexs.strip("0c") else "no",
                      "非填充字节", verdict="pass" if hexs.strip("0c") else "fail")
        if mode == "stack-layout":
            # stack_layout 是 Variable 列表；memset 这种叶子只有
            # __return_addr 一个槽，合法。
            ev.assert_count(payload.get("slot_count"), 0, "栈槽可枚举（可为 0）")
            ev.assert_count(payload.get("mlil_var_count"), 1,
                            "MLIL 变量数 >= 1")


    elif mode == "info":
        # 容器不是可执行映像 —— 「函数数 >= 1」这个断言在这里不适用。
        # 2026-12-13：APK 上 BN 报 488 个「函数」并把信封判 pass，而同一份
        # APK 上 ghidra/idalib 各走 DEX 加载器报 14997（androguard 独立印证
        # 14997 = 有 code_item 的方法数）。所以这里必须按**上限**分档，
        # 不能让「非零计数」冒充「结构成立」。
        if payload.get("not_an_image"):
            ev.assert_not_applicable(
                "作为可执行映像解析", payload["not_an_image"])
            ev.cap(0, 0)
        else:
            ev.assert_count(payload.get("function_count"), 1, "函数数 >= 1")
            # info 不分页, function_count 是上游全量。returned 写自己 ->
            # truncated 是确定的 False 而不是 None(不知道)。
            ev.cap(payload.get("function_count"), payload.get("function_count"))

    elif mode == "funcs":
        # filter 未匹配 ≠ 二进制没有函数（2026-12-08）：三档见 ghidra-batch.py
        # 同处注释。matched==0 且有 filter 是**合法结论**，报 not_applicable。
        scanned = payload.get("total")
        matched = payload.get("matched")
        flt = payload.get("filter")
        # 必须同时要求 scanned>0：一个本身就没有函数的二进制带上 filter 时，
        # matched==0 的病因不是 filter。用 filter 去解释它，就是拿次要原因
        # 盖住真结论（与本次修的「空被表达成不存在」同形、方向相反）。
        # 阴性对照见 tmp/pe_zero_funcs_noentry.exe（手拼 PE64，entry=0，.text 全 0）。
        if matched == 0 and flt and (scanned or 0) > 0:
            ev.assert_not_applicable(
                "filter 匹配到函数",
                "filter=%r 在 %s 个函数里匹配到 0 个 —— 是过滤条件没命中, "
                "不是这个二进制没有函数" % (flt, scanned))
        else:
            ev.assert_nonempty(payload.get("functions"), "函数表非空")
            ev.assert_count(payload.get("count"), 1, "函数数 >= 1")
        # total=扫描面、count=本次返回 —— 两个数分开喂，caps.truncated
        # 才能被推导出来。之前只传 count，等于声称「上游就只有这么多」。
        ev.cap(payload.get("total"), payload.get("count"))
        # 段分解：单靠 total 会掩盖「某个可执行段基本没扫」(2026-12-07)。
        bs = payload.get("by_section") or {}
        if bs:
            # verdict 显式给：record() 缺省时按 "equal" 拿 dict 跟中文说明比，恒假。
            ev.record("函数按段分布", bs, "by_section", verdict="pass")
            ev.limit("by_section: %s" % json.dumps(bs, ensure_ascii=False))

    elif mode == "decompile":
        if payload.get("error"):
            if "not found" in str(payload["error"]):
                ev.assert_unknown("目标函数可解析", payload["error"])
            else:
                ev.limit("HLIL 不可用: %s" % payload["error"])
                ev.assert_unknown("HLIL 可用", payload["error"])
        else:
            ev.assert_nonempty(payload.get("hlil"), "HLIL 非空")
            ev.assert_count(payload.get("chars"), 1, "HLIL 字符数 >= 1")

    elif mode in ("strings", "data", "types"):
        ev.assert_count(payload.get("count"), 1, "%s 条数 >= 1" % mode)
        ev.cap(payload.get("total"), payload.get("count"))

    elif mode == "ssa":
        # 空断言集会被判 partial —— 证据层不可能证明“没验到”。每个新 verb
        # 必须自带判据: SSA 的判据是“变量表非空且变量能定位 defs/uses”，
        # 不是“跑完了没报错”。
        if payload.get("error"):
            ev.assert_unknown("SSA 可用", payload["error"])
        else:
            ev.assert_nonempty(payload.get("vars"), "SSA 变量表非空")
            ev.assert_count(payload.get("var_count"), 1, "SSA 变量数 >= 1")
            # var_count 是 len(list(ssa.vars)) —— 上游全量(实测 --limit 1 时
            # 仍是 1631, 而 vars 列表只有 1 条)。所以 total 对, 缺的只是
            # returned, 让 truncated 从 None 变成确定的 True。
            ev.cap(payload.get("var_count"), len(payload.get("vars") or []))
            # 有变量却一条 def/use 都定位不到 = SSA 构建退化成非 SSA, 必须显式标出。
            located = sum(1 for v in (payload.get("vars") or [])
                          if (v.get("def_count") or 0) > 0 or (v.get("use_count") or 0) > 0)
            ev.record("SSA 变量可定位", "%d/%d" % (located, payload.get("var_count") or 0),
                      ">=1", verdict="pass" if located >= 1 else "fail")

    elif mode == "mlil":
        if payload.get("error"):
            ev.assert_unknown("MLIL 可用", payload["error"])
        else:
            ev.assert_nonempty(payload.get("blocks"), "MLIL 基本块非空")
            ev.assert_count(payload.get("block_count"), 1, "基本块数 >= 1")
            # 双参: block_count 是上游真值(实测 sub_41b2f4 = 358),
            # returned 是本次收集到的块数。单参时 block_count 本身就
            # 跟着 --limit 缩水, caps 于是把 358 说成 1。
            ev.cap(payload.get("block_count"), payload.get("returned"))
            # 块存在但每条 0 指令 = 结构拿到了、内容没拿到, 不能算 pass。
            insns = sum((b.get("insn_count") or 0) for b in (payload.get("blocks") or []))
            ev.assert_count(insns, 1, "MLIL 指令数 >= 1")

    elif mode in ("xrefs", "callers", "callees"):
        # 判据的关键: 「跑完了」不是证据。引用图最危险的失败是**静默空图**
        # —— BN 对任何 get_code_refs 失败都返回 []，不抛异常。所以这里
        # 用 caller_count/callee_count (来自 func.callers/callees 属性) 做
        # 交叉校验: 属性说有 81 个调用者而图里 0 条,就是图没建起来。
        ev.assert_count(payload.get("target_ea"), 1, "目标地址可解析")
        if mode == "callers":
            ev.assert_nonempty(payload.get("callers"), "调用者表非空")
            ev.assert_count(payload.get("count"), 1, "调用者数 >= 1")
            # 双参: caller_total 是全量, count 是本次返回。只喂 count 会让
            # caps.total 报出 min(limit, real) —— 一句确定的假话。
            ev.cap(payload.get("caller_total"), payload.get("count"))
        elif mode == "callees":
            # 叶子函数(如 memset)合法地有 0 个被调用者 —— 不能据此判 fail。
            # 判据改成「表存在且类型正确」,再记录数值供人判断。
            ev.assert_eq(isinstance(payload.get("callees"), list), True,
                         "被调用者表存在")
            ev.assert_note("被调用者数", payload.get("count"))
            if payload.get("callee_total") is not None:
                ev.cap(payload.get("callee_total"), payload.get("count"))
        else:
            tot = (payload.get("code_refs_to_total") or
                   payload.get("code_refs_to_count") or 0) + \
                  (payload.get("code_refs_from_total") or
                   payload.get("code_refs_from_count") or 0) + \
                  (payload.get("data_refs_to_total") or
                   payload.get("data_refs_to_count") or 0)
            ev.assert_note("引用总数(进+出+数据)", tot)
            # 交叉校验: 调用者属性非零时, 进入向的 code_refs 不该是 0。
            # 用 **_total** 而不是 **_count** —— 后者受 limit 影响, 会被截断成 1
            # 从而掩盖真正的"图完全没建起来"(那才是这个判据要抓的东西)。
            cc = payload.get("caller_count") or 0
            got = (payload.get("code_refs_to_total")
                   if payload.get("code_refs_to_total") is not None
                   else payload.get("code_refs_to_count") or 0)
            ev.record("调用者 vs 进入向引用", "%d callers / %d refs" % (cc, got),
                      "refs>0 when callers>0",
                      verdict=("fail" if cc > 0 and got == 0 else "pass"))
            # 出向同理: 有被调用者却没有一条出向引用 = 出向图缺失。
            ce = payload.get("callee_count") or 0
            gout = (payload.get("code_refs_from_total")
                    if payload.get("code_refs_from_total") is not None
                    else payload.get("code_refs_from_count") or 0)
            ev.record("被调用者 vs 出向引用", "%d callees / %d refs" % (ce, gout),
                      "refs>0 when callees>0",
                      verdict=("fail" if ce > 0 and gout == 0 else "pass"))
            # xrefs 分支此前**完全没有 ev.cap** —— caps 四个字段全是 None。
            # 那让调用方无法判断"这些引用是完整的还是被 --limit 截过"。
            # 现在把三个子查询的 (上游总数, 本次返回数) 各自登记, 再给一个汇总:
            # total 取三者之和, returned 也取三者之和, truncated 由总和推导
            # （三个子查询同时被同一个 lim 截断, 所以总和层面的判断是准确的）。
            for label, tk, ck in (
                    ("进入向引用", "code_refs_to_total", "code_refs_to_count"),
                    ("出向引用", "code_refs_from_total", "code_refs_from_count"),
                    ("数据引用", "data_refs_to_total", "data_refs_to_count")):
                t, c = payload.get(tk), payload.get(ck)
                if t is not None and c is not None and t != c:
                    ev.assert_note("%s被截断" % label, "%d/%d" % (c, t))
            sum_total = (payload.get("code_refs_to_total") or 0) + \
                        (payload.get("code_refs_from_total") or 0) + \
                        (payload.get("data_refs_to_total") or 0)
            sum_got = (payload.get("code_refs_to_count") or 0) + \
                      (payload.get("code_refs_from_count") or 0) + \
                      (payload.get("data_refs_to_count") or 0)
            ev.cap(sum_total, sum_got)
            for k, v in (payload.get("errors") or {}).items():
                ev.assert_unknown("引用子查询 %s" % k, v)

    elif mode == "report":
        if payload.get("error"):
            ev.assert_unknown("HLIL 可渲染为报告", payload["error"])
        elif payload.get("report_path"):
            ev.assert_file(payload["report_path"], "报告已落盘")
            ev.assert_count(payload.get("report_chars"), 1, "报告字符数 >= 1")
        else:
            ev.assert_nonempty(payload.get("report_markdown"), "报告正文非空")

    elif mode == "batch":
        # 与 ghidra 同形（2026-12-08）：候选数 0 原来静默跳过比率断言，
        # 剩下 assert_count(0,1) 判 fail → 消费者读成「反编译失败」，
        # 而事实是「过滤条件没匹配到」。两种病因必须分开：
        #   scanned>0 且全被过滤 → not_applicable（过滤没命中，合法结论）
        #   scanned==0           → unknown（二进制里确实没有函数，前提未建立）
        cands = payload.get("candidates")
        scanned = payload.get("scanned")
        if not payload.get("requested"):
            why = ("扫描面 %s 个函数，全部被 filter/min_size 过滤掉"
                   % (scanned if scanned is not None else "?"))
            if (scanned or 0) > 0:
                ev.assert_not_applicable("HLIL 错误率", "候选数 0（%s）" % why)
            else:
                ev.assert_unknown("HLIL 错误率",
                                  "候选数 0 且扫描面为 0（%s）—— 二进制里没有函数"
                                  % why)
        else:
            ev.assert_count(payload.get("decompiled"), 1, "至少拿到 1 份 HLIL")
        req = payload.get("requested") or 0
        errs = payload.get("errors") or 0
        if req:
            ratio = errs / float(req)
            ev.record("HLIL 错误率", "%.1f%% (%d/%d)" % (ratio * 100, errs, req),
                      "<=20%", verdict="pass" if ratio <= 0.20 else "fail")
        # 只在真处理过候选时才是判据：requested=0 时 chars 必然 0，
        # 再判 fail 就是把「没有候选」重复计一次失败（同 ghidra）。
        if payload.get("requested"):
            ev.assert_count(payload.get("chars"), 1, "总字符数 >= 1")
        # candidates = 截断前的真实候选总数, requested = 本次实际处理数。
        # 原来只传 candidates -> caps.returned 缺失 -> truncated 恒 None。
        # 第一个参数改喂 scanned（扫描面）：candidates 在过滤后可能是 0，
        # 那会让 caps.total=0 再次宣布「二进制里没有函数」。
        ev.cap(scanned if scanned is not None else cands,
               payload.get("requested"))

        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
            written = 0
            combined = []
            for fn in payload.get("functions", []):
                if not fn.get("ok"):
                    continue
                fname = _safe_filename(fn.get("name"), fn.get("ea") or 0)
                with open(os.path.join(out_dir, "%s.c" % fname), "w", encoding="utf-8") as fh:
                    fh.write("// %s @ 0x%x (%s bytes) [bn hlil]\n"
                             % (fn.get("name"), fn.get("ea") or 0, fn.get("size")))
                    fh.write(fn["hlil"])
                    fh.write("\n")
                written += 1
                combined.append("// ══ %s @ 0x%x ══\n%s\n"
                                % (fn.get("name"), fn.get("ea") or 0, fn["hlil"]))
            with open(os.path.join(out_dir, "_all.c"), "w", encoding="utf-8") as fh:
                fh.write("// bn-batch: %d functions, %d chars\n\n"
                         % (written, payload.get("chars") or 0))
                fh.write("\n".join(combined))
            ev.assert_count(written, payload.get("decompiled") or 1,
                            "落盘 .c 文件数与 HLIL 成功数一致")

    elif mode == "script":
        if payload.get("fatal"):
            ev.record("用户脚本执行完成", str(payload["fatal"]), "no exception", verdict="fail")
        else:
            ev.assert_note("用户脚本产出键", sorted(payload.keys()))


def _safe_filename(name, ea):
    """
    把函数名变成合法、定长、可追溯的文件名。

    实测坑:C++ 修饰名(mangled name)非常长 —— notepad.exe 里那条
    `??$Write@U?$_tlgWrapperByRef@$0BA@@@U?$_tlgWrapperByVal@$07@@@?$_tlgWriteTemplate@...`
    清洗成 `_` 之后仍有 **400+ 字符**,直接 open() 报
        OSError: [Errno 22] Invalid argument: 'ops/logs/bn-batch-test\\___Write_U___tlg...'
    因为 Windows 单个文件名上限 255(且路径总长另有约束)。

    做法:超过 80 字符就截到 60,再拼 8 位地址哈希 —— 既稳定(同名同址得同名)
    又唯一(不同地址不会撞),还能从文件名反查 ea。
    """
    raw = name or ("sub_%x" % ea)
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", raw)
    safe = re.sub(r"_{3,}", "__", safe).strip("_.") or ("sub_%x" % ea)
    # 审计 F-BN-02(high): 清洗是**多对一**的, `operator<<` / `operator>>` /
    # `operator&&` 全都塌成 `operator`, 于是 batch 落盘时后一个静默覆盖前一个,
    # 而 evaluate 里"落盘数 == 反编译数"的断言查的是自己的计数器, 掩盖了丢失。
    # 无条件拼地址后缀: 同名不同址必不同名, 同址必同名(幂等)。
    #
    # 后缀必须用**完整地址**, 不能 `ea & 0xFFFFFFFF`: 0x140001000 与 0x180001000
    # 低 32 位同为 0x00001000, 在"镜像里多段基址相差 0x40000000"的常见 PE 布局下
    # 两个不同函数会撞名并静默覆盖。长度上 16 位 hex 只比 8 位多 8 字符,
    # 换掉全部碰撞风险, 值得。
    #
    # 也不再"长名先拼一次后缀、末尾再拼一次" —— 那会得到
    # `name_00001000_00001000`, 白吃 9 个字符长度。只在末尾拼一次。
    # 拼后缀后不可能再是 Windows 保留设备名(CON/PRN/AUX/NUL/COM1-9/LPT1-9),
    # 所以不需要额外的保留名白名单。
    suffix = "%x" % (ea if ea >= 0 else -ea)
    keep = max(24, 72 - len(suffix))
    return "%s_%s" % (safe[:keep], suffix)


def main(argv=None):
    ap = UsageParser(
        description="headless Binary Ninja 驱动(8 动词 + 脚本逃生舱 + 产物自证)")
    ap.add_argument("mode", choices=list(VERBS))
    ap.add_argument("binary")
    ap.add_argument("target", nargs="?", default="", help="函数名/0x 地址;script 是脚本路径")
    ap.add_argument("--out", help="输出路径(batch 是目录)")
    ap.add_argument("--envelope", action="store_true", help="输出证据信封")
    ap.add_argument("--raw", action="store_true", help="只输出 payload")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--filter", default="")
    ap.add_argument("--min-len", type=int, default=4)
    ap.add_argument("--min-size", type=int, default=0)
    ap.add_argument("--script-arg", action="append", default=[], metavar="K=V")
    # ── 6 个新动词的入参 ──
    # defuse 用 --var 指定变量名、--ssa 切 SSA 形、--il 选 MLIL/HLIL、--all 列全部
    # tags/metadata 用 --action 选动作、--name 给标签类型/元数据键
    # refs-from/tags/expr 用 --address 给地址（expr 的表达式走位置参数 target）
    ap.add_argument("--var", default="", help="defuse: 变量名")
    ap.add_argument("--ssa", action="store_true", help="defuse: 用 SSA 形")
    ap.add_argument("--il", default="mlil", help="defuse/cfg: mlil|hlil|normal")
    ap.add_argument("--all", action="store_true", help="defuse: 列出全部变量")
    ap.add_argument("--action", default="", help="tags/metadata: 动作")
    ap.add_argument("--name", default="", help="tags: 标签类型; metadata: 键名")
    ap.add_argument("--address", default="", help="refs-from/tags: 地址")
    ap.add_argument("--text", default="", help="metadata store: 值; expr: 表达式")
    args = ap.parse_args(argv)

    require_input(args.binary, "目标二进制")

    if args.mode in NEEDS_TARGET and not args.target:
        print("%s 需要 <name|0xaddr>" % args.mode, file=sys.stderr)
        return 2 if not args.envelope else EXIT_USAGE
    if args.mode in NEEDS_SCRIPT:
        if not args.target:
            print("script 需要 <user.py> 路径", file=sys.stderr)
            return 2 if not args.envelope else EXIT_USAGE
        require_input(args.target, "用户脚本")

    # ── 从这里开始到 payload 成形之前,fd 1 全部改道到临时文件 ────────────
    # 第一次 bn.load() 会触发 _init_plugins(),原生插件此时往 fd 1 打 424 字节
    # banner。它发生在 load_bn() 的 license 探针里,所以隔离必须**早于** load_bn。
    noise = _silence_native_stdout()
    try:
        bn, hint = load_bn(verbose=(not args.envelope))
        if bn is None:
            _restore_native_stdout(noise)
            noise = None
            print(hint, file=sys.stderr)
            return 5 if not args.envelope else EXIT_USAGE

        script_args = {}
        for kv in args.script_arg:
            if "=" in kv:
                k, v = kv.split("=", 1)
                script_args[k.strip()] = v
            else:
                script_args[kv.strip()] = True

        # 审计 F-BN-01: 原先没有把 --out 传进 backend_args, 于是 build_payload
        # 里的 `args.get("out")` 恒为 None, report 动词永远只返回 report_markdown
        # 而**从不落盘**, evaluate 里那条 assert_file 是死代码。
        backend_args = {"limit": args.limit or 0, "filter": args.filter,
                        "min_len": args.min_len, "min_size": args.min_size,
                        "out": args.out,
                        # 6 个新动词的入参（2026-12-04）
                        "var": args.var, "ssa": args.ssa, "il": args.il,
                        "all": args.all, "action": args.action,
                        "name": args.name, "address": args.address,
                        "text": args.text}
        backend_args.update(script_args)

        ev = Evidence(provider="binaryninja", provider_version=_bn_version(bn),
                      operation=args.mode, subject=args.binary,
                      authority=AUTHORITY_ARTIFACT)

        bv = None
        payload = None
        try:
            bv, err = _open_view(bn, args.binary, backend_args)
            if err:
                payload = {"mode": args.mode, "provider": "binaryninja", "fatal": err}
            elif args.mode == "script":
                out_json = os.path.abspath(args.target) + ".result.json"
                backend_args["re_out"] = out_json
                payload = _run_user_script(bv, bn, args.target, backend_args)
            else:
                payload = build_payload(bn, bv, args.mode, args.target,
                                        backend_args, binary=args.binary)
        except Exception as exc:
            import traceback
            payload = {"mode": args.mode, "provider": "binaryninja",
                       "fatal": "unhandled: %s" % exc,
                       "traceback": traceback.format_exc()[-1500:]}
        finally:
            try:
                if bv is not None:
                    bv.file.close()
            except Exception:
                pass
    finally:
        # 无论成败都必须还原 fd 1,否则后续所有输出都进临时文件、用户看不到任何东西
        if noise is not None:
            _restore_native_stdout(noise)

    payload.setdefault("_host", "binaryninja headless")

    evaluate(ev, args.mode, payload, out_dir=args.out if args.mode == "batch" else None)

    if args.mode == "batch" and args.out and not payload.get("fatal"):
        os.makedirs(args.out, exist_ok=True)
        summary = {k: v for k, v in payload.items() if k != "functions"}
        summary["output_dir"] = args.out   # 产物落到哪 —— 消费方不必去猜
        payload["output_dir"] = args.out   # 信封里的 payload 也要有
        with open(os.path.join(args.out, "_summary.json"), "w", encoding="utf-8") as fh:
            json.dump(summary, fh, ensure_ascii=False, indent=2)
        print("wrote %s (%s functions, %s chars)"
              % (args.out, payload.get("decompiled"), payload.get("chars")), file=sys.stderr)
        # 文件照写,但 stdout 也要给一份 summary —— 否则 `--out` 之后
        # `json.loads(stdout)` 拿到空串,自动化消费方只能去猜文件路径。
        if not args.envelope:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
    elif args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        print("wrote %s" % args.out, file=sys.stderr)
    elif not args.envelope:
        print(json.dumps(payload, ensure_ascii=False, indent=2))

    if args.envelope:
        return ev.emit(payload, raw=args.raw)

    if payload.get("fatal") or payload.get("error"):
        return 4
    return 0


def _run_user_script(bv, bn, script_path, args):
    """脚本逃生舱:注入 bv/bn/ARGS,让用户脚本自己设 payload。"""
    import traceback as tb
    g = {"bv": bv, "bn": bn, "ARGS": args, "RE_ARGS": args,
         "RE_BINARY": args.get("binary"), "payload": None}
    try:
        with open(script_path, encoding="utf-8") as fh:
            src = fh.read()
        exec(compile(src, script_path, "exec"), g)
        payload = g.get("payload")
        if not isinstance(payload, dict):
            payload = {"note": "user script did not set `payload`"}
        return payload
    except Exception:
        return {"fatal": "user script raised", "traceback": tb.format_exc()[-1500:]}


if __name__ == "__main__":
    sys.exit(main())
