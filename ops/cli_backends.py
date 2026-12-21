#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
cli_backends.py - 把 ops/ 下的 CLI 驱动暴露成 stack 聚合器的后端。

设计动机(2026-11-21 实测驱动出来的):

1. 本机 8 个 RE 端口全 DOWN (8425/9425/8737/18650/18651/24642/24643/9876),
   overall_mcp_list 里 connected:true 只表示"注册过", toolCount:0 才是真相。
   也就是说: MCP 后端在时它替不了 CLI, MCP 后端不在时 CLI 是唯一能干活的路。

2. 但 CLI 驱动和 MCP 后端的形状不同: MCP 后端是"常驻会话 + 工具名单",
   CLI 是"一次性进程 + 位置参数动词"。直接塞进 Worker 会两处不兼容:
   - tools() 拿不到工具列表 (CLI 没有 tools/list)
   - call() 的 (tool, args) 形状对不上 argparse
   所以这里做最小适配: 把 CLI 的动词表写成台账, call() 时把 args 拍平成 argv。
   零常驻开销、零 schema 成本, 这正是聚合器想要的形状。

3. 为什么不解析 --help: help 文本是给人看的, 格式随 argparse 漂移;
   而动词语义(哪些要 target、哪些要 --script)是代码事实。
   selfcheck() 负责抓台账与驱动的漂移。
"""
from __future__ import annotations

import json
import os
import re
import struct
import ast as _ast
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# 子进程的 cwd 必须是**工作区根**(ops/ 的父目录), 不是 ops/ 自己。
# 用 HERE 时用户写 `--out ops/logs/x` 会落到 `ops/ops/logs/x` —— 静默错位。
# 审计 F-03(cli_backends.py 报告)点名; 可用 RE_ROOT 覆盖。
ROOT = os.environ.get("RE_ROOT") or os.path.dirname(HERE)
PY = os.environ.get("RE_PY", sys.executable)


def _force_utf8_stdout():
    """把本进程的 stdout/stderr 钉死成 utf-8。

    2026-12-06 实测：本机 Python 3.13.14 在**管道下**（不只是控制台）
    `sys.stdout.encoding == 'gbk'`，因为 Windows 的 ANSI 代码页是 936。
    我们所有输出都是 `json.dumps(..., ensure_ascii=False)`，于是中文字段
    被编码成 GBK 字节：

        $ python ops/cli_backends.py call cli-triage capa '{"rules":"...yara..."}'
        → 输出第 460 字节是 0xB9，`raw.decode('utf-8')` 直接
          UnicodeDecodeError: 'utf-8' codec can't decode byte 0xb9

    这条命令的**唯一用途**就是被脚本消费（MCP 层也走它），所以这是致命的：
    任何按 UTF-8 读它的下游都会崩，而崩的位置离真正的病因很远。
    更糟的是缺省 `errors='strict'`：GBK 编不出的字符会抛 UnicodeEncodeError，
    直接杀掉进程，连 JSON 都不给。

    utf-8 是全覆盖编码，所以这里不存在「编不出」的情形；errors 只做保险。
    注意 `PYTHONIOENCODING` 是**子进程**的环境变量（见 cli_call 里的 env），
    对它自己无效 —— 必须显式 reconfigure。
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
        except (AttributeError, OSError):
            # 极老的解释器或被替换成非 TextIOWrapper 的流：不阻断执行。
            pass


_force_utf8_stdout()


# ── _decode: 不再自己实现，直接用 recli 那一份 ────────────────────────────
#
# 这个文件原来有一份 _decode 拷贝，docstring 写着「与 recli._decode 保持同一
# 语义」—— 2026-12-06 实测它并没有：recli 修成「UTF-8 多数派 + 字节分母」
# 之后，这里的拷贝仍是「第一个 strict 解通的就用」，于是**同一个后端输出**，
# 直连和走聚合器会得到不同文本。更隐蔽的是两份拷贝在分母上还分叉过
# （bad/len(raw) 按字节 vs bad/len(probe) 按字符），同一输入一边走污染分支、
# 一边不走。
#
# 结论不是「再修一遍那份拷贝」，而是重复实现本身不可维护：注释会承诺一致，
# 代码不会。所以这里只保留 import；recli 是这两个模块共同的下游依赖，
# 不会形成循环（recli 不 import cli_backends）。
# 兜底用本地极简版本，只在 import 失败时启用（例如 recli 被单独拷走）。
try:
    from recli import _decode as _decode                       # noqa: F401
except Exception:                                              # pragma: no cover
    _DECODE_CHAIN = ("utf-8", "cp936", "latin-1")

    def _decode(raw):
        """极简回退：仅在 recli 不可导入时使用。判据不如正版，但不静默丢字节。"""
        if raw is None:
            return ""
        if isinstance(raw, str):
            return raw
        for enc in _DECODE_CHAIN:
            try:
                return raw.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue
        return raw.decode("latin-1", "backslashreplace")


def _json_default(obj):
    """把非 JSON 类型降级成**可读**字符串，而不是让 json.dumps 抛异常。

    动机（2026-12-08）：`cli_backends.py` 是聚合器，它的 stdout 就是调用方
    的**唯一**输入。旧代码没有 default，任何一个 bytes/set/Path 都会让
    `json.dumps` 抛 TypeError → 整个 stdout 变成 Python traceback →
    调用方拿到非法 JSON，连已经算好的 verdict 和 argv 都一起丢了。
    实测触发点：576 MB 的 GameAssembly.dll 上 `cli-ghidra funcs`。

    降级必须**可见**：`"<bytes 37>"` 能让人一眼看出"这里有个没序列化的值"，
    而 `None` 或 `""` 会被误读成"这个字段本来就是空的"。
    """
    if isinstance(obj, (bytes, bytearray)):
        return "<%s %d bytes>" % (type(obj).__name__, len(obj))
    if isinstance(obj, (set, frozenset)):
        return sorted(str(x) for x in obj)
    if isinstance(obj, (tuple,)):
        return list(obj)
    if isinstance(obj, os.PathLike):
        return os.fspath(obj)
    return "<%s %r>" % (type(obj).__name__, obj)


GHIDRA_PY = os.environ.get(
    "GHIDRA_PY", r"C:\Users\20484\tools\re-venv\Scripts\python.exe")

CLI_BACKENDS = {
    "cli-ida": {
        "driver": "ida-batch.py",
        "engines": ["ida"],
        "timeout": 1800,
        "note": "idat headless; 16 verbs; --script is an arbitrary IDAPython escape hatch; dbs/save cover the GUI-only database list and persist",
        "verbs": {
            "funcs":     {"needs_binary": True},
            "decompile": {"needs_binary": True, "needs_target": True},
            "xrefs":     {"needs_binary": True, "needs_target": True},
            "strings":   {"needs_binary": True},
            "imports":   {"needs_binary": True},
            "entries":   {"needs_binary": True},
            "segments":  {"needs_binary": True},
            "batch":     {"needs_binary": True},
            # microcode/ctree/lvars/types/patch: ida MCP 一个都没有
            # (实测工具面只有 open_database/execute_python/reference/
            #  list_databases/save_database/close_database 六个元操作)。
            "microcode": {"needs_binary": True, "needs_target": True},
            "ctree":     {"needs_binary": True, "needs_target": True},
            "lvars":     {"needs_binary": True, "needs_target": True},
            "types":     {"needs_binary": True, "needs_target": True},
            "patch":     {"needs_binary": True, "needs_target": True},
            "script":    {"needs_binary": True, "needs_script": True},
            # 2026-12-05: deobf 走 ida_hexrays 的 microcode 分层 + CFG 补建;
            # rewrite 在 idat 内不可用(ida_domain 不能在 IDA 进程内加载),
            # 保留声明只为如实反映 driver 的 VERBS, 真入口是 cli-idalib。
            "deobf":     {"needs_binary": True, "needs_target": True},
            "rewrite":   {"needs_binary": True, "needs_target": True},
            # 官方 ida-mcp 的 list_databases / save_database
            "dbs":       {"needs_binary": True},
            "save":      {"needs_binary": True},
        },
    },
    # 第二条 IDA 驱动: idalib 进程内 + ida_domain(400+ 方法)。
    # 与 cli-ida 是**互斥的两条路**, 不是替代关系:
    #   idat -S  -> 经典 idc/ida_*/idautils, 兼容所有版本, 但 import ida_domain 抛
    #               "The IDA library can only be run in a separate process"
    #   idapro  -> ida_domain 全可达(FlowChart/BasicBlock/StringItem/XrefInfo/
    #               PseudocodeFunction/MicroBlockArray 都是结构化对象, 不是字符串),
    #               同一个 PE 实测 2.1s vs idat 3.9s
    # 27 动词 / 35 个回归 case 全绿(tmp/regress_idalib.py)。
    "cli-idalib": {
        "driver": "ida-lib.py",
        "engines": ["ida", "idalib"],
        "timeout": 1800,
        "note": ("idalib in-process (import idapro) + ida_domain structure objects; "
                 "27 verbs; 写动词默认 dry-run, 必须 --apply 才落盘且只改 staging 副本; "
                 "所有动词都先 stage_copy, 因为 IDA MCP 占用的样本 idalib 打不开"),
        "verbs": {
            # 元信息
            "info":      {"needs_binary": True},
            "funcs":     {"needs_binary": True},
            # 指令级
            "disasm":    {"needs_binary": True, "needs_target": True},
            "insns":     {"needs_binary": True},          # 全库扫描, 不要 target
            "operands":  {"needs_binary": True, "needs_target": True},
            # 名字
            "names":     {"needs_binary": True},
            "demangle":  {"needs_binary": True, "needs_target": True},
            # 字符串 / 类型 / 交叉引用
            "strings":   {"needs_binary": True},
            "types":     {"needs_binary": True},
            "xrefs":     {"needs_binary": True, "needs_target": True},
            # 注释 / 条目 / 导入 / 段
            "comments":  {"needs_binary": True},
            "entries":   {"needs_binary": True},
            "imports":   {"needs_binary": True},
            "segments":  {"needs_binary": True},
            # 字节 / 头部 / 控制流
            "bytes":     {"needs_binary": True},
            "heads":     {"needs_binary": True},
            "flowchart": {"needs_binary": True, "needs_target": True},
            # 反编译 / 微码
            "decompile": {"needs_binary": True, "needs_target": True},
            "microcode": {"needs_binary": True, "needs_target": True},
            # 写动词(全部 dry-run 默认)
            "rename":      {"needs_binary": True, "needs_target": True},
            "set-comment": {"needs_binary": True, "needs_target": True},
            "set-type":    {"needs_binary": True, "needs_target": True},
            "patch":       {"needs_binary": True, "needs_target": True},
            # 内部改写: merge/split/unreachable/optlocal/all, 带零边图硬闸门
            "rewrite":     {"needs_binary": True, "needs_target": True},
            "create-func": {"needs_binary": True, "needs_target": True},
            "del-func":    {"needs_binary": True, "needs_target": True},
            # 批处理 / 逃生舱
            "batch":     {"needs_binary": True},
            "script":    {"needs_binary": True, "needs_script": True},
        },
    },
    "cli-ghidra": {
        "driver": "ghidra-batch.py",
        "interpreter": None,   # pyghidra 只在 re-venv 里 -> reexec 自动换解释器
        # ── 2026-12-21 停用 ──────────────────────────────────────────────
        # 同一函数实测：pyghidra 冷启 140 s（换 kuna 核也只降到 138.8 s，
        # 瓶颈在 JVM 启动而非反编译核），而 kuna CLI 0.4 s、zword 0.1 s。
        # 职责已由 cli-kuna（18 verbs，含 crypto/blobs/raw-pcode/unpack）
        # 和 mcp-ghidra-bethington（headless，209 端点）承接。
        # 条目与驱动保留：tmp/gate_*.py 里有 10+ 条门禁依赖它做对照。
        "disabled": True,
        "disabled_reason": ("pyghidra 冷启 ~140 s/函数，被 kuna(0.4 s)+"
                            "zword(0.1 s)+bethington headless 取代；"
                            "`list --all` 可查，gate 仍可 call"),
        "note": "Ghidra headless via pyghidra 3.2.0; 32 verbs; "
                "写动词都包在 startTransaction/endTransaction 里并做回读一致; "
                "run 通过 ~/.claude.json 的 pyghidra-mcp 或 SDK",
        "verbs": {
            # 读：结构
            "funcs": {"needs_binary": True},
            "methods": {"needs_binary": True},
            "search": {"needs_binary": True},
            "decompile": {"needs_binary": True, "needs_target": True},
            "disasm": {"needs_binary": True, "needs_target": True},
            "info": {"needs_binary": True},
            "xrefs": {"needs_binary": True, "needs_target": True},
            "xrefs-from": {"needs_binary": True, "needs_target": True},
            "callees": {"needs_binary": True, "needs_target": True},
            "func-at": {"needs_binary": True, "needs_target": True},
            "imports": {"needs_binary": True},
            "exports": {"needs_binary": True},
            "segments": {"needs_binary": True},
            "strings": {"needs_binary": True},
            "data": {"needs_binary": True},
            "namespaces": {"needs_binary": True},
            "classes": {"needs_binary": True},
            # 2026-12-05: 反编译中间表示 / 类型库 / 指令流
            "ir":        {"needs_binary": True, "needs_target": True},
            "datatypes": {"needs_binary": True},
            "insns":     {"needs_binary": True, "needs_target": True},
            # 读：内存
            "mem-read": {"needs_binary": True, "needs_target": True},
            # 写：注释 / 命名 / 类型
            "comment": {"needs_binary": True, "needs_target": True},
            "rename": {"needs_binary": True, "needs_target": True},
            "rename-var": {"needs_binary": True, "needs_target": True},
            "set-type": {"needs_binary": True, "needs_target": True},
            "prototype": {"needs_binary": True, "needs_target": True},
            "data-edit": {"needs_binary": True, "needs_target": True},
            "type-edit": {"needs_binary": True},
            "func-edit": {"needs_binary": True},
            "bookmark": {"needs_binary": True, "needs_target": True},
            # 批处理 / 逃生
            "batch": {"needs_binary": True},
            "script": {"needs_binary": True, "needs_script": True},
        },
    },
    "cli-bn": {
        "driver": "bn-batch.py",
        "engines": ["binaryninja"],
        "timeout": 1800,
        "note": ("Binary Ninja headless; 36 verbs; ~4 ms/function marginal after a 12.6 s load; "
                 "xrefs/callers/callees 走 BinaryView(bv.get_code_refs / "
                 "get_code_refs_from, 两者形状不对称: 前者给 ReferenceSource, 后者给裸 int)"),
        "verbs": {
            "info":          {"needs_binary": True},
            "funcs":         {"needs_binary": True},
            "decompile":     {"needs_binary": True, "needs_target": True},
            "batch":         {"needs_binary": True},
            "strings":       {"needs_binary": True},
            "data":          {"needs_binary": True},
            "types":         {"needs_binary": True},
            "ssa":           {"needs_binary": True, "needs_target": True},
            "mlil":          {"needs_binary": True, "needs_target": True},
            "report":        {"needs_binary": True, "needs_target": True},
            "script":        {"needs_binary": True, "needs_target": True},
            "xrefs":         {"needs_binary": True, "needs_target": True},
            "callers":       {"needs_binary": True, "needs_target": True},
            "callees":       {"needs_binary": True, "needs_target": True},
            "comment":       {"needs_binary": True},
            "symbol":        {"needs_binary": True},
            "type-edit":     {"needs_binary": True},
            "variable":      {"needs_binary": True, "needs_target": True},
            "section":       {"needs_binary": True},
            "data-edit":     {"needs_binary": True},
            "relocs":        {"needs_binary": True},
            "segments":      {"needs_binary": True},
            "sections":      {"needs_binary": True},
            "mem-read":      {"needs_binary": True, "needs_target": True},
            "stack-layout":  {"needs_binary": True, "needs_target": True},
            "complexity":    {"needs_binary": True, "needs_target": True},
            "calling-conv":  {"needs_binary": True},
            "prototype":     {"needs_binary": True, "needs_target": True},
            "project":       {"needs_binary": True},
            # ── 2026-12-04 全 API 面清点（dump 416+241+193 个方法后取差集）──
            "defuse":        {"needs_binary": True, "needs_target": True},
            "refs-from":     {"needs_binary": True},
            "tags":          {"needs_binary": True},
            "metadata":      {"needs_binary": True},
            "cfg":           {"needs_binary": True, "needs_target": True},
            "expr":          {"needs_binary": True},
            "regval":        {"needs_binary": True, "needs_target": True},
        },
    },
    "cli-jeb": {
        "driver": "jeb-batch.py",
        "engines": ["jeb"],
        "timeout": 1800,
        "note": ("JEB 5.48 headless via custom JebRunner (Launcher's script branch is "
                 "dead code: `if (ow == 4) { if (0 != 0) ... }`); real decompiler path is "
                 "decompileClass(sig, DecompilationContext) + getDecompiledClassText(sig); "
                 "32 verbs incl. the 8 official-MCP gap tools (input/save/add-dex/"
                 "bulk-auto-rename/rename-pseudo-vars/decompiler-events/unpack/analysis) "
                 "plus find-dynamic-library (MCP parity) and emulate (MCP has nothing like it)"),
        "verbs": {
            "version":           {"needs_binary": True},
            "info":              {"needs_binary": True},
            "units":             {"needs_binary": True, "needs_target": True},
            "classes":           {"needs_binary": True, "needs_target": True},
            "manifest":          {"needs_binary": True, "needs_target": True},
            "decompile":         {"needs_binary": True, "needs_target": True},
            "strings":           {"needs_binary": True, "needs_target": True},
            "apk":               {"needs_binary": True, "needs_target": True},
            "script":            {"needs_binary": True, "needs_target": True},
            "xrefs":             {"needs_binary": True, "needs_target": True},
            "comments":          {"needs_binary": True, "needs_target": True},
            "set-comment":       {"needs_binary": True, "needs_target": True},
            "rename":            {"needs_binary": True, "needs_target": True},
            "hierarchy":         {"needs_binary": True, "needs_target": True},
            "fields":            {"needs_binary": True, "needs_target": True},
            "types":             {"needs_binary": True, "needs_target": True},
            "packages":          {"needs_binary": True, "needs_target": True},
            "disasm":            {"needs_binary": True, "needs_target": True},
            "method-info":       {"needs_binary": True, "needs_target": True},
            "overrides":         {"needs_binary": True, "needs_target": True},
            "create-package":    {"needs_binary": True, "needs_target": True},
            "move-to-package":   {"needs_binary": True, "needs_target": True},
            # ── 对齐官方 MCP 的 8 项缺口工具（第 9 项 get_ui_fragment_information
            #    绑定 IGraphicalClientContext，headless 永远不可实现）──
            "input":             {"needs_binary": True, "needs_target": True},
            "save":              {"needs_binary": True, "needs_target": True},
            "add-dex":           {"needs_binary": True},
            "bulk-auto-rename":  {"needs_binary": True},
            "rename-pseudo-vars": {"needs_binary": True, "needs_target": True},
            "decompiler-events": {"needs_binary": True},
            # 对齐官方 MCP find_dynamic_library：APK native 库树里按名字定位
            # ELF unit 并回完整 unit_path（可直接喂给其它以 unit_path 为参的动词）
            "find-dynamic-library": {"needs_binary": True},
            # 主动模拟: EEmulator 驱动目标例程并抓内存写
            "emulate":           {"needs_binary": True, "needs_target": True},
            "unpack":            {"needs_binary": True},
            "analysis":          {"needs_binary": True},
        },
    },
    "cli-jadx": {
        "driver": "jadx-batch.py",
        "engines": ["jadx"],
        "timeout": 1800,
        "note": ("jadx 1.5.6; 30 verbs; CLI 层按产物判 verdict 不信 exit code (84 class errors, exit 1, 5169 files); semantics..packages + manifest/components/resources/resource/smali/app-classes/app-code/main-activity + 5 个 rename + usages/deps/nodes-at/method-detail 全走 jadx.api 的 JVM 内存索引(JadxProbe.class), 是 CLI 拿不到的引用图; rename-variable 用两遍法(code data 必须早于 load()), 单遍 reloadCodeData 无效"),
        "verbs": {
            # version/plugins operate on jadx itself, not on a target file
            "version":   {"needs_binary": False},
            "decompile": {"needs_binary": True},
            "single":    {"needs_binary": True, "needs_target": True},
            "info":      {"needs_binary": True},
            "strings":   {"needs_binary": True},
            "search":    {"needs_binary": True, "needs_target": True},
            "plugins":   {"needs_binary": False},
            "script":    {"needs_binary": True, "needs_script": True},
            # JVM 语义层: 需要 JDK + jadx all.jar, 不落盘产物
            "semantics": {"needs_binary": True},
            "xrefs":     {"needs_binary": True, "needs_target": True},
            "members":   {"needs_binary": True, "needs_target": True},
            "method":    {"needs_binary": True, "needs_target": True},
            "packages":  {"needs_binary": True},
            # 官方 jadx-ai-mcp 的 13 个 GUI-only 工具，全部改走 jadx.api 落地
            "manifest":      {"needs_binary": True},
            "components":    {"needs_binary": True},
            "resources":     {"needs_binary": True},
            "resource":      {"needs_binary": True, "needs_target": True},
            "smali":         {"needs_binary": True, "needs_target": True},
            "app-classes":   {"needs_binary": True},
            "app-code":      {"needs_binary": True},
            "main-activity": {"needs_binary": True},
            "rename-class":    {"needs_binary": True, "needs_target": True},
            "rename-method":   {"needs_binary": True, "needs_target": True},
            "rename-field":    {"needs_binary": True, "needs_target": True},
            "rename-package":  {"needs_binary": True, "needs_target": True},
            "rename-variable": {"needs_binary": True, "needs_target": True},
            # 2026-12-05: jadx.api 深挖出来的 4 个能力（全部走 JadxProbe 的 JVM 索引）
            "usages":        {"needs_binary": True, "needs_target": True},
            "deps":          {"needs_binary": True, "needs_target": True},
            "nodes-at":      {"needs_binary": True, "needs_target": True},
            "method-detail": {"needs_binary": True, "needs_target": True},
        },
    },
    "cli-kuna": {
        "driver": "kuna-batch.py",
        "engines": ["kuna"],
        "timeout": 1800,
        "note": ("kuna 1.1014 (Ghidra 反编译器的 Rust 分支); 20 verbs (2026-12-21 从 8 补齐); "
                 "不要打开项目, SLEIGH 规格编进二进制 —— notepad.exe 单函数 0.30 s vs Ghidra 38.3 s; "
                 "help 走 stderr; 函数名不存在是 rc=1 + 合法 JSON(unknown,不是失败); "
                 "strings 默认 --termination nul,否则 .text 机器码会混进字符串列表; "
                 "crypto/blobs/unpack/raw-pcode/decompile-graph 是此前漏接的差异化能力"),
        "verbs": {
            # version 只问 kuna 自己,不需要目标文件
            "version":   {"needs_binary": False},
            "info":      {"needs_binary": True},
            "functions": {"needs_binary": True},
            "decompile": {"needs_binary": True, "needs_target": True},
            "batch":     {"needs_binary": True},
            "strings":   {"needs_binary": True},
            # xrefs 用 --to/--from,不占位置参数 target
            "xrefs":     {"needs_binary": True},
            "raw":       {"needs_binary": False},
            # ── 2026-12-21 补齐：kuna 有 22 个命令,此前适配器只接了 8 个 ──
            "crypto":         {"needs_binary": True},
            "blobs":          {"needs_binary": True},
            "unpack":         {"needs_binary": True},
            "decompile-all":  {"needs_binary": True},
            "decompile-graph": {"needs_binary": True},
            "fid":            {"needs_binary": True},
            "flirt":          {"needs_binary": True},
            "disassemble":    {"needs_binary": True, "needs_target": True},
            "read":           {"needs_binary": True, "needs_target": True},
            "raw-pcode":      {"needs_binary": True, "needs_target": True},
        },
    },
    "cli-triage": {
        "driver": "triage-batch.py",
        # 这一层不是反编译器, 是「反编译器读完之后干什么」的那一层:
        # capa 判能力 / floss 挖栈与解码串 / die 判壳 / yara 扫规则 /
        # goresym 认 Go / de4dot 认 .NET 混淆 / apk 读清单与 ABI。
        "engines": ["capa", "floss", "diec", "yara-x", "goresym", "de4dot", "aapt2"],
        "timeout": 1800,
        "note": ("9 verbs: version/raw 之外都吃 --binary; "
                 "diec 与 yara 的'没命中'是结论不是失败(capa 对本机样本常 0 命中); "
                 "floss 的 vivisect 后端**非确定性崩溃**(同一 notepad.exe 连跑三次: "
                 "0xC0000005/0/0), 已内置 --retries 3 重试, 全崩才是 unknown; "
                 "floss 的 --only 必须写在 sample **之后**(argparse nargs='+' 会吞掉路径); "
                 "de4dot 对非 .NET 会抛异常且 rc 是 4e9 级无符号, 判 applicable=false; "
                 "goresym 对非 Go 报 'no valid pclntab found' 属正常; "
                 "smali 独立 CLI 本机不可用(3.0.9 是 Android 库版, 无主清单), 用 apktool b 代替"),
        "verbs": {
            # version 只问工具自己, 不需要样本
            "version": {"needs_binary": False},
            "capa":    {"needs_binary": True},
            "floss":   {"needs_binary": True},
            "die":     {"needs_binary": True},
            "yara":    {"needs_binary": True},
            "goresym": {"needs_binary": True},
            "de4dot":  {"needs_binary": True},
            "apk":     {"needs_binary": True},
            "raw":     {"needs_binary": False},
        },
    },
    "cli-android": {
        "driver": "android-batch.py",
        # Android 侧的**流水线**层: apktool 解/重打包闭环 + apksigner 签名判据
        # + adb 真机事实 + frida 运行时。jadx/DECX 只能读已编译产物, 不能产出
        # 可签名的 APK, 也看不到设备上的东西。
        "engines": ["apktool", "apksigner", "aapt2", "adb", "frida"],
        "timeout": 1800,
        "note": ("10 verbs: version/raw 之外 decode/build/sign/verify 吃 <apk|dir>, "
                 "devices/packages/frida-ps 吃设备, manifest 吃 <apk> 或包名; "
                 "decode 的判据是产物(AndroidManifest.xml + smali 数)不是 rc; "
                 "build 产物**必然未签名**(apktool 不签名), verify 会报 applicable=false, "
                 "这是结论不是失败; "
                 "adb devices 空列表=模拟器未开, 记 not-applicable 而非 fail; "
                 "frida-ls-devices 无设备时会**挂死**(实测>60s), 硬超时 20s 后记 unknown; "
                 "smali 独立 CLI 本机不可用, 重打包一律走 apktool b"),
        "verbs": {
            # version 只问工具自己, 不需要样本
            "version":  {"needs_binary": False},
            "decode":   {"needs_binary": True},
            "build":    {"needs_binary": True},
            "sign":     {"needs_binary": True},
            "verify":   {"needs_binary": True},
            "devices":  {"needs_binary": False},
            "packages": {"needs_binary": False},
            "manifest": {"needs_binary": True},
            "frida-ps": {"needs_binary": False},
            "raw":      {"needs_binary": False},
        },
    },
    "cli-angr": {
        "driver": "angr-batch.py",
        # angr 只装在专用 venv 里(angr 10.0.7 / CPython 3.13.14), 不能用系统 python
        "interpreter": os.environ.get(
            "ANGR_PY", r"C:\Users\20484\tools\angr-venv\Scripts\python.exe"),
        "engines": ["angr"],
        "timeout": 1800,
        "note": ("angr 10.0.7; 7 verbs; 唯一能符号执行/约束求解的引擎; "
                 "notepad.exe: 加载 0.1 s + CFGFast 2.8 s -> 891 函数, "
                 "反编译 ~1 s/函数(比 Ghidra 38.3 s 快一个数量级); "
                 "必须用 angr-venv 解释器; Decompiler 对象暴露 llm_refine/"
                 "llm_suggest_* 钩子, MCP 侧没有任何一个暴露这些"),
        "verbs": {
            "version":   {"needs_binary": False},
            "info":      {"needs_binary": True},
            "funcs":     {"needs_binary": True},
            "decompile": {"needs_binary": True, "needs_target": True},
            "batch":     {"needs_binary": True},
            "script":    {"needs_binary": True, "needs_script": True},
            "raw":       {"needs_binary": False},
        },
    },
    "cli-uc": {
        "driver": "uc-batch.py",
        # unicorn 2.1.4 + capstone 5.0.7 + pyelftools 装在系统 D:\python.exe
        "interpreter": os.environ.get("UC_PY", r"D:\python.exe"),
        "engines": ["unicorn"],
        "timeout": 900,
        "note": ("unicorn 2.1.4 的 arm64 模拟器, 6 verbs (list/run/sweep/hunt/plt/sturb); "
                 "存在的理由: JEB EEmulator 无法执行 arm64 的 `mrs xN, "
                 "tpidr_el0`(stack canary 序言), 报 `eval() fails: "
                 "untranslated instruction @ <ea>`; EEmuUtil."
                 "setupGenericThreadLocalStorageInfo 修不了, "
                 "IEEmulatorHooks.evaluateUntranslated 从不被调用, "
                 "JEB 自带的 UnicornEngine 绑定缺 unicorn.dll。"
                 "系统 unicorn 能正确执行 mrs(x8 = tpidr_el0), "
                 "所以真实函数能跑完整(实测 tbEncryptionCipher 在 JEB 下停在第 7 "
                 "条, 这里 35 条跑完并正常返回); 自动把 PLT 外部调用(未重定位的 "
                 "`br x17`)当返回 0 处理, 并自动补未映射读页"),
        "verbs": {
            "list":  {"needs_binary": True},
            "run":   {"needs_binary": True, "needs_target": True},
            "sweep": {"needs_binary": True},
            # 静态筛 + 动态验：把「哪个函数最像解密器」从盲扫变成排序
            "hunt":  {"needs_binary": True},
            # PLT/GOT 反查：bl 0xcXXXX -> 外部符号名（memcpy / av_hmac_*）
            "plt":   {"needs_binary": True},
            # 逐字节 sturb 字符串混淆还原：静态 strings/grep 必然 0 命中
            "sturb": {"needs_binary": True},
        },
    },
}

PASSTHROUGH_FLAGS = {
    "--sturb-min-score": "int",
    "--min-len": "int",
    # 2026-12-04: 6 个新 BN 动词的开关。--il/--ssa/--all 是布尔或枚举型，
    # 必须在这里登记，否则 flags_for() 取交集时会被丢掉（审计 F-04 同因）。
    "--il": "str",
    "--all": "bool",
    "--ssa": "bool",
    "--var": "str",
    "--action": "str",
    "--name": "str",
    "--address": "str",
    "--text": "str",
    "--out": "str",
    "--limit": "int",
    "--filter": "str",
    "--min-len": "int",
    "--min-size": "int",
    "--timeout": "int",
    "--envelope": "flag",
    "--raw": "flag",
    "--keep": "flag",
    "--idat": "str",
    "--jeb": "str",
    "--java": "str",
    "--termination": "str",
    "--section": "str",
    "--encoding": "str",
    "--addr": "flag",
    "--to": "str",
    "--from-addr": "str",
    "--kind": "str",
    "--dmode": "str",
    "--decompiler": "str",
    "--sort": "str",
    # cli-ida / cli-idalib 的 rewrite 用
    "--action-op": "str",
    # cli-uc 专有: 模拟预算 / 追踪深度 / 输入缓冲区
    "--max-insn": "int",
    "--budget": "int",
    "--max-hits": "int",
    "--trace": "int",
    "--at": "str",
    "--plt-grep": "str",
    "--args": "str",
    "--map": "str",
    "--seed": "str",
    # cli-triage 专有: 规则路径 / tag 过滤 / floss 分支选择 / 崩溃重试次数
    "--rules": "str",
    "--tag": "str",
    "--only": "str",
    "--retries": "int",
    # 下面四个在 triage-batch 里是**布尔开关** (与 cli-ida 的 --strings 动词同名,
    # 但语义不同: 这里 --strings 是 GoReSym 的「顺带提取 Go 字符串」)
    "--deep": "flag",
    "--entropy": "flag",
    "--types": "flag",
    "--detect": "flag",
    # triage 的 --strings 是布尔(GoReSym 顺带提字符串), 不是 cli-ida 的 strings 动词
    "--strings": "flag",
    # --- 审计 F-05b/F-04: 下面这些在 BACKEND_FLAGS 里声明过, 却缺 PASSTHROUGH_FLAGS 键,
    # 导致 flags_for() 取交集后永远拿不到 -> schema 宣传可用、实际 100% 不可达。 ---
    # cli-ida
    "--decl": "str",
    "--rename": "str",
    "--bytes": "str",
    "--patch": "flag",
    # cli-bn
    "--script-arg": "str",
    # cli-jadx
    "--threads": "int",
    "--deobf": "flag",
    "--only-exported": "flag",
    "--new-name": "str",
    "--class-name": "str",
    "--signature": "str",
    "--var": "str",
    "--reg": "str",
    "--ssa": "str",
    # cli-jadx nodes-at: 类代码里的字符偏移（0 起始）
    "--position": "str",
    # cli-android
    "--no-src": "flag",
    "--force": "flag",
    # cli-ghidra 新增写动词开关
    "--text": "str",
    "--comment-kind": "str",
    "--name": "str",
    "--var-type": "str",
    "--sig": "str",
    "--address": "str",
    "--data-type": "str",
    "--fields": "str",
    "--length": "int",
    "--action": "str",
    "--category": "str",
    # cli-jadx 剩余 jadx 原生开关
    "--no-res": "flag",
    "--show-bad-code": "flag",
    "--escape-unicode": "flag",
    "--no-imports": "flag",
    "--add-debug-lines": "flag",
    "--mappings": "str",
    "--mappings-mode": "str",
    "--output-format": "str",
    # 多后端共用
    "--name": "str",
    # driver-only 补录(反向核对发现)
    "--kuna": "str",
    "--opt": "flag",
    # cli-idalib(ops/ida-lib.py) 专有 —— 与 ida-batch 的动词表不同, 开关也不同
    "--direction": "str",
    "--count": "str",
    "--apply": "flag",
}

# 每个后端真正接受的 flag —— 审计 finding F-02(cli_backends 报告):
# 旧实现把 PASSTHROUGH_FLAGS 整张表铺给所有后端, 于是 schema 宣传了
# `cli-bn --timeout` / `cli-ghidra --min-len` / `cli-jeb --min-size` 这类
# **驱动根本没有的开关**, 照 schema 传参 100% 失败。
# 这里的每一行都是从对应 driver 的 add_argument 抓出来的(grep '"--' 后人工核对),
# `selfcheck()` 会用词边界正则再对一遍 --help, 不一致就报 drift。
BACKEND_FLAGS = {
    "cli-ida":    ("--out", "--limit", "--filter", "--min-len", "--min-size",
                   "--timeout", "--envelope", "--raw", "--keep", "--idat",
                   "--decl", "--rename", "--bytes", "--patch", "--script-arg"),
    # --timeout **故意不在列**: ghidra-batch 走 `import pyghidra`（jpype 内嵌
    # JVM），Python 侧打不断 JVM 方法 —— 驱动已删掉那个虚设 add_argument。
    # 超时只能由 cli_call(timeout=) kill 进程树。见 2026-12-08 C1-b。
    "cli-ghidra": ("--out", "--limit", "--filter", "--min-size",
                   "--envelope", "--raw", "--keep", "--decompiler",
                   "--script-arg",
                   # 29 动词扩容新增(全部对齐 ghidra-batch.py 的 add_argument)
                   "--text", "--comment-kind", "--name", "--var", "--var-type",
                   "--sig", "--address", "--data-type", "--fields", "--length",
                   "--action", "--category",
                   # 2026-12-05: ir / datatypes 的维度选择
                   "--kind"),
    # 2026-12-05: 这里曾错误地加进 --timeout, 现予撤回。
    # 撤回依据(自检逼出来的): ops/bn-batch.py 全文**没有任何 timeout**,
    # 它用的是 bv.update_analysis_and_wait(), 时限由 BN 内核自己决定,
    # 驱动层没有可传的旋钮。加进 BACKEND_FLAGS 只会让 schema 宣传一个
    # 传上去就被 _argv_for 丢掉的参数 —— 那正是 F-05b, 只不过方向相反。
    #
    # 388 s 的真因不是缺 --timeout, 而是 BN 的 noted "~4 ms/function marginal
    # after a 12.6 s load" 只对 PE 成立; 一个 1.4 MB 的 .so 里 strings 要
    # 遍历全部分析结果。可行的手段是收窄工作集(--min-len / --limit)或改异步,
    # 不是假装能调超时。
    "cli-bn":     ("--out", "--limit", "--filter", "--min-len", "--min-size",
                   "--var", "--ssa", "--il", "--all", "--action", "--name",
                   "--address", "--text",
                   "--envelope", "--raw", "--script-arg"),
    # cli-idalib: 逐条对齐 ops/ida-lib.py 的 add_argument 实况。
    # 与 cli-ida 的关键差异: **没有 --min-size / --idat / --decl / --patch(flag)**
    # (ida-lib 的 patch 是动词不是开关), 多了 --direction / --count / --apply。
    "cli-idalib": ("--out", "--limit", "--filter", "--min-len",
                   "--timeout", "--envelope", "--raw", "--keep", "--script-arg",
                   "--direction", "--length", "--count", "--new-name", "--name",
                   "--text", "--sig", "--bytes", "--apply"),
    "cli-jadx":   ("--out", "--limit", "--filter", "--min-len", "--threads", "--deobf",
                   "--kind", "--only-exported", "--new-name", "--class-name",
                   "--signature", "--var", "--reg", "--ssa", "--name",
                   "--position",
                   "--script-arg", "--no-src", "--no-res", "--show-bad-code",
                   "--escape-unicode", "--no-imports", "--add-debug-lines",
                   "--mappings", "--mappings-mode", "--output-format",
                   "--timeout", "--envelope", "--raw"),
    "cli-jeb":    ("--out", "--limit", "--filter", "--min-len",
                   "--timeout", "--envelope", "--raw", "--jeb", "--java",
                   "--script-arg"),
    "cli-kuna":   ("--out", "--limit", "--filter", "--min-len", "--min-size",
                   "--timeout", "--envelope", "--raw",
                   "--termination", "--section", "--encoding",
                   "--addr", "--to", "--from-addr", "--kind", "--dmode",
                   "--kuna", "--opt"),
    "cli-angr":   ("--out", "--limit", "--filter", "--min-size",
                   "--timeout", "--envelope", "--raw", "--sort", "--script-arg"),
    # 逐条对齐 triage-batch.py 的 add_argument 实况:
    #   --rules/--tag (capa,yara)  --only/--min-len/--retries (floss)
    #   --deep/--entropy (diec)    --strings/--types (goresym)
    #   --detect/--out (de4dot)    --limit/--envelope/--raw/--timeout (共用)
    # 没有 --filter/--min-size/--keep: triage-batch 不认, 宣传了就是假 schema
    "cli-triage": ("--out", "--limit", "--min-len", "--timeout",
                   "--envelope", "--raw",
                   "--rules", "--tag", "--only", "--retries",
                   "--deep", "--entropy", "--strings", "--types", "--detect"),
    "cli-android": ("--out", "--limit", "--filter", "--timeout",
                    "--envelope", "--raw", "--no-src", "--force"),
    # uc-batch.py 的三个子命令共用: --max-insn/--budget/--max-hits/--trace
    # 是模拟器专属, --args/--map/--seed 用来喂输入缓冲区
    # --timeout **故意不在列**: unicorn 是进程内库，emu_start 在单个 C 调用里
    # 跑到预算耗尽，Python 侧无位置检查 deadline。真实执行边界是
    # --max-insn / --budget，真实超时守门人是 cli_call(timeout=)。
    "cli-uc": ("--out", "--limit", "--filter",
               "--envelope", "--raw",
               "--max-insn", "--budget", "--max-hits", "--trace",
               "--args", "--map", "--seed",
               "--at", "--plt-grep", "--sturb-min-score", "--min-len"),
}

# backtick-free helper: 这两个是 driver 自己的开关, 不进 PASSTHROUGH 表
_EXTRA_FLAG_ARG = ("--kuna", "--idat", "--jeb", "--java")


def flags_for(name):
    """该后端真正接受的 flag 列表(按 PASSTHROUGH_FLAGS 顺序, 保证 argv 稳定)。"""
    allowed = set(BACKEND_FLAGS.get(name, ()))
    return [(f, k) for f, k in PASSTHROUGH_FLAGS.items() if f in allowed]


def driver_path(name):
    return os.path.join(HERE, CLI_BACKENDS[name]["driver"])


def interpreter_for(name):
    return CLI_BACKENDS[name].get("interpreter") or PY


def cli_tools(name):
    if name not in CLI_BACKENDS:
        raise KeyError(name)
    return list(CLI_BACKENDS[name]["verbs"])


def cli_schema(name, verb):
    spec = CLI_BACKENDS[name]["verbs"].get(verb)
    if spec is None:
        raise KeyError("%s.%s" % (name, verb))
    props = {}
    required = []
    if spec.get("needs_binary", True):
        props["binary"] = {"type": "string", "description": "target file path"}
        required.append("binary")
    if spec.get("needs_target"):
        props["target"] = {"type": "string", "description": "function name or 0x address"}
        required.append("target")
    if spec.get("needs_script"):
        props["script"] = {"type": "string", "description": "user script path"}
        required.append("script")
    for flag, kind in flags_for(name):
        key = flag.lstrip("-").replace("-", "_")
        props[key] = {"type": "boolean" if kind == "flag" else
                             "integer" if kind == "int" else "string"}
    if spec.get("needs_script"):
        props["script_arg"] = {"type": "array", "items": {"type": "string"}}
    return {"type": "object", "properties": props, "required": required,
            "additionalProperties": False}


def _argv_for(name, verb, args):
    spec = CLI_BACKENDS[name]["verbs"].get(verb)
    if spec is None:
        raise KeyError("%s.%s" % (name, verb))

    argv = [interpreter_for(name), driver_path(name), verb]
    binary = args.get("binary") or ""
    target = args.get("target") or args.get("script") or ""

    if spec.get("needs_binary", True):
        if not binary:
            raise ValueError("%s.%s needs binary" % (name, verb))
        argv.append(binary)
    if target:
        argv.append(target)

    allowed = flags_for(name)
    allowed_keys = {f.lstrip("-").replace("-", "_") for f, _ in allowed}
    for key in args:
        if key in ("binary", "target", "script", "script_arg", "extra"):
            continue
        # `audit` 是聚合器自己的后处理开关 (见 cli_call 的 funcs_audit),
        # 不是驱动的 flag —— 透传下去会被 schema 校验当非法参数拒掉,
        # 把整个调用打成 usage error。实测 2026-12-07: 加 audit:true 后
        # bn funcs 直接 99.8 s 超时 + 三个 P1 判据全红。
        if key == "audit":
            continue
        if key not in allowed_keys:
            raise ValueError("%s does not take %r; accepted: %s"
                             % (name, key, ", ".join(sorted(allowed_keys)) or "(none)"))

    # ── 默认打开证据信封 ────────────────────────────────────────────────
    #
    # 2026-12-06 实测：`cli_backends.py call cli-triage die '{...}'` 返回
    # `verdict: None`，而同一个驱动直调时明明给了 `verdict=pass`。
    # 原因是 `--envelope` 只有调用方显式传 `envelope: true` 才发，所以
    # 聚合器默认拿到的是**裸 payload** —— 里面有 filetype、有 counts，
    # 就是没有 verdict。
    #
    # 这个缺口比它看起来严重：聚合器存在的全部意义就是「把 N 个子工具的输出
    # 归一成同一个判据」。默认拿不到判据，等于调用方必须自己知道每个驱动
    # 有没有信封、字段长什么样 —— 那就退化成拼命令行了。
    #
    # 所以改成：驱动支持 `--envelope` 且调用方**没有显式否决**时就默认发。
    # 否决方式是把 `envelope` 传成 False（不是不传），这样「我要裸 payload」
    # 仍然可表达，但必须是主动的选择。
    eff = dict(args)
    if "--envelope" in dict(allowed) and "envelope" not in eff:
        eff["envelope"] = True

    for flag, kind in allowed:
        key = flag.lstrip("-").replace("-", "_")
        # `--script-arg` 由下面的 needs_script 段统一发(那里支持 list 形态),
        # 通用循环必须跳过它, 否则会发两次(实测 `script x.exe p.py --script-arg a --script-arg a`)。
        if flag == "--script-arg":
            continue
        if key not in eff or eff[key] is None or eff[key] == "":
            continue
        # `0` 是合法值(--limit 0 / --min-size 0),旧实现用
        # `in (None, "", False)` 会把它当未设置吞掉(审计 F-05)。
        if kind == "flag" and not eff[key]:
            continue
        val = eff[key]
        if kind == "flag":
            argv.append(flag)
        else:
            argv.extend([flag, str(val)])

    if spec.get("needs_script"):
        sa = args.get("script_arg")
        if sa is None or sa == "":
            sas = []
        elif isinstance(sa, (list, tuple)):
            sas = list(sa)
        else:
            sas = [sa]
        for kv in sas:
            argv.extend(["--script-arg", str(kv)])

    # `raw` 是「`--` 之后的参数原样透传」。驱动侧现在把没有 `--` 的 raw 判成
    # 用法错(kuna 会静默跑成 `kuna notepad.exe` 再返回 0)。适配器必须补上
    # 这个分隔符, 否则修好驱动就等于打断 cli-kuna/cli-angr 的 raw 动词。
    if verb == "raw":
        argv.append("--")
        for item in (args.get("extra") or []):
            argv.append(str(item))

    return argv


def _fail(name, verb, stage, error, **extra):
    """统一构造「调用没走完成功路径」的返回体。

    `verdict` 必须是**每一条**返回路径都有的键 —— 契约是「调用方可按 verdict
    门控」（cli_backends 的 ok/verdict 双轨设计）。原先 4 条提前返回
    （usage / timeout / spawn×2）全都没有 verdict 键，只有正常路径 out 里有，
    于是调用方在异常路径上 `if r["verdict"] == "fail"` 直接 KeyError，
    或者 `if r.get("verdict")` 恒假、把超时当成"没超时"。
    实测：gate_heavy_timeout 的 C3 判据拿到
        keys=['argv','backend','error','ok','partial','partial_stderr_bytes',
              'partial_stdout_bytes','stage','stderr_tail','tool']
    没有 verdict。

    失败路径一律 `verdict="fail"`（不是 "partial"/unknown）：
    这是**聚合层自己**没能完成调用，不是被测对象的性质。被测对象的
    "前提没建立" 由 driver 的 recli 信封给 partial，两者不能混。
    超时在语义上确实是"不确定"，但寄存器契约优先 —— 需要区分时看 `stage`。
    """
    out = {"ok": False, "stage": stage, "backend": name, "tool": verb,
           "verdict": "fail", "error": error}
    out.update(extra)
    return out


def cli_call(name, verb, args=None, timeout=None):
    """Run one CLI call. Failure shape matches stack_mcp's convention."""
    args = args or {}
    try:
        argv = _argv_for(name, verb, args)
    except (KeyError, ValueError) as exc:
        return _fail(name, verb, "usage", str(exc))

    to = int(timeout or CLI_BACKENDS[name].get("timeout") or 1800)
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    try:
        # 不传 text/encoding: 拿字节后用 _decode 走 utf-8 -> cp936 -> latin-1,
        # 免得本地化中文被 utf-8-replace 成 U+FFFD(审计: 8/10 份报告命中)。
        p = subprocess.run(argv, capture_output=True, stdin=subprocess.DEVNULL,
                           timeout=to, env=env, cwd=ROOT)
    except subprocess.TimeoutExpired as exc:
        # 超时不是"什么都没发生"。subprocess.run 在抛 TimeoutExpired 时
        # **已经捕获了子进程到那一刻为止的 stdout/stderr**(实测: exc.output
        # 与 exc.stderr 都非 None)。旧实现直接 return, 把这份部分证据全丢了 ——
        # 66.8 MB 的 ACE-Base64.dll 跑 cli-bn info 超时 300s 时, 调用方拿到的是
        # `{"stage":"timeout","stderr_tail":""}`, 无从判断它是"卡在分析"还是
        # "卡在读文件", 更看不出子进程已经吐了多少东西。
        # 现在把部分输出带出去, 并显式标注"这是部分证据, 不是完整结论"。
        partial_out = _decode(exc.output or b"")
        partial_err = _decode(exc.stderr or b"")
        tail = [ln for ln in partial_err.splitlines() if ln.strip()]
        out = _fail(name, verb, "timeout", "exceeded %ss" % to, argv=argv,
                    partial=True,
                    partial_stdout_bytes=len(exc.output or b""),
                    partial_stderr_bytes=len(exc.stderr or b""),
                    stderr_tail="\n".join(tail[-8:]))
        # 部分 stdout 里若已经有一个完整 JSON 信封, 那是有价值的证据 ——
        # 但必须标明它来自超时前的输出, 不能冒充完整结果。
        body = partial_out.strip()
        if body:
            try:
                out["partial_json"] = json.loads(body)
            except ValueError:
                out["partial_stdout_tail"] = body[-800:]
        return out
    except FileNotFoundError as exc:
        return _fail(name, verb, "spawn", "not found: %s" % exc, argv=argv)
    except OSError as exc:
        return _fail(name, verb, "spawn", str(exc), argv=argv)

    out_text = _decode(p.stdout)
    err_text = _decode(p.stderr)

    parsed = None
    body = out_text.strip()
    if body:
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None

    err_lines = [ln for ln in err_text.splitlines() if ln.strip()]

    # Exit code is NOT the verdict (core lesson of this stack).
    #
    # 两种形状都要认:
    #   1) 证据信封(recli.Evidence.envelope, recli.py:304-328)是**扁平**的 ——
    #      `verdict` 与 evidence_id/assertions 同级, 没有 "envelope" 包装键。
    #      driver 已经把 payload.error 折算成断言(通常是 assert_unknown -> partial),
    #      所以**有信封就只信信封的 verdict**, 不再回头把 payload.error 当致命错误:
    #      否则 ghidra-batch.py:179 的 imports 降级(信封 pass)会被误判成失败。
    #   2) 没有信封(不传 --envelope)时保持旧行为: fatal/error 即失败。
    #
    # 认信封不能只看"有没有 verdict 键" —— 普通 driver payload 也可能带同名键
    # (例如某个 verb 自己输出 verdict 字段), 那样会把旧行为悄悄改掉。
    # 判据: `verdict` 值必须是三态之一, 且同时具备信封特征键之一。
    _VERDICTS = ("pass", "fail", "partial")
    _ENV_MARKS = ("evidence_id", "assertions", "caps", "limitations", "authority")

    def _looks_like_envelope(d):
        return (isinstance(d, dict)
                and d.get("verdict") in _VERDICTS
                and any(k in d for k in _ENV_MARKS))

    ok = parsed is not None
    verdict = None
    detail = None
    if ok and isinstance(parsed, dict):
        if _looks_like_envelope(parsed):
            env_obj = parsed
        else:
            candidate = parsed.get("envelope")
            env_obj = candidate if _looks_like_envelope(candidate) else None
        if env_obj is not None:
            verdict = env_obj.get("verdict")
        inner = env_obj.get("payload") if isinstance(env_obj, dict) else None
        # 诊断信息: 即使信封的 verdict 说了算, 也把 driver 记的原因带出来。
        for obj in (parsed, env_obj, inner):
            if isinstance(obj, dict) and (obj.get("fatal") or obj.get("error")):
                detail = detail or str(obj.get("fatal") or obj.get("error"))
        if verdict is None:
            # 无信封: 沿用旧判据(原文行为, 不动)。
            if detail:
                ok = False
        elif verdict in ("fail", "partial"):
            # partial = "前提没建立", 不是成功, 但要与 fail 分开报(out["verdict"])。
            ok = False
            detail = detail or "envelope verdict=%s" % verdict

    out = {
        "ok": ok,
        "backend": name,
        "tool": verb,
        "verdict": verdict,
        "exit": p.returncode,
        "json": parsed,
        # `p.stdout` 是 **bytes**（subprocess.run 未传 text/encoding）。
        # 旧代码把它原样放进 out["stdout"]，于是只要驱动输出不是 JSON
        # （parsed is None —— 恰好是**最需要看原文**的那条路径），
        # main() 的 json.dumps 就抛
        #   TypeError: Object of type bytes is not JSON serializable
        # 整条 stdout 变成 Python traceback，调用方拿到非法 JSON。
        # 2026-12-08 实测触发点：cli-ghidra funcs 在 576 MB 的
        # GameAssembly.dll 上（tmp/gh_gam_funcs.json 里就是那段 traceback），
        # 导致 gate_ghidra_hard.py:436 在 json.loads 处中断，
        # G9–G12 一整段判据全没跑成。
        # 这里必须走 out_text（已经过 _decode 的 str），不是 raw bytes。
        "stdout": out_text if parsed is None else None,
        "stdout_bytes": len(p.stdout or b""),
        "stderr_tail": "\n".join(err_lines[-8:]),
        "argv": argv,
    }
    # stack_mcp.py:412 在 ok=False 时丢弃 json, 所以必须把原因外提, 否则无法诊断。
    if not ok and detail:
        out["error"] = detail

    # ── 函数表交叉核对 (2026-12-07) ────────────────────────────────────
    # 动机: ACE-BASE.sys (腾讯 ACE 反作弊内核驱动) 上三个后端对同一文件给出
    # 3348 / 3545 / 9487 三个「确定」的函数总数, 全部 verdict=pass、
    # truncated=false。用 PE 的 .pdata (链接器写入的权威函数边界) +
    # 真实 call/jmp 目标做 ground truth, 实测:
    #     ghidra 3348  孤儿 56   (1.7%)
    #     ida    3545  孤儿 260  (7.3%)
    #     bn     9487  孤儿 6163 (65.0%)  <- 6010 个在 .tvm0 加密段里
    # BN 在 .tvm0 报的「函数」相邻入口间距 1-3 字节, 入口反汇编是
    # iretd / stosd / adc al,0x88 —— 那是在对加密数据猜, 不是反汇编。
    #
    # 为什么默认关: 反汇编 .pdata 里每个函数体取 call 目标要 3.9-5.3 秒
    # (putty.exe 2430 个函数 3.86 s / ACE-BASE.sys 2737 个 5.28 s), 而
    # funcs 本身对小样本只要几百毫秒 —— 把它强加在每次调用上是 10 倍代价
    # 换一个多数样本用不上的检查。所以只在显式要求时跑:
    #     args={"binary": ..., "audit": true}
    # by_section 已在三个驱动里常开 (那是零成本的), 它足以让人看出
    # 「某个段被报了很多函数」; 这个审计回答的是更尖锐的
    # 「那些函数到底存不存在」。
    if verb == "funcs" and ok and args.get("audit"):
        try:
            out["funcs_audit"] = _audit_funcs_against_pdata(
                args.get("binary") or args.get("path"), parsed)
        except Exception as exc:      # 核对失败不能把主结果搞坏
            out["funcs_audit"] = {"applied": False, "reason": "audit error: %s" % exc}
    return out


def _audit_funcs_against_pdata(path, parsed):
    """用 PE 的 .pdata + 真实 call 目标核对 funcs 结果。

    只在 PE 且确实有 .pdata 时生效 —— ELF/Mach-O/无 pdata 的 PE 返回
    applied=False 并说明原因, 不当成失败。全部用已装的 pefile/capstone,
    不引入新依赖, 也不调用任何后端。
    """
    if not path or not os.path.isfile(path):
        return {"applied": False, "reason": "no readable binary path"}
    try:
        import pefile
    except ImportError:
        return {"applied": False, "reason": "pefile unavailable"}
    try:
        pe = pefile.PE(path, fast_load=True)
    except Exception as exc:
        return {"applied": False, "reason": "not a PE: %s" % exc}

    payload = ((parsed or {}).get("payload") or {})
    rows = payload.get("functions") or []
    if not rows:
        return {"applied": False, "reason": "no function rows in payload"}

    IB = pe.OPTIONAL_HEADER.ImageBase
    img = pe.OPTIONAL_HEADER.SizeOfImage
    pd = None
    for s in pe.sections:
        if s.Name.rstrip(b"\x00") == b".pdata":
            pd = s
            break
    if pd is None or pd.SizeOfRawData < 12:
        return {"applied": False,
                "reason": "no .pdata (only x64 SEH-registered code is checkable)"}

    raw = open(path, "rb").read()
    blob = raw[pd.PointerToRawData: pd.PointerToRawData + pd.SizeOfRawData]
    starts = set()
    for i in range(0, len(blob) - 11, 12):
        b, e, _u = struct.unpack_from("<III", blob, i)
        if (b == 0 and e == 0) or e <= b:
            continue
        starts.add(IB + b)
    if not starts:
        return {"applied": False, "reason": ".pdata has no valid entries"}

    # 真实 call/jmp 目标: 只在权威函数边界内反汇编, 避免逐字节扫 e8/e9
    # (4 MB 可执行段上会造出上万条假目标 —— 第一版 gate 就是这么错的)。
    #
    # 两处性能修正（2026-12-13 实测，都是为了 P8b 那条计时判据真的能过）：
    #  1. `disasm_lite` 而不是 `disasm`。后者每条指令都构造一个 capstone
    #     Python 对象（`cs_insn.__init__` → `copy_ctypes`），在本样本 392 万条
    #     指令上是 **8.26 s**，而 `disasm_lite` 只回 `(addr, size, mnemonic,
    #     op_str)` 元组，同样 392 万条 / 同样 210115 个命中，只要 **3.14 s**。
    #     两者结果逐条相同 —— 这不是"用精度换速度"。
    #  2. 段查找移出循环。原来对每个目标地址线性扫 `sect_ranges` 找所在段，
    #     每轮 2 次，2737 个函数 → 上万次区间比较，全在白跑。
    call_t = set()
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        sect_ranges = []
        for s in pe.sections:
            if s.Characteristics & 0x20000000:
                sect_ranges.append((IB + s.VirtualAddress,
                                    IB + s.VirtualAddress + s.SizeOfRawData,
                                    s.PointerToRawData))
        # 先把每个 .pdata 起始地址解析成 (va, 文件偏移, 可读长度) 三元组。
        # 这一步本来就是每函数一次，但原来写成两层嵌套线性查找，且长度与
        # 偏移各扫一遍；合并成一次扫描。
        jobs = []
        for a in starts:
            for lo, hi, rp in sect_ranges:
                if lo <= a < hi:
                    ln = min(hi - a, 0x1000)   # 每函数最多看 4 KB
                    if ln > 0:
                        jobs.append((a, rp + (a - lo), ln))
                    break
        for a, off, ln in jobs:
            for _addr, _size, mne, ops in md.disasm_lite(raw[off:off + ln], a):
                if (mne == "call" or mne == "jmp") and ops.startswith("0x"):
                    try:
                        t = int(ops, 16)
                    except ValueError:
                        continue
                    if IB <= t < IB + img:
                        call_t.add(t)
    except Exception:
        call_t = set()

    eas = [r.get("ea") for r in rows if isinstance(r.get("ea"), int)]
    orphan = [x for x in eas if x not in starts and x not in call_t]
    # 段归属: 孤儿集中在哪个段 —— .tvm0 这种没有 unwind 信息的加密/虚拟化段
    def _sect(x):
        for s in pe.sections:
            if IB + s.VirtualAddress <= x < IB + s.VirtualAddress + s.SizeOfRawData:
                return s.Name.rstrip(b"\x00").decode() or "?"
        return "?"
    from collections import Counter
    oc = Counter(_sect(x) for x in orphan)
    pct = 100.0 * len(orphan) / max(1, len(eas))
    return {
        "applied": True,
        "pdata_functions": len(starts),
        "call_targets": len(call_t),
        "rows": len(eas),
        "registered": sum(1 for x in eas if x in starts),
        "orphan": len(orphan),
        "orphan_pct": round(pct, 1),
        # 阈值取 15%: ghidra 1.7% / ida 7.3% 属正常识别差异,
        # bn 的 65% 才是结构性问题。15% 给正常工具留足余量。
        "suspect": pct >= 15.0,
        "orphan_by_section": dict(oc.most_common(5)),
        # basis 用纯 ASCII: 这个字段会穿过 cli_backends 自己的 _decode
        # (utf-8 -> cp936 -> latin-1), 中文与 "∪" 会被打坏成 mojibake。
        "basis": ".pdata RUNTIME_FUNCTION OR real call/jmp target",
    }


def _driver_verbs(src):
    """从驱动源码里取出模块顶层 `VERBS = (...)` 的字符串常量列表。

    为什么不用正则: 审计 F-02 指出 `^VERBS\\s*=\\s*\\(([^)]*)\\)` 会被
    **注释里的英文右括号**截断 —— jeb-batch.py 的 VERBS 元组中段有一行
    `# ── 代码面(需下钻 ICodeUnit) ──`, 于是只解析出 9 个动词(实际 30 个),
    制造 21 条假阳性, 让 selfcheck 这张"体检表"本身不可信。
    ast 只认真正的语法结构, 注释不参与。
    """
    try:
        tree = _ast.parse(src)
    except SyntaxError:
        return None
    for node in tree.body:
        if not isinstance(node, _ast.Assign):
            continue
        names = [t.id for t in node.targets if isinstance(t, _ast.Name)]
        if "VERBS" not in names:
            continue
        if isinstance(node.value, (_ast.Tuple, _ast.List)):
            out = []
            for el in node.value.elts:
                if isinstance(el, _ast.Constant) and isinstance(el.value, str):
                    out.append(el.value)
            return out
    return None


def selfcheck():
    """Catch drift between this ledger and the drivers' actual VERBS / flags.

    旧实现用 `'"%s"' % v in src` 做**子串搜索**,既假阴性也假阳性(审计 F-06:
    注释里提到动词就算命中,`decompile` 会命中 `decompile-all`)。
    现在:
      · 动词: 在 driver 源码里找 `VERBS = (...)` 那一行,按元组字面量比对
      · flag: 用**词边界正则**匹配 `--help` 输出里的独立词元
    """
    out = {}
    for name, spec in CLI_BACKENDS.items():
        path = driver_path(name)
        entry = {"driver": path, "exists": os.path.isfile(path)}
        if not entry["exists"]:
            entry["error"] = "driver missing"
            out[name] = entry
            continue
        try:
            src = open(path, encoding="utf-8").read()
        except OSError as exc:
            entry["error"] = str(exc)
            out[name] = entry
            continue

        declared = sorted(spec["verbs"])
        actual = _driver_verbs(src)
        if actual is not None:
            entry["missing_in_driver"] = sorted(set(declared) - set(actual))
            entry["extra_in_driver"] = sorted(set(actual) - set(declared))
        else:
            entry["missing_in_driver"] = None
            entry["extra_in_driver"] = None
            entry["verbs_note"] = "VERBS tuple not found in driver source"

        # flag 校验:只拿驱动源码里的 add_argument 字面量做集合比对,
        # 不去跑 --help(跑一次要几十秒,而且 kuna 的 help 走 stderr)。
        src_flags = set(re.findall(r'"(--[a-z][a-z0-9-]*)"', src))
        want = {f for f, _ in flags_for(name)}
        entry["flags_declared"] = sorted(want)
        entry["flags_missing_in_driver"] = sorted(want - src_flags)

        # 2026-12-05 补盲区(审计 F-05b 在本轮复发 3 次):
        # BACKEND_FLAGS 声明了、驱动也真实现了, 但 PASSTHROUGH_FLAGS 里没有键
        # -> flags_for() 取交集时被丢掉 -> schema 宣传可用、实际 100% 不可达。
        # 上面两行检查都看不见这一层: 前者查驱动源码, 后者查交集结果。
        # 唯一能抓到它的是"BACKEND_FLAGS 减去 PASSTHROUGH_FLAGS"这个差集。
        in_backend = set(BACKEND_FLAGS.get(name, ()))
        entry["flags_declared_but_unreachable"] = sorted(
            in_backend - set(PASSTHROUGH_FLAGS))

        # 2026-12-05 再补一个盲区(cli-bn 的 --timeout 就是这样漏的):
        # **驱动实现了 add_argument、PASSTHROUGH_FLAGS 也有键, 但 BACKEND_FLAGS
        # 没声明**。这时 flags_for() 取交集同样把它丢掉 —— 与上面那个差集方向相反,
        # 所以上面的检查抓不到。实测后果: 1.4 MB 的 .so 跑 bn strings 要 388 s,
        # 调用方把 --timeout 传上去会被 _argv_for 以 "does not take 'timeout'" 拒掉
        # (或被静默丢弃), 只能吃驱动默认值, 最后表现为网关侧 "Request timed out"。
        #
        # 只报"驱动有、两边白名单都没有"的 flag, 不重复报已知的 unreachable。
        in_passthrough = set(PASSTHROUGH_FLAGS)
        entry["flags_in_driver_but_undeclared"] = sorted(
            (src_flags & in_passthrough) - in_backend)


        # 双向都要一致: 注册表少声明(missing) 与 驱动多出未声明(extra) 都是漂移。
        # 旧实现漏了 extra_in_driver, 于是"驱动有 30 个动词但注册表只记 9 个"
        # 这样的严重不同步仍然报 consistent=True。
        #
        # 反驳审计 agent-23 追出第二层: 解析失败时 missing/extra 都被赋成 None,
        # 而 `not None` 为 True, 于是**零动词证据也报 consistent=True** —— 自证
        # 的假阳性原样保留。必须先要求 actual is not None 才谈一致。
        entry["consistent"] = (actual is not None
                               and not entry.get("missing_in_driver")
                               and not entry.get("extra_in_driver")
                               and not entry["flags_missing_in_driver"]
                               and not entry["flags_declared_but_unreachable"])
        out[name] = entry
    return out


if __name__ == "__main__":
    argv = sys.argv[1:]
    arg = argv[0] if argv else ""

    if arg == "selfcheck":
        print(json.dumps(selfcheck(), ensure_ascii=False, indent=2))
        sys.exit(0)

    if arg == "list":
        # 默认给「后端 -> 动词」，`-v` 带上驱动名/超时/是否需 GUI。
        # `disabled: True` 的后端不进可用面（2026-12-21：cli-ghidra 被
        # bethington headless Ghidra + kuna + zword 取代 —— pyghidra 每次
        # 冷启 140 s，同一函数 kuna 0.4 s / zword 0.1 s）。代码与 gate 依赖
        # 仍在，所以保留条目而不是删除；要查它们用 `list --all`。
        show_all = "--all" in argv
        visible = {k: v for k, v in CLI_BACKENDS.items()
                   if show_all or not v.get("disabled")}
        if "-v" in argv:
            out = {}
            for k in visible:
                b = visible[k]
                out[k] = {"driver": b["driver"],
                          "timeout": b.get("timeout"),
                          "note": b.get("note", ""),
                          "verbs": list(b["verbs"])}
                if b.get("disabled"):
                    out[k]["disabled"] = True
                    out[k]["disabled_reason"] = b.get("disabled_reason", "")
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            print(json.dumps({k: list(visible[k]["verbs"])
                              for k in visible},
                             ensure_ascii=False, indent=2))
        sys.exit(0)

    if arg == "schema":
        # schema <backend> [verb]  —— 不带 verb 时列出该后端全部 verb 的 schema
        if len(argv) < 2:
            sys.stderr.write("用法: cli_backends.py schema <backend> [verb]\n")
            sys.exit(3)
        name = argv[1]
        if name not in CLI_BACKENDS:
            sys.stderr.write("未知后端 %r；可选: %s\n"
                             % (name, ", ".join(CLI_BACKENDS)))
            sys.exit(3)
        if len(argv) >= 3:
            print(json.dumps(cli_schema(name, argv[2]),
                             ensure_ascii=False, indent=2))
        else:
            print(json.dumps({v: cli_schema(name, v)
                              for v in CLI_BACKENDS[name]["verbs"]},
                             ensure_ascii=False, indent=2))
        sys.exit(0)

    if arg == "call":
        # call <backend> <verb> '<json>' [--timeout N] [--envelope]
        if len(argv) < 3:
            sys.stderr.write("用法: cli_backends.py call <backend> <verb> "
                             "'<json args>' [--envelope] [--timeout N]\n")
            sys.exit(3)
        name, verb = argv[1], argv[2]
        raw_args = argv[3] if len(argv) > 3 and not argv[3].startswith("-") else "{}"
        try:
            args = json.loads(raw_args) if raw_args.strip() else {}
        except ValueError as exc:
            sys.stderr.write("参数不是合法 JSON: %s\n" % exc)
            sys.exit(3)
        if not isinstance(args, dict):
            sys.stderr.write("参数必须是 JSON 对象\n")
            sys.exit(3)
        if "--envelope" in argv:
            args["envelope"] = True
        to = None
        if "--timeout" in argv:
            i = argv.index("--timeout")
            if i + 1 < len(argv):
                to = int(argv[i + 1])
        res = cli_call(name, verb, args, timeout=to)
        # default=_json_default: 兜底的是**形状**问题，不是这一次的 bytes。
        # 2026-12-08 那次崩溃的直接修法是 out["stdout"] 改走 out_text，
        # 但驱动 payload 是任意 JSON，任何一个新动词都可能塞进 set / bytes /
        # Path 之类的非 JSON 类型 —— 而失败代价是**整条输出变成 traceback**，
        # 连已经算好的 verdict/argv 都一起丢掉。宁可把那个值降级成
        # "<bytes 37>" 这种可读字符串让上层看得见，也不能让聚合器自己死。
        print(json.dumps(res, ensure_ascii=False, indent=2,
                         default=_json_default))
        # 退出码跟 verdict，不跟子进程 rc —— 这是本栈的核心约定。
        sys.exit(0 if res.get("ok") else 1)

    print(__doc__)
    sys.stderr.write(
        "\n子命令:\n"
        "  list [-v]                          后端 -> 动词（-v 带驱动/超时）\n"
        "  schema <backend> [verb]            该动词的 inputSchema\n"
        "  call <backend> <verb> '<json>'     执行一次\n"
        "  selfcheck                          注册表与驱动源码的一致性\n")
    sys.exit(3 if arg else 0)
