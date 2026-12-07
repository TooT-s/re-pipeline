#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
headless jadx 驱动 —— 把 jadx CLI 的宽选项面收敛成 8 个动词 + 产物自证。

为什么要有这一层
----------------
`jadx.bat` 本身是个**批处理壳**,它能做的事比 MCP 侧暴露的多得多,
但直接调用有三个硬问题:

1. **退出码不可信**:实测 5169 个 .java 产出、46 MB 成功产物,
   进程却因为 84 个类反编译失败返回 **exit 1**。直接拿 exit code 判定
   成功/失败会把一次成功的全量反编译当失败。
2. **布尔赋值不支持**:`--no-src=false` 直接报
   `ERROR - Incorrect arguments: Unknown option: --no-src=false` —— 不能靠
   "把 flag 和值拼起来"控制开关,只能有/无。
3. **stdout 混入第三方日志**:jadx 侧插件会打
   `[jexray-bridge] Ghidra version: 12.2 / listening on http://127.0.0.1:8791`
   这类东西,而且**它不属于 jadx 的输出**。

所以本驱动做三件事:把 exit code 与产物分开判定、按产物数量算 verdict、
把 stdout/err 分离并保留。

MCP 侧探测不到、而本驱动能触到的能力
------------------------------------
· `--single-class` + `--single-class-output`  精确反编译单个类(不整包)
· `--output-format json`                      结构化输出,不是 html/java
· `--mappings-path` + `--mappings-mode`       Tiny/Tiny v2/Enigma 映射读写
· `-m/--decompilation-mode`                   auto/restructure/simple/fallback
· `plugins` 子命令                            插件安装/列举/更新
· `.jadx.kts`                                 Kotlin 脚本驱动(输入类型之一)
· `-ds/-dr`                                   源码与资源分开落盘

用法
----
    D:\\python.exe ops\\jadx-batch.py version
    ... decompile <input> --out DIR [--no-res] [--deobf] [--mode restructure]
    ... single    <input> <class.FQN> [--out FILE]
    ... info      <input>
    ... strings   <input> [--limit N] [--filter RX] [--min-len N]
    ... search    <input> <pattern> [--limit N]
    ... plugins   [list|available]
    ... script    <input> <user.py> [--script-arg k=v ...]

退出码  0 成功 / 2 用法错 / 3 输入不存在 / 4 jadx 失败或产物不成立 / 5 找不到 jadx
        --envelope 后改用证据契约 0 pass / 1 fail / 2 partial|unknown / 3 用法错
"""

import argparse
import glob
import json
import os
import re
import shutil
import struct
import sys
import time
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recli import (  # noqa: E402
    Evidence, BackendRun, run_backend, require_input, pick_first, stage_copy,
    EXIT_USAGE, AUTHORITY_ARTIFACT,
    UsageParser,
)

JADX_CANDIDATES = [
    r"C:\Users\20484\tools\jadx-1.5.6\bin\jadx.bat",
    r"C:\Users\20484\tools\jadx\bin\jadx.bat",
    r"C:\Users\20484\tools\jadx-1.5.6\lib\jadx-1.5.6-all.jar",
]

# ---- JVM 语义层 ----------------------------------------------------------
# jadx CLI 只会把整包反编译成 .java; "谁调用了谁"这张图在 JVM 内存索引里
# (JavaNode.getUseIn())，.java 里根本没有 —— 这也是 jadx-mcp 的
# get_xrefs_to_class/method/field 只能靠插件做的原因。下面这层直接
# 调 jadx.api，用常驻一次 load 回答所有语义查询。
DRIVER_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "jadxdriver")
PROBE_CLASS = "JadxProbe"
PROBE_CLASSES = os.path.join(DRIVER_DIR, "JadxProbe.class")
JAVA_CANDIDATES = [
    r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\java.exe",
    r"C:\Users\20484\jdk-21.0.12.1+1\bin\java.exe",
]

# jadx 与 java 的同名参数不要混淆: jadx 的 --limit 是产物条数上限,
# 语义层用它限制返回行数; 两者语义一致, 所以共用同一个 flag。
SEMANTIC_QUERIES = {
    "semantics": "info",
    "xrefs": "xrefs",
    "members": "members",
    "method": "method",
    "packages": "packages",
    # ---- 对位官方 jadx-ai-mcp 的 13 个工具 ----
    # 资源/清单面: 官方走 HTTP 端点读 jadx.gui.JadxWrapper, 我们直接读 jadx.api
    "manifest": "manifest",
    "components": "components",
    "resources": "resources",
    "resource": "resource",
    # 类面
    "smali": "smali",
    "app-classes": "app-classes",
    "app-code": "app-code",
    "main-activity": "main-activity",
    # 改名面: 官方发 NodeRenamedByUser 事件, 无 GUI 时等价物是 ICodeData + reloadCodeData
    "rename-class": "rename-class",
    "rename-method": "rename-method",
    "rename-field": "rename-field",
    "rename-package": "rename-package",
    "rename-variable": "rename-variable",
    # ---- 2026-12-05: jadx.api 里旧 26 动词一个都没用到的 4 个能力 ----
    # usages:        getUsageMap + getUsePlacesFor (字符偏移级的引用图, CLI 拿不到)
    # deps:          getDependencies + getTotalDepsCount + getInlinedClasses
    #                + getAccessInfo + getJavaPackage (类级依赖边)
    # nodes-at:      getJavaNodeAtPosition/getClosestJavaNode/getEnclosingNode
    #                (按字符偏移反查; 实测 md.getNodeAt() 恒 null, 不等价)
    # method-detail: getOverrideRelatedMethods + getUnresolvedUsed + 参数/返回
    "usages": "usages",
    "deps": "deps",
    "nodes-at": "nodes-at",
    "method-detail": "method-detail",
}

# 这些动词把 <target> 交给 JadxProbe 当定位依据；其余用一个固定串占位。
TARGET_QUERIES = ("xrefs", "members", "method", "resource", "smali",
                  "rename-class", "rename-method", "rename-field",
                  "rename-package", "rename-variable",
                  "usages", "deps", "nodes-at", "method-detail")

# 所有改名动词共用一个 handler，判据也共用一份"回读"逻辑。
RENAME_MODES = ("rename-class", "rename-method", "rename-field",
                "rename-package", "rename-variable")


def find_java():
    """返回 java.exe 路径或 None。语义层需要 JDK, CLI 层只需要 jadx.bat。"""
    env = os.environ.get("JAVA")
    if env and os.path.exists(env):
        return env
    for cand in JAVA_CANDIDATES:
        if os.path.exists(cand):
            return cand
    return shutil.which("java")


def find_jadx_jar():
    """语义层必须用 all.jar 做 classpath —— 不能靠 jadx.bat。"""
    for cand in JADX_CANDIDATES:
        if cand.lower().endswith(".jar") and os.path.exists(cand):
            return cand
    base = os.path.dirname(os.path.dirname(find_jadx() or ""))
    for name in ("lib", "libs"):
        d = os.path.join(base, name)
        if os.path.isdir(d):
            for f in os.listdir(d):
                if f.startswith("jadx-") and f.endswith(".jar"):
                    return os.path.join(d, f)
    return None


# ── dex 完整性判据(2026-12-08 标定) ──────────────────────────────────
# 壳(梆梆/Bangcle 一类)的形态：manifest 里的 classes.dex 是个 loader，
# 真实业务 dex 被加密进 assets/ 或 .so。此时 jadx 仍然“成功”——它能把
# loader 解出 201 个类、error_count=0，于是 class_count>=1 的三条断言全
# pass，而应用包下的业务类数是 0。
#
# **类数本身不够用**：一个 class_defs=273 的 dex 解出 201 个顶层类是相称的
# （jeb 数出 273 个全类，差的是内部类口径，不是工具丢类）。真正不相称的是
# **体积**：dex 头自报的合法内容长度，zip 条目大小减去它就是壳追加上去的载荷。
# 两个量都只依赖 dex 头与 zip 中央目录，不依赖 jadx/jeb 任何一方，也不引入新依赖：
#     rA  = legal_bytes / zip 内该 dex 的 file_size
#     bpm = zip 内该 dex 的 file_size / 该 dex 头的 method_ids
#
# ── legal_bytes 的公式（2026-12-08 修，原式少算整个 ID 表区）───────────────
# dex 布局：
#     [header 112B][string_ids][type_ids][proto_ids][field_ids][method_ids]
#     [class_defs][data section]
# 所以「合法内容到此为止」是 **data_off + data_size**。
# 原式写的是 header_size + data_size，漏掉 data_off - header_size 那一整段
# ID 表，于是 appended_bytes = zip_size - legal 把**正常 APK 的 ID 表**
# 当成壳载荷报出去。
#     实测 72/72 个 corpus dex：naive != decl 且 true == decl（答案唯一）
#     naive 把 48.8 MB 正常 ID 表报成「壳追加的载荷」，72/72 条目全部虚报
# 判别力反而更好：正常样本 true rA 恰好 1.000，壳 0.068（分离度 14.8x，
# 原式只有 10.9x）。见 tmp/gate_dex_legal.py。
#
# 标定 2026-12-08（**按修正后的 true rA 重标**）：corpus/android 全 60 个
# 无壳 APK 的**全部** 72 个 dex
#     rA  = 1.000（全部；无壳的 dex 合法内容就是整个条目）
#     bpm ∈ [95.6, 465.3]
# bpm 的高值全来自 m<50 的极小 dex（classes3.dex: m=3, bpm=465）——
# 小 dex 的常量池占比天然高，拿全量上界卡它会把正常样本判成壳。
# 所以 bpm 只对 m>=BPM_MIN_METHODS 的 dex 生效，该子集 bpm ∈ [95.6, 209.3]。
#     壳样本 base..apk：rA = 0.0676（合法 0.85MB / 条目 12.54MB）
#                       bpm = 3749（m=3345）
# rA 阈值留在 0.50：无壳样本在 1.000，壳在 0.068，阈值处两侧各有
# 2.0x / 7.4x 余量 —— 比原式「正常 0.671 -> 1.34x」宽得多。
RA_MIN = 0.50            # 无壳 1.000 -> 2.0x 余量；壳 0.068 -> 7.4x 余量
BPM_MAX = 500.0          # corpus(m>=1000) 最大 209.3 -> 2.39x 余量；壳 3749
BPM_MIN_METHODS = 1000   # bpm 只在方法数够大时才可信（见上）


def _dex_headers(apk_path):
    """读 APK 里所有 classes*.dex 的头。返回 row 列表，失败抛异常。

    只读 zip 中央目录 + 每个 dex 的前 112 字节，不解包、不落盘。
    偏移 32 起是 20 个 u32（file_size, header_size, endian, ... ,
    method_ids_size, ..., class_defs_size, ..., data_size, data_off），
    所以要的第 16 个字段是 method_ids_size、第 19 个是 data_size、
    第 20 个是 data_off。

    `legal_bytes` 必须是 **data_off + data_size**（见上方标定注释）：
    header_size + data_size 会漏掉整个 ID 表区，把正常 APK 的 ID 表
    当成壳载荷。`_ids_bytes` 与 `_header_gap` 一起把这段单独暴露出来，
    便于在证据里区分「ID 表」与「真的追加数据」。
    """
    rows = []
    with zipfile.ZipFile(apk_path) as z:
        ents = [n for n in z.namelist() if n.endswith('.dex') and n.count('/') == 0]
        ents.sort(key=lambda n: (len(n), n))
        for name in ents:
            info = z.getinfo(name)
            with z.open(name) as fh:
                b = fh.read(112)
            if len(b) < 112 or b[:4] != b'dex\n':
                continue
            (decl_size, hsize, _endian, _lsz, _loff, _map, _sids, _soff,
             _tids, _toff, _pids, _poff, _fids, _foff, m_ids, _moff,
             c_defs, _coff, d_size, d_off) = struct.unpack_from('<20I', b, 32)
            # 布局：[header 112B][string_ids][type_ids][proto_ids][field_ids]
            #       [method_ids][class_defs][data] -> 合法内容止于 data_off+d_size
            legal = d_off + d_size
            # ID 表区 = data_off - header_size；这是原式漏掉的字节
            ids_bytes = max(0, d_off - hsize)
            # 声明长度与两种算法的一致性，用于在证据里自证（不一致才需要人看）
            consistent = (legal == decl_size)
            zip_size = info.file_size
            rows.append({
                'entry': name,
                'zip_file_size': zip_size,
                'decl_file_size': decl_size,
                'legal_bytes': legal,
                'ids_bytes': ids_bytes,
                'appended_bytes': max(0, zip_size - legal),
                'legal_consistent': consistent,
                'method_ids': m_ids,
                'class_defs': c_defs,
                'ratio_legal': (legal / zip_size) if zip_size else 0.0,
                'bytes_per_method': (zip_size / m_ids) if m_ids else 0.0,
            })
    return rows


def dex_integrity(apk_path):
    """把 _dex_headers 折成一份可判定的摘要；读不到不抛死，交给调用方判 unknown。

    `worst` 是逐条目里最像壳的那一个 —— 判据要能定位到“哪一条 dex 有问题”，
    只说“这包像壳”对修复没有用。
    """
    rows = _dex_headers(apk_path)
    if not rows:
        return {'dex_count': 0, 'rows': [], 'worst': None,
                'min_ratio_legal': None, 'max_bpm_checked': None}
    ra_list = [r['ratio_legal'] for r in rows]
    bpm_rows = [r for r in rows if r['method_ids'] >= BPM_MIN_METHODS]
    worst = min(rows, key=lambda r: (r['ratio_legal'], -r['bytes_per_method']))
    return {
        'dex_count': len(rows),
        'rows': rows,
        'worst': worst,
        'min_ratio_legal': min(ra_list),
        'max_bpm_checked': (max(r['bytes_per_method'] for r in bpm_rows)
                            if bpm_rows else None),
        'bpm_checked_count': len(bpm_rows),
    }


def run_semantic(jadx_path, query, target, args):
    """跑一次 JadxProbe。返回 (payload, run) 或 (None, 错误字符串)。"""
    java = find_java()
    if not java:
        return None, "找不到 java.exe（语义层需要 JDK 21；CLI 层不需要）"
    jar = find_jadx_jar()
    if not jar:
        return None, "找不到 jadx all.jar（语义层需要它做 classpath）"
    if not os.path.exists(PROBE_CLASSES):
        return None, ("找不到 %s —— 先编译: javac -encoding UTF-8 -cp <jadx-all.jar> -d ops/jadxdriver ops/jadxdriver/JadxProbe.java" % PROBE_CLASSES)
    cp = os.pathsep.join([DRIVER_DIR, jar])
    argv = [java, "-Dfile.encoding=UTF-8", "-cp", cp, PROBE_CLASS,
            "--input", args.input, "--query", query,
            "--threads", str(args.threads)]
    if target:
        argv += ["--target", target]
    if args.limit:
        argv += ["--limit", str(args.limit)]
    if args.min_len:
        argv += ["--min-length", str(args.min_len)]
    if args.deobf:
        argv += ["--deobf", "yes"]
    # 缺口动词的专属开关; JadxProbe 只取它认识的键, 多传无害。
    if getattr(args, "filter", ""):
        argv += ["--filter", args.filter]
    if getattr(args, "kind", ""):
        argv += ["--kind", args.kind]
    if getattr(args, "only_exported", False):
        argv += ["--only-exported", "yes"]
    if getattr(args, "new_name", ""):
        argv += ["--new-name", args.new_name]
    if getattr(args, "class_name", ""):
        argv += ["--class", args.class_name]
    if getattr(args, "signature", ""):
        argv += ["--signature", args.signature]
    if getattr(args, "var", ""):
        argv += ["--var", args.var]
    if getattr(args, "reg", ""):
        argv += ["--reg", args.reg]
    if getattr(args, "ssa", ""):
        argv += ["--ssa", args.ssa]
    # `method` 动词必需：JadxProbe.q_method 读 opt.get("name")，
    # 而 argparse 里原先根本没注册 --name —— 该动词此前 100% 不可用（实测 rc=2
    # "unrecognized arguments: --name"）。同时支持 `Class#method` 形式的 target。
    if getattr(args, "name", ""):
        argv += ["--name", args.name]
    # nodes-at 的字符偏移。JadxProbe 用 parseInt(opt.get("position"), -1),
    # 负数直接报用法错 —— 所以没给就不传, 让 probe 说清缺什么。
    if getattr(args, "position", ""):
        argv += ["--position", str(args.position)]
    run = run_backend(argv, timeout=args.timeout)
    text = (run.stdout or "").strip()
    # JadxProbe 把 JSON 打在 stdout 最后一行; 前面是 jadx 自己的 INFO 日志。
    line = ""
    for ln in reversed(text.splitlines()):
        ln = ln.strip()
        if ln.startswith("{"):
            line = ln
            break
    if not line:
        return None, "JadxProbe 没有输出 JSON: %s" % (run.tail(4) or "")
    try:
        parsed = json.loads(line)
    except ValueError as exc:
        return None, "JadxProbe 输出不是合法 JSON: %s" % exc
    if not parsed.get("ok"):
        return None, parsed.get("error") or "JadxProbe 报告失败"
    payload = parsed.get("result") or {}
    payload["_argv"] = argv
    payload["_exit_code"] = run.exit_code
    return payload, None


# ── dex 完整性判据（jadx 侧，三个动词共用） ──────────────────────────
def _assert_dex_integrity(apk_path, payload, ev):
    """把 dex 完整性作为真断言落进证据。返回 integ（失败为 None）。

    semantics / decompile / app-classes / app-code 四个动词共用：它们的旧断言
    全部只能证明“解出了东西”（`class_count>=1` / `source_files>=1` /
    `matched>=1`），而壳 APK 的 loader 恰好每一条都能满足。
    """
    try:
        integ = dex_integrity(apk_path)
    except Exception as exc:
        ev.assert_unknown("dex 完整性可读", "%s: %s" % (type(exc).__name__, exc))
        return None
    payload["dex_integrity"] = integ
    if not integ["dex_count"]:
        ev.assert_unknown("dex 完整性", "zip 里没有顶层 classes*.dex")
        return integ
    w = integ["worst"]
    # dex 头的不变量：data_off + data_size <= file_size。
    #
    # 三个方向要分开，**不能一律判 unknown**（2026-12-08 自己修自己）：
    #   legal == decl  → 正常 dex（corpus 72/72 全部如此）
    #   legal <  decl  → 文件被追加了数据。**壳的签名就是这一条**
    #                    （base..apk: legal=0.85MB < decl=12.54MB = zip_size）
    #                    它正是 rA 要量的东西，这里只记录，不单独判 unknown
    #   legal >  decl  → 头部自相矛盾（声称的长度装不下自己的 data 段，
    #                    截断/篡改头）。此时 rA 的分子不可信 → unknown
    over = [r["entry"] for r in integ["rows"]
            if r["legal_bytes"] > r["decl_file_size"]]
    if over:
        ev.assert_unknown(
            "dex legal_bytes 不得超过头部声明的 file_size",
            "%d/%d 个 dex 的 data_off+data_size > file_size：%s"
            % (len(over), integ["dex_count"], ", ".join(over[:4])))
    else:
        padded = [r for r in integ["rows"]
                  if r["legal_bytes"] < r["decl_file_size"]]
        if padded:
            ev.assert_note(
                "dex 头部声明长度 vs 合法内容（差值=追加/填充）",
                "%d/%d 个 dex 有追加：%s"
                % (len(padded), integ["dex_count"],
                   ", ".join("%s 多 %.2f MB" % (r["entry"],
                             (r["decl_file_size"] - r["legal_bytes"]) / 1e6)
                             for r in padded[:3])))
        else:
            # mode 必须写 "equal"（不是 "eq"）：_compare 只认
            # equal/notequal/contains/ge/... 这套名字，写错会落到兜底 False，
            # 被 record() 的「显式 pass 与比较矛盾即 fail」守卫抓成 fail。
            # 实测 2026-12-08：写成 "eq" 时干净的 org.stingle.photos 直接判 fail。
            ev.record("dex legal_bytes 与头部声明一致",
                      len(integ["rows"]), len(integ["rows"]),
                      mode="equal", verdict="pass")
    ev.record("dex 合法内容占比 rA(%s)" % w["entry"],
              round(w["ratio_legal"], 4), str(RA_MIN), mode="ge",
              verdict="pass" if w["ratio_legal"] >= RA_MIN else "fail")
    if w["ratio_legal"] < RA_MIN:
        ev.limit(
            "rA=%.3f 低于 %.2f：%s 里只有 %.2f MB 是合法 dex 内容，"
            "另外 %.2f MB 是壳追加上去的——真实业务 dex 很可能被加密"
            % (w["ratio_legal"], RA_MIN, w["entry"],
               w["legal_bytes"] / 1e6, w["appended_bytes"] / 1e6))
    if integ["max_bpm_checked"] is None:
        # 方法数都 < BPM_MIN_METHODS：bpm 在这个尺度上不可信，不假装验过。
        ev.assert_not_applicable(
            "bytes-per-method",
            "全部 %d 个 dex 的 method_ids 都 < %d，该尺度下 bpm 不可判"
            % (integ["dex_count"], BPM_MIN_METHODS))
    else:
        bw = max((r for r in integ["rows"]
                  if r["method_ids"] >= BPM_MIN_METHODS),
                 key=lambda r: r["bytes_per_method"])
        # _compare 没有 "le" 口径，所以 bpm 用显式 verdict
        # （mode=recorded 是真断言，不会被 only_notes() 降级）。
        ok_bpm = bw["bytes_per_method"] <= BPM_MAX
        ev.record("bytes-per-method bpm(%s, m=%d)"
                  % (bw["entry"], bw["method_ids"]),
                  round(bw["bytes_per_method"], 1),
                  "<= %.0f" % BPM_MAX, verdict="pass" if ok_bpm else "fail")
        if not ok_bpm:
            ev.limit(
                "bpm=%.0f 超过 %.0f：该 dex 平均每个方法占 %.0f 字节"
                "（正常 100-200），整个条目 %d 字节 —— 典型是壳 loader + 加密载荷"
                % (bw["bytes_per_method"], BPM_MAX, bw["bytes_per_method"],
                   bw["zip_file_size"]))
    return integ


def _business_classes(payload):
    """manifest 包下、除 R / R$* / BuildConfig 之外的类名。

    60/60 实测：这 7/60 个无壳 APK 也是 biz=0（包名被改名或纯 native），
    所以**不能单独用它判壳** —— 必须与 dex 完整性一起判（见调用处）。
    """
    pkg = str(payload.get("package") or "").strip()
    if not pkg:
        return []
    keep = []
    for entry in (payload.get("classes") or []):
        name = str(entry.get("name") or "")
        if not name.startswith(pkg + "."):
            continue
        tail = name[len(pkg) + 1:]
        if tail == "R" or tail == "BuildConfig" or tail.startswith("R$") \
                or tail.startswith("R."):
            continue
        keep.append(name)
    return keep


def _assert_business_classes(payload, input_path, ev):
    """业务类计数作为壳的**旁证**，不作为主判据。

    主判据是 dex 完整性（`_assert_dex_integrity`）：壳 APK 的 manifest 包下
    只剩一个 `com.<pkg>.R`，上面那些 `matched>=1` / `len(classes)>=1` 的断言
    全部能被它满足 —— 这正是审计 3.6。

    但反过来“业务类 = 0”也不能直接判壳：corpus 60 个无壳 APK 里有 7 个
    也是 0（包名被改名或纯 native），而它们的 dex 完整性全部干净
    （rA 0.806-0.848 / bpm 114-167）。所以分三档：
      biz>0                        → pass（业务代码确实解出来了）
      biz=0 但 dex 完整性干净      → not_applicable（0 的成因不是壳）
      biz=0 且 dex 完整性坏/未知   → unknown（求不出答案）
    """
    biz = _business_classes(payload)
    total = payload.get("matched")
    payload["business_classes"] = len(biz)
    payload["business_class_names"] = biz[:20]

    integ = payload.get("dex_integrity")
    if integ is None and str(input_path).lower().endswith(".apk") \
            and os.path.exists(input_path):
        integ = _assert_dex_integrity(input_path, payload, ev)
    bad = bool(integ) and (
        (integ.get("min_ratio_legal") is not None
         and integ["min_ratio_legal"] < RA_MIN)
        or (integ.get("max_bpm_checked") is not None
            and integ["max_bpm_checked"] > BPM_MAX))

    if biz:
        ev.record("manifest 包 %s 下的业务类(除 R/R$/BuildConfig)"
                  % payload.get("package"),
                  len(biz), "1", mode="ge",
                  verdict="pass")
    elif bad:
        ev.assert_unknown(
            "manifest 包下的业务代码是否解出",
            "业务类 0 个(共 %s 个类，其余是第三方库+壳自身)，且 dex 完整性已判"
            "不合法(rA=%.3f < %.2f)：真实业务 dex 很可能被加密"
            % (total, (integ or {}).get("min_ratio_legal") or 0.0, RA_MIN))
    elif integ:
        ev.assert_not_applicable(
            "manifest 包下的业务类计数",
            "0 个(共 %s 个类)，但 dex 完整性正常(rA=%.3f / bpm=%s)："
            "这个 0 来自包名被改名或纯 native 应用，不是壳"
            % (total, integ.get("min_ratio_legal") or 0.0,
               integ.get("max_bpm_checked")))
    else:
        ev.assert_unknown(
            "manifest 包下的业务类计数",
            "0 个(共 %s 个类)；dex 完整性不可读，无法区分壳与包名改名" % total)


def cmd_semantic(jadx, jadx_path, args, ev):
    """五个语义动词的共同入口。"""
    query = SEMANTIC_QUERIES[args.mode]
    target = args.target if args.mode in TARGET_QUERIES else ""
    payload, err = run_semantic(jadx_path, query, target, args)
    if payload is None:
        ev.assert_unknown("%s 查询可完成" % args.mode, err)
        return {"mode": args.mode, "error": err}
    payload["mode"] = args.mode
    # 判据跟着查询类型走: "跑完了"不是证据, "拿到了什么"才是。
    if args.mode == "semantics":
        ev.assert_count(payload.get("class_count"), 1, "类数 >= 1")
        ev.assert_count(payload.get("package_count"), 1, "包数 >= 1")
        # q_info 不产列表也不分页, 两个数都是上游全量 —— 把 returned 也写成
        # 它自己, truncated 才会是确定的 False 而不是 None(不知道)。
        ev.cap(payload.get("class_count"), payload.get("class_count"))
        # 0 错误是这份输入的正常态; 有错要显式记录, 不能吞。
        ev.record("jadx 加载错误数", payload.get("error_count"), "0",
                  verdict="pass" if not payload.get("error_count") else "fail")
        # ── 壳判据: 类数与 dex 体积是否相称 ────────────────────────────
        # 上面三条下界只证明“解出了东西”，对壳 APK 恒真（loader 也能解出
        # 200+ 个类）。dex 完整性才是壳的区分位。
        _assert_dex_integrity(args.input, payload, ev)
    elif args.mode == "xrefs":
        if payload.get("error"):
            ev.assert_unknown("引用图可查", payload["error"])
        else:
            # 0 个引用是**合法结论**（死代码/未被调用），不是失败。
            # 但必须证明图建起来了 —— 用总类数做旁证。
            ev.assert_note("引用数", payload.get("xref_count"))
            ev.assert_eq(payload.get("kind") in ("class", "method", "field"), True,
                         "解析到了具体节点")
    elif args.mode == "members":
        if payload.get("error"):
            ev.assert_unknown("成员表可读", payload["error"])
        else:
            total = (payload.get("method_count") or 0) + (payload.get("field_count") or 0)
            ev.assert_count(total, 1, "成员总数 >= 1")
            # members 不分页, method_count+field_count 是 q_members 一次算出的全量
            ev.cap(total, total)
    elif args.mode == "method":
        if payload.get("error"):
            ev.assert_unknown("方法源码可读", payload["error"])
        else:
            ev.assert_count(payload.get("chars"), 20, "方法源码 >= 20 字符")
    elif args.mode == "packages":
        ev.assert_count(payload.get("package_total") or payload.get("package_count"),
                        1, "包数 >= 1")
        ev.cap(payload.get("package_total"), payload.get("returned"))
    else:
        _judge_gap_mode(args.mode, payload, ev, args.input)
    return payload


def _judge_gap_mode(mode, payload, ev, input_path=""):
    """13 个缺口动词各自"拿到了什么"的判据。

    统一纪律：
      - 报错就是 unknown，不是 fail —— 输入里没有这条信息不算驱动有问题；
      - 常量/清单类断言下限，不假装有内容；
      - 改名类只认 **read-back**，reload 不抛异常不算改名成功。
    """
    if payload.get("error"):
        # main-activity 的“manifest 无 MAIN/LAUNCHER”是结论、不是失败：
        # 它在下面自己分档（not_applicable），不能被这条通用 unknown 抢走。
        if not (mode == "main-activity"
                and "MAIN" in str(payload["error"]).upper()):
            ev.assert_unknown("%s 可完成" % mode, payload["error"])
            return

    if mode == "manifest":
        ev.assert_count(payload.get("chars"), 40, "manifest 文本 >= 40 字符")
        # manifest 全文返回(q_manifest 不收 limit, Java 侧也没有截断), chars 是真值
        ev.cap(payload.get("chars"), payload.get("chars"))
        ev.assert_eq((payload.get("content") or "").lstrip().startswith("<"),
                     True, "manifest 以 XML 起始")
    elif mode == "components":
        ev.cap(payload.get("component_total"), payload.get("returned"))
        ev.assert_note("导出组件数", payload.get("exported_total"))
        # 组件总数为 0 是合法结论（某些 APK 只声明 activity-alias）；
        # 但既然解析成功，就必须能说出类型。
        ev.assert_nonempty(payload.get("type"), "解析出组件类型")
    elif mode == "resources":
        ev.assert_count(payload.get("resource_file_count"), 1, "资源文件数 >= 1")
        # caps 描述的是 `files` 这个列表(文件名, 含 arsc 子项), 不是资源包数。
        # 原来 cap(resource_file_count): 一个列 132 个包、另一个列 N 个文件,
        # 两个口径混在一起, 消费者读到的数两边都不成立。
        ev.cap(payload.get("name_total"), payload.get("count"))
        ev.assert_note("arsc 子项数", payload.get("arsc_subfile_count"))
        ev.assert_note("资源包数", payload.get("resource_file_count"))
    elif mode == "resource":
        ev.assert_nonempty(payload.get("type"), "识别出资源类型")
        if payload.get("type") == "resource/text":
            ev.assert_count(payload.get("chars"), 1, "文本资源 >= 1 字符")
        else:
            ev.assert_note("二进制资源字节数", payload.get("bytes"))
    elif mode == "smali":
        ev.assert_count(payload.get("chars"), 50, "smali >= 50 字符")
        ev.assert_count(payload.get("lines"), 2, "smali >= 2 行")
        # q_smali 不分页、全文返回, lines 是整份 smali 的行数
        ev.cap(payload.get("lines"), payload.get("lines"))
        ev.assert_eq((payload.get("smali") or "").lstrip().startswith(".class"),
                     True, "smali 以 .class 指令起始")
    elif mode == "app-classes":
        ev.assert_nonempty(payload.get("package"), "manifest 里有 package")
        ev.cap(payload.get("matched"), payload.get("returned"))
        ev.assert_count(payload.get("matched"), 1, "包下类数 >= 1")
        # 壳的 manifest 包下只剩一个 com.<pkg>.R —— 上一条断言也被满足。
        # 业务类计数才是区分位（审计 3.6）：R/R$/BuildConfig 全部排除。
        _assert_business_classes(payload, input_path, ev)
    elif mode == "app-code":
        ev.assert_nonempty(payload.get("package"), "manifest 里有 package")
        ev.cap(payload.get("matched"), payload.get("returned"))
        classes = payload.get("classes") or []
        ev.assert_count(len(classes), 1, "返回了类的源码")
        if classes:
            body = classes[0].get("content") or ""
            ev.assert_count(len(body), 20, "首个类源码 >= 20 字符")
        # 壳上 app-code 只返回一个 com.squids.live.R（matched=1），上面全部
        # 断言照样满足。与 app-classes 同用业务类判据。
        _assert_business_classes(payload, input_path, ev)
    elif mode == "main-activity":
        # 两档不能混用（审计 3.7）：
        #  (a) manifest 根本没有 MAIN/LAUNCHER  → not_applicable（结构上不适用）
        #  (b) 拿到了 main，但类不在已解析清单里 → unknown（求不出答案）
        #      壳的占位类（base..apk: com.example.app.MainActivity，真实实现在
        #      加密 dex 里）与合法的框架类（实测 corpus 里 pixelflood 的
        #      android.app.NativeActivity）在这一层完全同形 —— 只能诚实说
        #      不知道，不能判 fail，也不能像旧版那样拿 assert_note 蒙成 pass。
        main = payload.get("main_activity")
        if not main:
            ev.assert_not_applicable(
                "启动 Activity", payload.get("error") or "manifest 无 MAIN/LAUNCHER")
        elif payload.get("class"):
            ev.assert_nonempty(main, "找到启动 Activity")
            ev.assert_count(len(payload.get("code") or ""), 20,
                            "启动 Activity 源码 >= 20 字符")
        else:
            ev.assert_nonempty(main, "找到启动 Activity")
            ev.assert_unknown(
                "启动 Activity 的类在已解析清单里",
                "%s %s" % (main, payload.get("note") or "不在已解析的类里"))
    elif mode == "usages":
        # usage_count 是 {偏移->节点} 的条数; in_count 是"谁引用了本类"。
        # 两者都为 0 是**合法结论**（叶子类/死代码），不是失败 ——
        # 但必须证明代码被真的加载了（code_chars > 0）。
        ev.assert_count(payload.get("code_chars"), 1, "类代码已加载")
        # 类代码全文加载, code_chars 是真值而非列表长度
        ev.cap(payload.get("code_chars"), payload.get("code_chars"))
        ev.assert_note("出边数(谁引用本类)", payload.get("in_count"))
        ev.assert_note("代码内引用点数", payload.get("usage_count"))
        if payload.get("usage_error"):
            ev.assert_unknown("usage map 可读", payload["usage_error"])
        if payload.get("in_error"):
            ev.assert_unknown("getUseIn 可读", payload["in_error"])
    elif mode == "deps":
        ev.assert_nonempty(payload.get("class"), "定位到类")
        # getJavaPackage() 对匿名/合成类返回 null —— 实测 a.a 就是 null。
        # 那是 jadx 的真值, 不是缺陷, 所以用 note 记而不当判据。
        ev.assert_note("java_package 为 null", payload.get("java_package_null"))
        ev.assert_note("total_deps", payload.get("total_deps"))
        ev.assert_note("dep_count", payload.get("dep_count"))
        if payload.get("deps_error"):
            ev.assert_unknown("依赖图可读", payload["deps_error"])
        else:
            # 有 dep_count 就必须 >= total_deps 的一致性: total 是递归计数,
            # 直接边 dep_count 不可能超过它。超了说明 API 语义被误解。
            dc = payload.get("dep_count") or 0
            td = payload.get("total_deps") or 0
            ev.record("dep_count <= total_deps", dc <= td, True)
    elif mode == "nodes-at":
        if payload.get("error"):
            ev.assert_unknown("偏移反查可完成", payload["error"])
        else:
            ev.assert_count(payload.get("code_chars"), 1, "类代码已加载")
            ev.assert_nonempty(payload.get("context"), "偏移处有上下文")
            # **核心判据**: at / closest / enclosing 三者**至少一个**非空。
            # 四者都只在该偏移正好落在节点定义处时才给值, 否则 null;
            # 单看 `at` 会把"位置挑得不好"误判成驱动失败（我先前就是这么错的）。
            node = payload.get("at") or payload.get("closest") or payload.get("enclosing")
            ev.assert_nonempty(node, "偏移能反查到某个节点")
            ev.assert_note("at", payload.get("at"))
            ev.assert_note("closest", payload.get("closest"))
            ev.assert_note("metadata_nodeAt 可用", payload.get("metadata_nodeAt_usable"))
            ev.assert_note("source_line", payload.get("source_line"))
    elif mode == "method-detail":
        if payload.get("error"):
            ev.assert_unknown("方法详情可读", payload["error"])
        else:
            ev.assert_nonempty(payload.get("method"), "定位到方法")
            ev.assert_note("override_count", payload.get("override_count"))
            ev.assert_note("unresolved_count", payload.get("unresolved_count"))
            ev.assert_note("arg_count", payload.get("arg_count"))
            if payload.get("override_error"):
                ev.assert_unknown("重写关系可读", payload["override_error"])
    elif mode in RENAME_MODES:
        # 唯一可信判据：改完之后重新读到的名字等于新名字。
        ev.assert_eq(payload.get("applied"), True, "改名已体现在回读结果里")
        ev.assert_note("before", payload.get("before"))
        ev.assert_note("after", payload.get("after"))
        ev.assert_note("new_name", payload.get("new_name"))
    else:
        ev.assert_note("payload_keys", len(payload))

VERBS = ("version", "decompile", "single", "info", "strings", "search",
         "plugins", "script",
         # JVM 语义层: CLI 拿不到的能力, 走 jadx.api + JadxProbe.class
         "semantics", "xrefs", "members", "method", "packages",
         # 对位官方 jadx-ai-mcp 的 13 个工具
         "manifest", "components", "resources", "resource",
         "smali", "app-classes", "app-code", "main-activity",
         "rename-class", "rename-method", "rename-field",
         "rename-package", "rename-variable",
         # 2026-12-05: jadx.api 深挖出来的 4 个能力
         "usages", "deps", "nodes-at", "method-detail")
NEEDS_TARGET = ("single", "search", "xrefs", "members", "method",
                "resource", "smali", "rename-class", "rename-method",
                "rename-field", "rename-package", "rename-variable",
                "usages", "deps", "nodes-at", "method-detail")
NEEDS_SCRIPT = ("script",)

# 这些是 jadx 输出的**正常**失败形态:有产物 + 部分类失败。
# 不能因为 exit!=0 就判 fail,判据是产物。
_JADX_ERROR_RX = re.compile(r"finished with errors, count:\s*(\d+)")
_JADX_MSG_RX = re.compile(r"^\[jexray-bridge\].*$", re.MULTILINE)


def find_jadx():
    """返回 jadx 入口路径,或 None。"""
    env = os.environ.get("JADX")
    if env and os.path.exists(env):
        return env
    for cand in JADX_CANDIDATES:
        if os.path.exists(cand):
            return cand
    which = shutil.which("jadx") or shutil.which("jadx.bat")
    return which


def _argv_prefix(jadx_path):
    """
    统一成 list 形式的命令前缀。
    .jar 走 java -jar;.bat/.cmd 直接调(在 Windows 上 subprocess 能跑 .bat)。
    """
    if jadx_path.lower().endswith(".jar"):
        java = pick_first([
            r"C:\Users\20484\jdk-21.0.12.1+1\bin\java.exe",
            shutil.which("java"),
        ])
        return [java, "-jar", jadx_path]
    return [jadx_path]


def jadx_version(jadx_path, timeout=120):
    run = run_backend(_argv_prefix(jadx_path) + ["--version"], timeout=timeout)
    text = (run.stdout or "") + (run.stderr or "")
    m = re.search(r"version:\s*([0-9][0-9A-Za-z.\-]*)", text)
    if m:
        return m.group(1), run
    m = re.search(r"[0-9]+\.[0-9]+\.[0-9]+", text)
    return (m.group(0) if m else None), run


def _count_sources(out_dir):
    """统计落盘产物:java 文件数 / 总字节 / xml 资源数。"""
    java_files = glob.glob(os.path.join(out_dir, "**", "*.java"), recursive=True)
    xml_files = glob.glob(os.path.join(out_dir, "**", "*.xml"), recursive=True)
    total = 0
    for p in java_files:
        try:
            total += os.path.getsize(p)
        except OSError:
            pass
    biggest = None
    if java_files:
        biggest = max(java_files, key=lambda p: os.path.getsize(p) if os.path.exists(p) else 0)
    return {"java_files": len(java_files), "xml_files": len(xml_files),
            "java_bytes": total,
            "biggest": os.path.basename(biggest) if biggest else None}


def _count_fresh(out_dir, since_ts):
    """产物目录里 mtime >= since_ts 的 .java 数, 以及最新产物的年龄(秒)。

    这是"这次真的产出了东西"的唯一硬判据: 目录存在 / 文件计数 都能被上一次的
    旧产物满足(审计 F1/F2 实测: `decompile --out logs/jadx-out` 不给输入仍 rc=0,
    source_files=5169 全是 2026-11-21 的旧文件)。mtime 不行就退化为"至少有一个
    文件比驱动启动时刻新"。
    """
    fresh = 0
    newest = None
    for p in glob.glob(os.path.join(out_dir, "**", "*.java"), recursive=True):
        try:
            mt = os.path.getmtime(p)
        except OSError:
            continue
        if newest is None or mt > newest:
            newest = mt
        if mt >= since_ts:
            fresh += 1
    age = None if newest is None else round(max(0.0, time.time() - newest), 1)
    return {"fresh_java": fresh, "newest_age_s": age}


def _scan_strings(root, limit, rx, min_len):
    """
    从反编译产物里抽字符串常量。

    这不是 jadx 的能力,是**驱动层**的能力:jadx 只吐 .java,
    要在几百个 .java 里找硬编码 URL / key / token,以前得自己 grep。

    返回 (hits, matched): hits 受 limit 限制, matched 是**过滤后命中的总数**。
    收集可以停,计数不能 —— 旧实现 `return hits` 提前退出,于是
    `--limit 5` 时调用方只知道「返回了 5 条」,不知道真实有 9213 条,
    caps 报 total=5/truncated=False,等于断言「这个 APK 只有 5 条字符串」。
    """
    hits, matched = [], 0
    for path in glob.glob(os.path.join(root, "**", "*.java"), recursive=True):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                src = fh.read()
        except OSError:
            continue
        for lineno, text in _java_string_literals(src, min_len):
            if rx and not rx.search(text):
                continue
            matched += 1
            if limit and len(hits) >= limit:
                continue        # 不再收集,但仍要继续数 matched
            hits.append({"file": os.path.relpath(path, root),
                         "line": lineno, "text": text})
    return hits, matched


def _java_string_literals(src, min_len):
    """词法级抽取 Java 字符串字面量: 正确跳过 // 与 /* */ 注释, 且**不**在
    字符串内部误判注释。

    审计 F9: 旧实现 `line.split("//",1)[0]` 把 "https://host/x" 里的 // 当注释起点,
    后半行连同字符串一起丢掉 —— 实测真实产物 37 行 URL 字面量全灭(含 SSO client_id)。
    strip 注释和找字符串必须在同一个扫描器里做, 不能先剥再找。
    """
    out = []
    i, n, line = 0, len(src), 1
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        # 行注释
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        # 块注释
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            seg = src[i:(n if j < 0 else j + 2)]
            line += seg.count("\n")
            i = n if j < 0 else j + 2
            continue
        # 字符字面量: 跳过, 免得 '"' 误判
        if c == "'":
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == "'":
                    j += 1
                    break
                j += 1
            i = j
            continue
        # 文本块 """...""" (Java 15+)
        if src.startswith('"""', i):
            j = src.find('"""', i + 3)
            seg = src[i:(n if j < 0 else j + 3)]
            if j > 0:
                body = src[i + 3:j]
                for off, ln in enumerate(body.split("\n")):
                    if len(ln.strip()) >= min_len:
                        out.append((line + off, ln.strip()))
            line += seg.count("\n")
            i = n if j < 0 else j + 3
            continue
        # 普通字符串
        if c == '"':
            j = i + 1
            buf = []
            while j < n:
                ch = src[j]
                if ch == "\\" and j + 1 < n:
                    buf.append(src[j:j + 2])
                    j += 2
                    continue
                if ch == '"':
                    break
                if ch == "\n":
                    break
                buf.append(ch)
                j += 1
            lit = "".join(buf)
            if len(lit) >= min_len:
                out.append((line, lit))
            i = j + 1
            continue
        i += 1
    return out


def cmd_decompile(jadx, jadx_path, args, ev):
    out_dir = args.out or os.path.join("ops", "logs", "jadx-out")
    argv = _argv_prefix(jadx_path) + ["-d", out_dir, "-j", str(args.threads)]
    if args.no_res:
        argv.append("--no-res")
    if args.no_src:
        argv.append("--no-src")
    if args.deobf:
        argv.append("--deobf")
    if args.decomp_mode:
        argv += ["-m", args.decomp_mode]
    if args.show_bad_code:
        argv.append("--show-bad-code")
    if args.escape_unicode:
        argv.append("--escape-unicode")
    if args.no_imports:
        argv.append("--no-imports")
    if args.add_debug_lines:
        argv.append("--add-debug-lines")
    if args.mappings:
        argv += ["--mappings-path", args.mappings]
        if args.mappings_mode:
            argv += ["--mappings-mode", args.mappings_mode]
    if args.output_format:
        argv += ["--output-format", args.output_format]
    argv.append(args.input)

    run = run_backend(argv, timeout=args.timeout)
    text = (run.stdout or "") + "\n" + (run.stderr or "")
    errs_m = _JADX_ERROR_RX.search(text)
    err_count = int(errs_m.group(1)) if errs_m else 0

    counts = _count_sources(out_dir) if os.path.isdir(out_dir) else _count_sources("/nonexistent")

    # 审计 F1/F2: 产物"存在"不等于"这次产出的"。旧目录(2026-11-21 那批)在
    # jadx 完全没跑起来时也会被数进来, 于是 `decompile --out <旧目录>` 不给输入
    # 仍 rc=0、断言全 pass —— 把"上次的答案"当成"这次的结论"。
    # 判据: 产物目录里**本次运行之后**被改写的 .java 数必须 > 0。
    fresh = _count_fresh(out_dir, run.started_at) if os.path.isdir(out_dir) else {
        "fresh_java": 0, "newest_age_s": None}

    payload = {
        "mode": "decompile", "output_dir": out_dir,
        "exit_code": run.exit_code, "duration_ms": run.duration_ms,
        "timed_out": run.timed_out,
        "source_files": counts["java_files"], "java_bytes": counts["java_bytes"],
        "resource_files": counts["xml_files"],
        "reported_errors": err_count,
        "biggest_file": counts["biggest"],
        "fresh_java": fresh["fresh_java"],
        "newest_age_s": fresh["newest_age_s"],
        "argv": argv,
        "stderr_tail": run.tail(8),
    }
    # 第三方桥接日志是干扰项,单独标出来不参与判定
    bridge = _JADX_MSG_RX.findall(text)
    if bridge:
        payload["third_party_noise"] = bridge[:3]
        ev.limit("stdout/stderr 混入第三方日志 %d 行(已隔离,不参与判定)" % len(bridge))

    # ── 判据:产物为主,退出码为辅 ────────────────────────────────
    ev.assert_file(os.path.join(out_dir, "sources") if os.path.isdir(
        os.path.join(out_dir, "sources")) else out_dir, "输出目录存在")
    ev.assert_count(payload["source_files"], 1, "产出 >=1 个 .java")
    ev.assert_count(payload["java_bytes"], 1024, "源码总字节 >= 1 KB")
    ev.assert_count(payload["fresh_java"], 1,
                    "本次运行改写的 .java >= 1 (产物新鲜度)")
    # 整份反编译产物的文件数, 不分页
    ev.cap(payload["source_files"], payload["source_files"])

    # 部分类失败是 jadx 常态,按错误率判,不按 exit code
    if payload["source_files"]:
        ratio = err_count / float(payload["source_files"] + err_count)
        payload["error_ratio"] = round(ratio, 4)
        ev.record("类反编译错误率",
                  "%.2f%% (%d 错 / %d 成功)" % (ratio * 100, err_count, payload["source_files"]),
                  "<= 10%", verdict="pass" if ratio <= 0.10 else "fail")
    else:
        ev.record("退出码", run.exit_code, "0 或 1(部分失败)", mode="contains",
                  verdict="fail")
    # ── 壳判据: 上面四条对壳 APK 恒真 ─────────────────────────────
    # 壳的 dex 只是个几 KB loader, 照样能产出上千个 .java(实测壳 APK
    # source_files=1152 / java_bytes=26.9 MB), 所以“产物数”分不开壳与
    # 无壳。真正的区分位是 dex 完整性: 真实业务 dex 被加密进 assets/*.so
    # 后, manifest 里那个 classes.dex 只剩 loader —— 合法内容占比 rA 骤降,
    # 单位方法字节数 bpm 暴涨。
    if str(args.input).lower().endswith(".apk") and os.path.exists(args.input):
        _assert_dex_integrity(args.input, payload, ev)

    # 退出码只作记录: jadx 有产物时分失败也返回 1(实测 84 错 / 5169 文件仍 exit 1),
    # 所以判据是上面那条错误率断言, 这里记下真实值供人核对。
    ev.assert_note("退出码(仅记录,不是判据)", run.exit_code)
    return payload


def cmd_single(jadx, jadx_path, args, ev):
    out = args.out or os.path.join("ops", "logs", "jadx-single.java")
    argv = _argv_prefix(jadx_path) + ["--single-class", args.target,
                                      "--single-class-output", out]
    if args.deobf:
        argv.append("--deobf")
    if args.decomp_mode:
        argv += ["-m", args.decomp_mode]
    argv.append(args.input)
    run = run_backend(argv, timeout=args.timeout)

    payload = {"mode": "single", "class": args.target, "output": out,
               "exit_code": run.exit_code, "duration_ms": run.duration_ms,
               "argv": argv, "stderr_tail": run.tail(8)}
    if os.path.exists(out):
        payload["bytes"] = os.path.getsize(out)
        with open(out, encoding="utf-8", errors="replace") as fh:
            payload["chars"] = len(fh.read())
        # 审计 F2: 后端 spawn 失败(rc=-2)时旧文件仍在, 旧实现照样 pass。
        # 新鲜度: 文件 mtime 必须晚于本次启动。
        age = max(0.0, time.time() - os.path.getmtime(out))
        payload["output_age_s"] = round(age, 1)
        ev.assert_count(payload["chars"], 20, "单类源码 >= 20 字符")
        ev.record("产物是否本次新写", "%.1fs 前" % age, "<= 本次运行时长",
                  mode="note",
                  verdict="pass" if age <= (run.duration_ms / 1000.0) + 5 else "fail")
    else:
        payload["error"] = "output file not created"
        ev.assert_unknown("单类反编译产出文件", "jadx 未创建 " + out)
    return payload


def cmd_info(jadx, jadx_path, args, ev):
    """
    不反编译,只报告 jadx 能看到什么 —— 走 --single-class 的失败路径太重,
    这里用 version + 输入文件体检(大小/类型/是否 zip)。
    """
    info = {"mode": "info", "input": args.input,
            "bytes": os.path.getsize(args.input) if os.path.exists(args.input) else None}
    with open(args.input, "rb") as fh:
        magic = fh.read(8)
    info["magic"] = magic.hex()
    info["kind"] = ("zip/apk" if magic[:2] == b"PK" else
                    "dex" if magic[:4] == b"dex\n" else
                    "class" if magic[:4] == b"\xca\xfe\xba\xbe" else "unknown")
    ver, _ = jadx_version(jadx_path)
    info["jadx_version"] = ver
    ev.assert_eq(info["kind"] in ("zip/apk", "dex", "class"), True, "输入是可识别的容器")
    ev.assert_count(info["bytes"], 1, "输入非空")
    return info


def cmd_strings(jadx, jadx_path, args, ev):
    """
    从一个**已反编译的目录**里抽字符串常量。这是驱动层增强,
    jadx 本身不提供(jadx 只吐 .java)。
    """
    root = args.input
    if not os.path.isdir(root):
        print("strings 需要一个已反编译的目录(先跑 decompile)", file=sys.stderr)
        return {"fatal": "strings 需要目录输入"}
    rx = re.compile(args.filter) if args.filter else None
    hits, matched = _scan_strings(root, args.limit, rx, args.min_len)
    payload = {"mode": "strings", "root": root, "count": len(hits),
               "matched": matched, "min_len": args.min_len, "strings": hits}
    ev.assert_count(matched, 1, "抽到 >=1 条字符串常量")
    ev.cap(matched, len(hits))
    return payload


def cmd_search(jadx, jadx_path, args, ev):
    """在已反编译目录里按正则搜(只报 file:line,不吐整文件)。"""
    root = args.out or args.input
    if not os.path.isdir(root):
        print("search 需要一个已反编译的目录(或用 --out 指定)", file=sys.stderr)
        return {"fatal": "search 需要目录"}
    try:
        rx = re.compile(args.target)
    except re.error as exc:
        print("非法正则: %s" % exc, file=sys.stderr)
        return {"fatal": "bad regex"}
    hits, matched = [], 0
    for path in glob.glob(os.path.join(root, "**", "*.java"), recursive=True):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for lineno, line in enumerate(fh, 1):
                    if rx.search(line):
                        matched += 1
                        if not (args.limit and len(hits) >= args.limit):
                            hits.append({"file": os.path.relpath(path, root),
                                         "line": lineno,
                                         "text": line.strip()[:240]})
        except OSError:
            continue
    payload = {"mode": "search", "root": root, "pattern": args.target,
               "count": len(hits), "matched": matched, "hits": hits}
    ev.assert_count(matched, 1, "命中 >=1 行")
    ev.cap(matched, len(hits))
    return payload


def cmd_plugins(jadx, jadx_path, args, ev):
    sub = args.target or "list"
    argv = _argv_prefix(jadx_path) + ["plugins", "--" + sub if sub != "list" else "--list"]
    run = run_backend(argv, timeout=args.timeout)
    payload = {"mode": "plugins", "sub": sub, "exit_code": run.exit_code,
               "stdout": (run.stdout or "")[:4000], "stderr_tail": run.tail(8),
               "argv": argv}
    ev.assert_note("plugins 子命令退出码(仅记录,不是判据)", run.exit_code)
    return payload


def cmd_script(jadx, jadx_path, args, ev):
    """脚本逃生舱:在驱动进程内跑用户 Python,注入 jadx 调用原语。"""
    import traceback as tb

    def _jadx(*a, **kw):
        timeout = kw.pop("timeout", args.timeout)
        return run_backend(_argv_prefix(jadx_path) + list(a), timeout=timeout)

    g = {"jadx": _jadx, "RE_ARGS": {k: v for k, v in vars(args).items()},
         "RE_BINARY": args.input, "RE_OUT": os.path.abspath(args.target) + ".result.json",
         "payload": None}
    try:
        with open(args.target, encoding="utf-8") as fh:
            src = fh.read()
        exec(compile(src, args.target, "exec"), g)
        payload = g.get("payload")
        if not isinstance(payload, dict):
            payload = {"note": "user script did not set `payload`"}
    except Exception:
        payload = {"fatal": "user script raised", "traceback": tb.format_exc()[-1500:]}
    payload["mode"] = "script"
    if payload.get("fatal"):
        # assert_note 是"恒 pass 的记录", 不能用来表达失败 —— 用户脚本崩了就是 fail。
        # 与 ida-batch.py:586 / bn-batch.py:495 / ghidra-batch.py:428 三处保持一致。
        ev.record("用户脚本执行完成", str(payload["fatal"]), "no exception")
    else:
        ev.assert_note("用户脚本产出键", sorted(payload.keys()))
    return payload


def main(argv=None):
    ap = UsageParser(
        description="headless jadx 驱动(8 动词 + 产物自证 + 脚本逃生舱)")
    ap.add_argument("mode", choices=list(VERBS))
    ap.add_argument("input", nargs="?", default="", help="输入 apk/dex/jar/目录/类名")
    ap.add_argument("target", nargs="?", default="", help="类全名/正则/插件子命令/脚本路径")
    ap.add_argument("--out", help="输出路径(decompile 是目录)")
    ap.add_argument("--envelope", action="store_true")
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--filter", default="")
    ap.add_argument("--min-len", type=int, default=6)
    ap.add_argument("--threads", type=int, default=16)
    # 注意:不注册 -m/--mode 选项。它和位置参数 mode(动词)同名,
    # argparse 同 dest 会互相覆盖;而且 jadx 的 -m 是"反编译模式",
    # 语义和动词完全无关。统一在 _main_impl 里从原始 argv 手工摘出来 → decomp_mode。
    ap.add_argument("--no-res", action="store_true")
    ap.add_argument("--no-src", action="store_true")
    ap.add_argument("--deobf", action="store_true")
    ap.add_argument("--show-bad-code", action="store_true")
    ap.add_argument("--escape-unicode", action="store_true")
    ap.add_argument("--no-imports", action="store_true")
    ap.add_argument("--add-debug-lines", action="store_true")
    ap.add_argument("--mappings", default="")
    ap.add_argument("--mappings-mode", default="")
    ap.add_argument("--output-format", default="")
    ap.add_argument("--script-arg", action="append", default=[], metavar="K=V")
    # ---- 缺口动词的专属开关（对齐官方 jadx-ai-mcp 的 query 参数名）----
    ap.add_argument("--kind", default="", help="components: activity/service/receiver/provider")
    ap.add_argument("--only-exported", action="store_true",
                    help="components: 只回 exported=true 的组件")
    ap.add_argument("--new-name", default="", help="rename-*: 新名字")
    ap.add_argument("--class-name", dest="class_name", default="",
                    help="rename-method/field/variable: 所属类全名")
    ap.add_argument("--signature", default="", help="rename-method: 参数签名，用于重载消歧")
    ap.add_argument("--var", default="", help="rename-variable: 原变量名")
    ap.add_argument("--reg", default="", help="rename-variable: 寄存器号，用于消歧")
    ap.add_argument("--ssa", default="", help="rename-variable: SSA 版本号，用于消歧")
    ap.add_argument("--name", default="",
                    help="method: 方法名（JadxProbe 的 q_method 必需此参数）")
    ap.add_argument("--position", default="",
                    help="nodes-at: 类代码里的字符偏移（0 起始）")
    ap.add_argument("--timeout", type=int, default=1800)
    return _main_impl(ap, argv)


def _main_impl(ap, argv):
    # mode 同时是位置参数(动词)和可选参数(-m),这里手工消歧:
    # argparse 里 dest 冲突,mode 位置参数先占位,后面从 raw argv 里捞 -m 的值。
    #
    # 同时把 jadx 的**原生短选项**映射到本驱动的长选项。理由:用户从 jadx 文档
    # 抄命令是常态,报 "unrecognized arguments: -r" 会让人以为驱动坏了。
    # 只映射语义完全一致的几个,不做猜测。
    NATIVE_ALIASES = {
        "-r": "--no-res",
        "-s": "--no-src",
        "-d": "--out",
        "-ds": "--out",
        "-j": "--threads",
        "--export-gradle": None,     # 尚未支持,显式报错优于静默忽略
    }
    raw = list(sys.argv[1:] if argv is None else argv)
    decomp_mode = ""
    cleaned = []
    i = 0
    while i < len(raw):
        tok = raw[i]
        if tok in ("-m", "--mode") and i + 1 < len(raw):
            decomp_mode = raw[i + 1]
            i += 2
            continue
        if tok.startswith("-m=") or tok.startswith("--mode="):
            decomp_mode = tok.split("=", 1)[1]
            i += 1
            continue
        if tok in NATIVE_ALIASES:
            alias = NATIVE_ALIASES[tok]
            if alias is None:
                print("本驱动暂不支持 jadx 原生选项 %s" % tok, file=sys.stderr)
                raise SystemExit(EXIT_USAGE)
            cleaned.append(alias)
            i += 1
            continue
        cleaned.append(tok)
        i += 1

    args = ap.parse_args(cleaned)
    args.decomp_mode = decomp_mode

    if args.mode == "script":
        if not args.target:
            print("script 需要 <user.py>", file=sys.stderr)
            return 2 if not args.envelope else EXIT_USAGE
        require_input(args.target, "用户脚本")
    elif args.mode in NEEDS_TARGET and not args.target:
        print("%s 需要 <目标>" % args.mode, file=sys.stderr)
        return 2 if not args.envelope else EXIT_USAGE

    if args.mode in SEMANTIC_QUERIES:
        # 语义层每次都真 load 一次输入, 不存在就没法开始 —— 直接用法错,
        # 不要让它在 JVM 里抛异常再翻译成 "查询失败"(那样看不出是路径错)。
        require_input(args.input, "输入文件")
        if args.mode in NEEDS_TARGET and not args.target:
            print("%s 需要 <类名[#成员名]>" % args.mode, file=sys.stderr)
            return 2 if not args.envelope else EXIT_USAGE

    if args.mode in ("info", "decompile", "single", "plugins", "script"):
        if args.mode != "plugins" and args.input:
            require_input(args.input, "输入文件")
    elif args.mode in ("strings", "search") and args.input:
        if not os.path.exists(args.input):
            print("输入不存在: %s" % args.input, file=sys.stderr)
            return 3 if not args.envelope else EXIT_USAGE

    jadx_path = find_jadx()
    if not jadx_path:
        hint = ("找不到 jadx。候选:\n" +
                "\n".join("    %s" % c for c in JADX_CANDIDATES) +
                "\n或设环境变量 JADX=<jadx.bat 路径>")
        print(hint, file=sys.stderr)
        return 5 if not args.envelope else EXIT_USAGE

    ver, _ = jadx_version(jadx_path)
    ev = Evidence(provider="jadx", provider_version=ver, operation=args.mode,
                  subject=args.input or args.target, authority=AUTHORITY_ARTIFACT)

    handlers = {"version": None, "decompile": cmd_decompile, "single": cmd_single,
                "info": cmd_info, "strings": cmd_strings, "search": cmd_search,
                "plugins": cmd_plugins, "script": cmd_script,
                # 语义层共用入口
                "semantics": cmd_semantic, "xrefs": cmd_semantic,
                "members": cmd_semantic, "method": cmd_semantic,
                "packages": cmd_semantic,
                "manifest": cmd_semantic, "components": cmd_semantic,
                "resources": cmd_semantic, "resource": cmd_semantic,
                "smali": cmd_semantic, "app-classes": cmd_semantic,
                "app-code": cmd_semantic, "main-activity": cmd_semantic,
                "rename-class": cmd_semantic, "rename-method": cmd_semantic,
                "rename-field": cmd_semantic, "rename-package": cmd_semantic,
                "rename-variable": cmd_semantic,
                "usages": cmd_semantic, "deps": cmd_semantic,
                "nodes-at": cmd_semantic, "method-detail": cmd_semantic}

    if args.mode == "version":
        run = run_backend(_argv_prefix(jadx_path) + ["--version"], timeout=120)
        payload = {"mode": "version", "version": ver, "entry": jadx_path,
                   "exit_code": run.exit_code, "stdout": (run.stdout or "").strip()[:400]}
        ev.assert_nonempty(ver, "能取到 jadx 版本号")
    else:
        try:
            payload = handlers[args.mode](None, jadx_path, args, ev)
        except Exception as exc:
            import traceback
            payload = {"mode": args.mode, "fatal": "unhandled: %s" % exc,
                       "traceback": traceback.format_exc()[-1500:]}
            ev.assert_no_crash(exc, payload)

    # 语义层走的是 jadx.api(JVM 内存索引), 不是 CLI —— 标清楚,
    # 否则下游会把 xref 图当成"文本搜索结果"来信任。
    payload.setdefault("_host", "jadx api (jvm)"
                       if args.mode in SEMANTIC_QUERIES else "jadx cli")
    payload["_provider_version"] = ver

    if args.out and args.mode not in ("decompile", "single"):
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


if __name__ == "__main__":
    sys.exit(main())
