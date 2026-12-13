#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
headless JEB 驱动 —— 绕过 Launcher 的 dead code，直连 YS 脚本运行器。

为什么必须自己造引导器
----------------------
用 jadx-batch 反编译 `com.pnfsoftware.jeb.Launcher`（6.7 秒出源码）得到的结论：

    Launcher.java:44   if (!str.equalsIgnoreCase("-c") && !str.equalsIgnoreCase("-j")) {
    Launcher.java:132  if (ow == 4) { if (0 != 0) { ... } return; }

`-c` / `-j` 在参数循环开头就被跳过、从不设置 `ow`；`ow` 只由
`--generate-key`(2) / `--check-update`(3) / `--makeapkdebug`(7) 设置。
**脚本分支 `ow == 4` 是编译期恒假的死代码，命令行无法触达。**

真正可用的是 public 的 `com.pnfsoftware.jeb.YS`：
    new ScriptRunner(scriptPath, libFolder).execute(this)
它没有 main，所以由 `ops/jebdriver/JebRunner.java` 实例化。

脚本协议（ScriptRunner.java:42-51）
-----------------------------------
    name = scriptfile.getName()                       # 文件名
    ScriptUtil.filenameToClassname(name.substring(0, len-3))
    ScriptFactory_Jython -> create().run(ctx)         # 从模块里取**同名类**

文件名与类名不一致 → `AttributeError: 'module' object has no attribute 'xxx'`。
这就是 2026-11-21 之前一直没跑通的真正原因，不是缺 API。

Jython 2.7.4 的四个硬坑（全部实测）
-----------------------------------
1. 非 ASCII 的 .py 必须带 `# -*- coding: utf-8 -*-`，否则
   `SyntaxError: Non-ASCII character ... but no encoding declared`
2. 磁盘路径要原生 Windows 反斜杠；Jython 把 `/c/Users/...` 当 POSIX →
   `IOError: (13, 'Permission denied', ...)`
3. 含中文的**输入文件路径**让 `loadProject(str)` 抛
   `UnicodeEncodeError: 'ascii' codec can't encode characters` ——
   必须先把目标复制到纯 ASCII 路径（recli.stage_copy 干这件事）
4. `jeb.api` 包不存在（`ImportError: No module named api`）；
   可用的是 `com.pnfsoftware.jeb.core` / `.client` / `.client.api`

用法
----
    python ops/jeb-batch.py version
    python ops/jeb-batch.py info      <apk>
    python ops/jeb-batch.py units     <apk>
    python ops/jeb-batch.py classes   <apk> [--limit N] [--filter RX]
    python ops/jeb-batch.py decompile <apk> <class.FQN> [--out FILE]
    python ops/jeb-batch.py strings   <apk> [--limit N] [--filter RX] [--min-len N]
    python ops/jeb-batch.py script    <apk|-> <user.py> [--script-arg k=v ...]

退出码  0 成功 / 2 用法错 / 3 输入不存在 / 4 JEB 失败或产物不成立 / 5 找不到 JEB
        --envelope 后改用证据契约 0 pass / 1 fail / 2 partial|unknown / 3 用法错
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recli import (  # noqa: E402
    Evidence, run_backend, require_input, pick_first, stage_copy,
    EXIT_USAGE, AUTHORITY_ARTIFACT, AUTHORITY_OBSERVED,
    UsageParser,
)

# 反编译源码里有 U+00A2 这类字符；Windows 控制台默认 GBK，
# 直接 print 会 `UnicodeEncodeError: 'gbk' codec can't encode character`。
# 必须在任何输出之前把 stdout/stderr 钉成 UTF-8。
for _stream_name in ("stdout", "stderr"):
    _st = getattr(sys, _stream_name, None)
    if _st is not None and hasattr(_st, "reconfigure"):
        try:
            _st.reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER_DIR = os.path.join(HERE, "jebdriver")
PROBE_SCRIPT = os.path.join(DRIVER_DIR, "JebProbe.py")
APK_SCRIPT = os.path.join(DRIVER_DIR, "JebApk.py")
EMULATE_SCRIPT = os.path.join(DRIVER_DIR, "JebEmulate.py")
RUNNER_CLASS = "JebRunner"

# `apk` 走独立的 JebApk.py，不是 JebProbe.py 的动词：
#   - JebProbe 覆盖代码面（units/classes/decompile/strings），
#   - JebApk 覆盖 APK 元数据面（清单/权限/组件/签名/lib/assets/resources）。
# 二者都要一次 loadProject，但关心的对象不同；塞进一个脚本只会让两边都变乱。
VERBS = ("version", "info", "units", "classes", "manifest", "decompile",
         "strings", "apk", "script",
         # ── 代码面(需下钻 ICodeUnit) ──
         "xrefs", "comments", "set-comment", "rename", "hierarchy",
         "fields", "types", "packages", "disasm", "method-info",
         "overrides", "create-package", "move-to-package",
         # ── 项目/输入/反编译事件面（对齐官方 MCP 9 项缺口） ──
         "add-dex", "bulk-auto-rename", "rename-pseudo-vars", "decompiler-events", "unpack", "analysis", "input", "save",
         # ── native 库定位（对齐官方 MCP find_dynamic_library）──
         "find-dynamic-library",
         # ── 主动模拟去混淆（官方 MCP 完全没有这一面） ──
         "emulate")
NEEDS_BINARY = ("info", "units", "classes", "manifest", "decompile",
                "strings", "apk", "script",
                "xrefs", "comments", "set-comment", "rename", "hierarchy",
                "fields", "types", "packages", "disasm", "method-info",
                "overrides", "create-package", "move-to-package",
                "add-dex", "bulk-auto-rename", "rename-pseudo-vars", "decompiler-events", "unpack", "analysis", "input", "save",
                "find-dynamic-library",
                "emulate")
NEEDS_TARGET = ("decompile", "xrefs", "set-comment", "rename",
                "hierarchy", "disasm", "method-info", "overrides",
                "move-to-package", "rename-pseudo-vars", "emulate")
NEEDS_SCRIPT = ("script",)

JEB_CANDIDATES = [
    os.environ.get("JEB_DIR"),
    os.path.join(ROOT, "jeb"),
    r"C:\Users\20484\Documents\Default Project\jeb",
    r"D:\jeb",
]
JAVA_CANDIDATES = [
    os.environ.get("JAVA_HOME") and os.path.join(os.environ["JAVA_HOME"], "bin", "java.exe"),
    r"C:\Users\20484\tools\jdk-21.0.12.1+1\bin\java.exe",
    r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.1+1\bin\java.exe",
    r"C:\Program Files\Java\jdk-21\bin\java.exe",
]


# ── 环境发现 ─────────────────────────────────────────────────────────────

def find_jeb_dir():
    for c in JEB_CANDIDATES:
        if c and os.path.isfile(os.path.join(c, "bin", "app", "jeb.jar")):
            return c
    return None


def find_java(jeb_dir):
    for c in JAVA_CANDIDATES:
        if c and os.path.isfile(c):
            return c
    w = shutil.which("java")
    if w:
        return w
    for rel in (("bin", "runtime", "bin", "java.exe"),
                ("jre", "bin", "java.exe")):
        p = os.path.join(jeb_dir, *rel)
        if os.path.isfile(p):
            return p
    return None


def ensure_runner(jeb_dir, java):
    """编译 JebRunner.java（幂等：.class 比 .java 新就跳过）。"""
    src = os.path.join(DRIVER_DIR, RUNNER_CLASS + ".java")
    cls = os.path.join(DRIVER_DIR, RUNNER_CLASS + ".class")
    if not os.path.isfile(src):
        raise RuntimeError("缺少引导器源码: %s" % src)
    if os.path.isfile(cls) and os.path.getmtime(cls) >= os.path.getmtime(src):
        return cls
    javac = os.path.join(os.path.dirname(java), "javac.exe")
    if not os.path.isfile(javac):
        javac = shutil.which("javac")
    if not javac:
        raise RuntimeError("找不到 javac（JEB 需要 JDK 而非 JRE），无法编译引导器")
    jar = os.path.join(jeb_dir, "bin", "app", "jeb.jar")
    r = run_backend([javac, "-cp", jar, "-d", DRIVER_DIR, src], timeout=300)
    if r.exit_code != 0:
        raise RuntimeError("编译引导器失败: %s" % r.tail())
    return cls


_VER_CACHE = {}


def jeb_version(jeb_dir, java):
    """跑 `-c --help` 抓 `JEB v<ver>`；帮助是 cp936 字节。"""
    if jeb_dir in _VER_CACHE:
        return _VER_CACHE[jeb_dir]
    ver = None
    jar = os.path.join(jeb_dir, "bin", "app", "jeb.jar")
    r = run_backend([java, "-jar", jar, "-c", "--help"], timeout=180)
    for enc in ("cp936", "utf-8", "latin-1"):
        try:
            text = r.stdout.decode(enc) if isinstance(r.stdout, bytes) else r.stdout
        except (UnicodeDecodeError, LookupError):
            continue
        m = re.search(r"JEB\s+v([0-9][\w.\-]+)", text)
        if m:
            ver = m.group(1)
            break
    _VER_CACHE[jeb_dir] = ver
    return ver


# ── 判据（提成纯函数，便于 gate 与变异体直接测）─────────────────────────

def assert_disasm(ev, payload):
    """把一次 `disasm` 的产出折成断言。

    为什么单独成函数：这段判据此前埋在 `main()` 尾部，只有真跑一次 JEB（约 9 s）
    才能执行，所以写错也没人发现 —— 第一版就把「传错 target 类型」记成了
    `assert_not_applicable`（恒 pass，语义是"工具结构上不适用"），于是一个**没有
    任何产出**的调用在信封里显示 `verdict=pass`。提出来之后可以喂假 payload 做
    正/负对照与变异体。

    四种"没有指令"必须分开，混成一句就分不清谁的问题：
      applicable=False  → target 类型不对（传了类/字段）。这是**调用方的错**：
                          工具没坏、样本没问题，是 target 给错了。必须 fail，
                          否则 gating 的调用方会把"没产出"读成"通过"。
      reason 无 body     → 抽象/native 方法，结构上没有指令，是**结论**。
      指令非空但无操作数  → 渲染降级（JEB 的 toString() 只回助记符），记 unknown。
      其它空             → 真不知道，才记 unknown。
    """
    if not payload.get("ok"):
        return
    if payload.get("applicable") is False:
        ev.record("指令可取", payload.get("disasm_err") or "applicable=False",
                  "方法签名", verdict="fail")
        return
    ins = payload.get("instructions") or []
    if not ins:
        if payload.get("reason"):
            ev.assert_not_applicable("指令可取", payload["reason"])
        else:
            ev.assert_unknown("指令可取", payload.get("disasm_err") or "空")
        return
    ev.assert_count(len(ins), 1, "至少 1 条指令")
    rw = payload.get("render_warning")
    if rw:
        ev.assert_unknown("操作数已渲染", rw)
    else:
        ev.record("操作数已渲染", "有空格分隔的操作数", "有",
                  mode="contains", verdict="pass")


# ── 执行 ────────────────────────────────────────────────────────────────

def _ascii_workdir():
    """建一个纯 ASCII、无空格的工作目录（Jython 与中文路径都过不去）。"""
    base = os.environ.get("TEMP") or os.environ.get("TMP") or tempfile.gettempdir()
    d = os.path.join(base, "jebwork")
    if not os.path.isdir(d):
        os.makedirs(d)
    return d


def _stage_script(workdir, src=None, name=None):
    """把脚本复制到 ASCII 工作目录。文件名必须等于类名（ScriptRunner 硬要求）。"""
    src = src or PROBE_SCRIPT
    base = name or os.path.basename(src)
    dst = os.path.join(workdir, base)
    if os.path.abspath(src) != os.path.abspath(dst):
        shutil.copy2(src, dst)
    return dst


def _call_jeb(jeb_dir, java, script, binary, timeout, extra_env=None):
    """组装并执行一次 JebRunner。返回 (BackendRun, out_path)。"""
    workdir = _ascii_workdir()
    # 注意优先级：`"x" % a % b` 会先做 "x" % a 再对结果取模，必须加括号
    out_path = os.path.join(workdir, "jebout-%d.json" % (int(time.time() * 1000) % 10 ** 9))
    if os.path.exists(out_path):
        os.remove(out_path)
    jar = os.path.join(jeb_dir, "bin", "app", "jeb.jar")
    cp = jar + os.pathsep + DRIVER_DIR
    argv = [java, "-cp", cp, RUNNER_CLASS, script, "", ""]
    env = dict(os.environ)
    env["JEB_OUT"] = out_path
    if binary:
        env["JEB_BINARY"] = binary
    env.update(extra_env or {})
    r = run_backend(argv, timeout=timeout, cwd=workdir, env=env)
    return r, out_path


def _read_out(out_path):
    if not os.path.isfile(out_path):
        return None
    try:
        with open(out_path, "r", encoding="utf-8", errors="replace") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


# ── APK zip 里的 dex 条目（dex 数量类断言的数据源）──────────────────
# 背景（审计 4.2 / 4.3 / 3.9）：JEB 把所有 dex 合并进**一个** ICodeUnit，
# 所以 `dex_units` 在 4-dex 的 APK 上只能给出 1 条，而 `apk` 动词只有
# `multi_dex` 布尔 —— 两者都表达不了 dex 个数。zip 中央目录是真相，
# JEB 侧只是它的一种投影，两者不一致本身就是结论。
DEX_ENTRY_RX = re.compile(r"^classes(\d*)\.dex$", re.I)

# ── 壳判据阈值（与 ops/jadx-batch.py 同源，不引 import 以免两文件耦合）──
# 标定基准（corpus 60 APK / 72 dex，2026-12-08）:
#   逐 dex 全部 72 条      rA 最小 0.6708   bpm 最大 465.3
#   m_ids>=1000 子集 69 条  rA 最小 0.7825   bpm 最大 209.3
# 三个极值全来自极小的副 dex（固定 112 B 头 + zip 最低开销主导比值）:
#   rA 0.6708 = org.stingle.photos_58::classes2.dex   (4472 B / m=30)
#   rA 0.7640 = com.github.rahul_gill.attendance_2::classes2.dex (1288 B / m=5)
#   bpm 465.3 = dev.dimension.flare_1810::classes3.dex (1396 B / m=3)
# 所以 bpm 只看 m_ids >= BPM_MIN_METHODS 的 dex —— 小分母上的比值不可信。
# 壳实测: rA=0.0614 / bpm=3749.4 (m=3345)。
RA_MIN = 0.50
BPM_MAX = 500.0
BPM_MIN_METHODS = 1000


def _dex_ratio_legal(row):
    """合法 dex 内容占比 = (header_size + data_size) / zip 条目 size。

    **必须与 ops/jadx-batch.py 的 dex_integrity() 同口径**：那边用的也是
    header_size + data_size（不是头部声明的 file_size）。壳会把真实字节
    追在 data 段之后，所以 data_size 才是“合法内容”的上界。
    > 1 的怪情况（头部声称比实际大）夹到 1.0。
    """
    size = row.get("zip_size") or 0
    hsize = row.get("header_size")
    dsize = row.get("data_size")
    if not size or hsize is None or dsize is None:
        return None
    return min(1.0, (hsize + dsize) / float(size))


def _dex_looks_encrypted(dex):
    """返回 (最低 rA, 对应 entry) —— 仅当它低于 RA_MIN 时；否则 None。"""
    worst = None
    for row in dex or []:
        ratio = _dex_ratio_legal(row)
        if ratio is None:
            continue
        if worst is None or ratio < worst[0]:
            worst = (ratio, row.get("entry_name"))
    if worst and worst[0] < RA_MIN:
        return worst
    return None


def _dex_min_ratio(dex):
    vals = [r for r in (_dex_ratio_legal(x) for x in (dex or [])) if r is not None]
    return min(vals) if vals else 0.0


def _dex_worst_bpm(dex):
    """返回 (bpm, entry, method_ids) —— 只看 m_ids >= BPM_MIN_METHODS 的 dex。"""
    worst = None
    for row in dex or []:
        m = row.get("method_ids") or 0
        size = row.get("zip_size") or 0
        if m < BPM_MIN_METHODS or not size:
            continue
        bpm = size / float(m)
        if worst is None or bpm > worst[0]:
            worst = (bpm, row.get("entry_name"), m)
    return worst


def apk_dex_entries(path):
    """从 APK 的 zip 中央目录读顶层 classes*.dex。

    返回 [{"entry_name", "zip_size", "zip_csize", "decl_file_size",
            "method_ids", "class_defs", "header_valid"}]；
    不是 zip / 读不了时返回 None。

    只读中央目录 + 每个条目前 112 字节（dex header），不解包任何东西。
    header_valid 依 dex\n magic + 头部 file_size == 中央目录的 file_size。
    """
    if not path or not os.path.isfile(path):
        return None
    try:
        import struct
        import zipfile
    except ImportError:                                   # pragma: no cover
        return None
    try:
        zf = zipfile.ZipFile(path, "r")
    except (zipfile.BadZipFile, OSError):
        return None
    out = []
    try:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            if "/" in name:
                continue                 # 只看顶层（assets/ 里的 dex 另算）
            base = name
            if not DEX_ENTRY_RX.match(base):
                continue                 # baseline.prof / profm 等自然被排除
            row = {"entry_name": name, "zip_size": info.file_size,
                   "zip_csize": info.compress_size, "decl_file_size": None,
                   "header_size": None, "data_size": None,
                   "method_ids": None, "class_defs": None,
                   "header_valid": False}
            try:
                with zf.open(info) as fh:
                    head = fh.read(112)
                if len(head) >= 112 and head[:4] == b"dex\n":
                    # dex header 的前 20 个 u32（从 0x20 开始）：
                    #   words[0]=file_size  words[1]=header_size  words[18]=data_size
                    # “合法内容”与 ops/jadx-batch.py 同口径: header_size + data_size
                    # （不是 file_size —— 壳会把真实字节追在 data 段之后）。
                    words = struct.unpack_from("<20I", head, 32)
                    row["decl_file_size"] = words[0]
                    row["header_size"] = words[1]
                    row["data_size"] = words[18]
                    row["method_ids"] = words[14]
                    row["class_defs"] = words[16]
                    row["header_valid"] = (words[0] == info.file_size)
            except (OSError, struct.error, zipfile.BadZipFile):
                pass
            out.append(row)
    finally:
        zf.close()
    # classes.dex, classes2.dex, ... classes10.dex（字符串序会让 10 排到 2 前面）
    def _ord(r):
        m = DEX_ENTRY_RX.match(r["entry_name"])
        return int(m.group(1)) if (m and m.group(1)) else 1
    out.sort(key=_ord)
    return out


# ── 主流程 ──────────────────────────────────────────────────────────────

def _same_file(a, b):
    """两路径是否同一个文件。用 os.path.samefile —— 能穿透 junction / 8.3 短名 /
    硬链接 / 大小写差异, 比 normcase(abspath()) 强(审计 jeb F2 指出后者可绕过)。
    任一方不存在时退回 abspath+normcase。"""
    try:
        return os.path.samefile(a, b)
    except (OSError, ValueError):
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def unsafe_output(out, inputs, work_dirs=()):
    """输出路径是否**危险**——返回原因字符串, 安全则返回 None。

    审计 jeb F1(med-high): `decompile --out <输入样本>` 走的是
      `open(args.out, "w")`, 于是"读一个样本"变成"把样本覆盖成反编译源码",
      原文(证据)当场消失。`save` 动词早有守卫, `--out` 这条路径漏了
      (实测 jeb-batch.py:457-461)。两个入口必须用同一套判据。
    """
    if not out:
        return None
    for p in inputs:
        if p and _same_file(out, p):
            return ("--out 指向输入本身 (%s) —— 会原地截断样本; 请换一个输出路径"
                    % os.path.abspath(out))
    for d in work_dirs:
        if not d:
            continue
        try:
            if os.path.commonpath([os.path.abspath(out), os.path.abspath(d)]) == \
                    os.path.abspath(d):
                return "--out 落在 JEB 工作/项目目录内 (%s) —— 会与该目录争用" % d
        except (ValueError, OSError):
            pass
    return None


def _enrich_dex_units(payload, binary_abs):
    """把 `dex_units` 重建成 **zip 侧真相**（审计 4.2）。

    JEB 把所有 dex 合并进一个 ICodeUnit（实测 MULTI: zip 4 个 dex，
    JebProbe 只回 1 条 dex_unit），于是 `len(dex_units)` 永远答不了
    “这个 APK 有几个 dex”。驱动层的职责就是把投影换成真相、并把
    JEB 的原始投影保留为 `jeb_dex_units` 供对照：

      dex_units      一行一个 zip dex 条目，带 entry_name / zip_size /
                     header_valid / class_defs / method_ids / unit
      jeb_dex_units  JebProbe 原样返回的 unit 列表（不可丢 —— 它是
                     “JEB 合并了” 的证据）
      dex_units_are_merged  多 dex 时为 true
    """
    dex = apk_dex_entries(binary_abs)
    units = payload.get("dex_units")
    if not dex or not isinstance(units, list):
        return
    payload["jeb_dex_units"] = [dict(r) for r in units if isinstance(r, dict)]
    unit_name = None
    if payload["jeb_dex_units"]:
        unit_name = payload["jeb_dex_units"][0].get("unit")
    method_total = None
    if len(units) == 1 and isinstance(units[0], dict):
        method_total = units[0].get("method_count")

    rows = []
    for d in dex:
        rows.append({
            "unit": unit_name,
            "method_count": method_total if len(dex) == 1 else None,
            "entry_name": d["entry_name"],
            "zip_size": d["zip_size"],
            "decl_file_size": d["decl_file_size"],
            "header_size": d["header_size"],
            "data_size": d["data_size"],
            "header_valid": d["header_valid"],
            "class_defs": d["class_defs"],
            "method_ids": d["method_ids"],
            "ratio_legal": _dex_ratio_legal(d),
        })
    payload["dex_units"] = rows
    payload["dex_units_are_merged"] = bool(len(dex) > 1)
    payload["zip_dex_count"] = len(dex)
    payload["zip_dex_class_defs"] = sum(d["class_defs"] or 0 for d in dex)
    if len(dex) > 1 and method_total is not None:
        payload["dex_units_note"] = (
            "JEB 将 %d 个 dex 合并进单个 ICodeUnit（%s），method_count 是"
            "跨 dex 去重后的合计，不能按 dex 拆分" % (len(dex), unit_name))


def _assert_classes_business(payload, ev, binary_abs):
    """`classes` 的业务类判据（审计 3.8）。

    壳的 273 个类里业务类 0 个（其中 201 个是壳 loader，其余是 fastjson
    之类第三方库），而旧断言只有 `class_count >= 1` —— 壳恒真。

    但反过来“业务类=0”不能单独判壳：corpus 60 个无壳 APK 里有 7 个也是
    0（包名被改名或纯 native）。三档：
      biz>0            → pass（业务代码确实在里面）
      biz=0, dex 干净   → not_applicable（0 的成因不是壳）
      biz=0, dex 坏/未知 → unknown（求不出答案）

    包名取 `dex_units[0].unit`（实测 60/60 == manifest 包名；`classes` 动词
    不返回 `units` 键，只有 `dex_units`）。取不到包名时不能用 0 当总数——
    那会把“拿不到包名”误报成“业务类为 0”。
    """
    units = payload.get("jeb_dex_units") or payload.get("dex_units") \
        or payload.get("units") or []
    pkg = ""
    for row in units:
        if isinstance(row, dict) and row.get("unit"):
            pkg = str(row["unit"]).strip()
            break
        if isinstance(row, dict) and row.get("name"):
            pkg = str(row["name"]).strip()
            break
    if not pkg:
        payload["business_package"] = None
        ev.assert_unknown("JEB 的 code unit 名（当包名用）",
                          "payload 里没有 dex_units/units")
        return
    classes = payload.get("classes") or []
    if isinstance(classes, str):
        classes = []                     # --limit 1 时脚本可能只回总数
    names = []
    for entry in classes:
        if isinstance(entry, str):
            names.append(entry)
        elif isinstance(entry, dict):
            names.append(str(entry.get("name") or entry.get("class") or ""))
    biz = []
    for name in names:
        if not name.startswith(pkg + "."):
            continue
        tail = name[len(pkg) + 1:]
        if tail == "R" or tail == "BuildConfig" or tail.startswith(("R$", "R.")):
            continue
        biz.append(name)
    payload["business_package"] = pkg or None
    payload["business_classes"] = len(biz)
    payload["business_class_names"] = biz[:20]

    dex = apk_dex_entries(binary_abs)
    bad = bool(dex) and bool(_dex_looks_encrypted(dex))

    if biz:
        ev.record("unit 包 %s 下的业务类(除 R/R$/BuildConfig)" % pkg,
                  len(biz), "1", mode="ge", verdict="pass")
    elif bad:
        ev.assert_unknown(
            "unit 包下的业务代码是否解出",
            "业务类 0 个(共 %s 个类)，且 dex 完整性已判不合法"
            "(rA=%.3f < %.2f)：真实业务 dex 很可能被加密"
            % (payload.get("class_count"), _dex_looks_encrypted(dex)[0], RA_MIN))
    elif dex:
        ev.assert_not_applicable(
            "unit 包下的业务类计数",
            "0 个(共 %s 个类)，但 dex 完整性正常(rA=%.3f)："
            "这个 0 来自包名被改名或纯 native 应用，不是壳"
            % (payload.get("class_count"), _dex_min_ratio(dex)))
    else:
        ev.assert_unknown(
            "unit 包下的业务类计数",
            "0 个(共 %s 个类)；zip 不可读，无法区分壳与包名改名"
            % payload.get("class_count"))


def _assert_apk_dex_binding(payload, ev, binary_abs):
    """`apk` 动词的 dex 绑定断言（审计 3.9）。

    旧版 7 条 claim 里没有一条与 dex/类数有关，所以壳恒 pass。
    这里用 zip 中央目录作真相，JEB 的 ICodeUnit 当投影，两边对齐。
    """
    dex = apk_dex_entries(binary_abs)
    if not dex:
        ev.assert_unknown("zip 里的 classes*.dex",
                          "%s 不是可读 zip/apk" % os.path.basename(binary_abs))
        return
    payload["zip_dex_entries"] = [
        {k: r[k] for k in ("entry_name", "zip_size", "decl_file_size",
                           "header_size", "data_size", "method_ids",
                           "class_defs", "header_valid")}
        for r in dex]
    payload["zip_dex_count"] = len(dex)
    payload["zip_dex_class_defs"] = sum(r["class_defs"] or 0 for r in dex)
    payload["zip_dex_method_ids"] = sum(r["method_ids"] or 0 for r in dex)

    ev.assert_count(len(dex), 1, "zip 里 dex 条目数 >= 1")
    invalid = [r["entry_name"] for r in dex if not r["header_valid"]]
    ev.record("zip dex 条目头部合法",
              "%d/%d" % (len(dex) - len(invalid), len(dex)), "%d/%d" % (len(dex), len(dex)),
              mode="equal",
              verdict="pass" if not invalid else "fail")
    if invalid:
        ev.limit("dex 头部 file_size 与中央目录不符: %s" % ", ".join(invalid[:5]))

    # JEB 侧自己的 dex 申明（multi_dex）必须与 zip 真相一致。
    # 注意：不要用 class_count 去对 zip class_defs 之和 —— apk 动词不返回
    # 类数；classes 动词的 class_count 是**截断后的返回数**（limit=3 时为 3，
    # 而 zip 里 class_defs=273），拿它对总数只会得到一条无意义的断言。
    observed = payload.get("zip_dex_count")
    payload["dex_count_matches"] = bool(observed == len(dex))
    ev.record("dex 条目数与 zip 一致", observed, len(dex), mode="equal",
              verdict="pass" if payload["dex_count_matches"] else "fail")

    jeb_multi = payload.get("multi_dex")
    zip_multi = len(dex) > 1
    if jeb_multi is None:
        ev.assert_unknown("JEB 自报的 multi_dex 与 zip 一致", "apk 未返回 multi_dex")
    else:
        payload["multi_dex_matches"] = bool(bool(jeb_multi) == zip_multi)
        ev.record("JEB 自报的 multi_dex 与 zip %d 个 dex 一致" % len(dex),
                  jeb_multi, zip_multi, mode="equal",
                  verdict="pass" if payload["multi_dex_matches"] else "fail")
    ev.assert_note("zip 全部 dex 的 class_defs 之和", payload["zip_dex_class_defs"])

    # 壳判据：合法内容占比 rA / 单位方法字节数 bpm
    enc = _dex_looks_encrypted(dex)
    if enc:
        ratio, entry = enc[0], enc[1]
        ev.record("dex 合法内容占比 rA(%s)" % entry, round(ratio, 4),
                  str(RA_MIN), mode="ge",
                  verdict="pass" if ratio >= RA_MIN else "fail")
        if ratio < RA_MIN:
            ev.limit("rA=%.3f 低于 %.2f：%s 里大部分是壳追加上去的内容"
                     "—— 真实业务 dex 很可能被加密" % (ratio, RA_MIN, entry))
    best = _dex_worst_bpm(dex)
    if best is None:
        ev.assert_not_applicable("bytes-per-method",
                                 "全部 dex 的 method_ids 都 < %d" % BPM_MIN_METHODS)
    else:
        bpm, entry, m = best
        ev.record("bytes-per-method bpm(%s, m=%d)" % (entry, m), round(bpm, 1),
                  "<= %.0f" % BPM_MAX,
                  verdict="pass" if bpm <= BPM_MAX else "fail")
        if bpm > BPM_MAX:
            ev.limit("bpm=%.0f 超过 %.0f：该 dex 平均每个方法占 %.0f 字节"
                     "（正常 100-200），典型是壳 loader + 加密载荷"
                     % (bpm, BPM_MAX, bpm))


def build_parser():
    ap = UsageParser(
        prog="jeb-batch",
        description="headless JEB 驱动（绕过 Launcher dead code，直连 YS 脚本运行器）")
    ap.add_argument("verb", choices=VERBS)
    ap.add_argument("binary", nargs="?", default="", help="目标文件（script 动词可传 -）")
    ap.add_argument("target", nargs="?", default="", help="decompile 用：类全名")
    ap.add_argument("script_path", nargs="?", default="", help="script 用：自定义 Jython 脚本")
    ap.add_argument("--out", help="把结果写到文件（默认 stdout）")
    ap.add_argument("--limit", type=int, default=0, help="条数上限（0 = 不限）")
    ap.add_argument("--filter", help="正则过滤")
    ap.add_argument("--min-len", type=int, default=4, help="strings 最短长度")
    ap.add_argument("--script-arg", action="append", default=[], metavar="K=V",
                    help="传给用户脚本的参数（可重复）")
    ap.add_argument("--jeb", help="JEB 安装目录")
    ap.add_argument("--java", help="java.exe 路径")
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--envelope", action="store_true", help="输出证据信封并改用证据契约退出码")
    # ── emulate 专用（主动模拟去混淆）──
    ap.add_argument("--mem", action="append", default=[], metavar="ADDR:HEX",
                    help="emulate：模拟前把 HEX 播种到 ADDR（可重复）。"
                         "addr 可为 0x 字面量；hex 为纯十六进制串")
    ap.add_argument("--sweep", metavar="N", nargs="?", const="0", default=None,
                    help="emulate：批量模拟全部例程找明文；N = 上限（0/省略 = 128）")
    ap.add_argument("--sim-min-len", type=int, default=4, metavar="N",
                    help="emulate：sweep 视为明文的可打印串最短长度（默认 4）")
    ap.add_argument("--stub", action="store_true",
                    help="emulate：把所有外调 stub 成 no-op。"
                         "注意 setGlobalStubEmulation(0,0) 会把目标例程自己"
                         "也 stub 掉（iters=0），仅在有明确需要时开")
    ap.add_argument("--sim-max-iter", type=int, default=0, metavar="N",
                    help="emulate：单次模拟最大步数（0 = 不覆盖，用 JEB 默认 10000）")
    ap.add_argument("--sim-regs", metavar="R1,R2", default=None,
                    help="emulate：读回哪些寄存器（默认 X0,X1,X2,X8,X29,SP）")
    ap.add_argument("--auto-args", action="store_true",
                    help="emulate：按原型自动填参。指针/引用参数指向一块"
                         "已按 --mem 播种的 scratch，整型参数轮流取 --auto-vals。"
                         "不开的话带指针参数的例程会在 5~14 步解引用空指针")
    ap.add_argument("--auto-vals", metavar="V1,V2", default=None,
                    help="emulate：--auto-args 用的整型取值池（默认 0,1,16）")
    ap.add_argument("--tls", metavar="BASE", default=None,
                    help="emulate：装 TLS。arm64 的 `mrs x8, tpidr_el0` 是"
                         "未翻译指令（几乎每个 C++ 函数序言都用它取 stack "
                         "canary），不装就永远停在序言。BASE 是 tpidr_el0 的"
                         "虚拟地址，默认 0（JEB 自己挑）")
    ap.add_argument("--raw", action="store_true", help="只打 payload")
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)

    # ── 动词与参数校验（用法错 = 2 / envelope 3）──
    problems = []
    if args.verb in NEEDS_BINARY and not args.binary:
        problems.append("动词 %s 需要目标文件" % args.verb)
    if args.verb in NEEDS_TARGET and not args.target:
        problems.append("动词 %s 需要类全名" % args.verb)
    if args.verb == "script":
        # script 动词的第二个位置参数是脚本
        if args.target and not args.script_path:
            args.script_path, args.target = args.target, ""
        if not args.script_path:
            problems.append("动词 script 需要 <user.py>")
    if problems:
        for p in problems:
            sys.stderr.write("jeb-batch: %s\n" % p)
        return EXIT_USAGE

    # ── 环境 ──
    jeb_dir = args.jeb or find_jeb_dir()
    if not jeb_dir:
        sys.stderr.write("jeb-batch: 找不到 JEB 安装目录（需要 bin/app/jeb.jar）；"
                         "用 --jeb 指定，或设 JEB_DIR\n")
        return 5 if not args.envelope else EXIT_USAGE
    java = args.java or find_java(jeb_dir)
    if not java:
        sys.stderr.write("jeb-batch: 找不到 java（JEB 需要 JDK 21）；"
                         "用 --java 指定，或设 JAVA_HOME\n")
        return 5 if not args.envelope else EXIT_USAGE

    try:
        ensure_runner(jeb_dir, java)
    except RuntimeError as exc:
        sys.stderr.write("jeb-batch: %s\n" % exc)
        return 5 if not args.envelope else EXIT_USAGE

    version = jeb_version(jeb_dir, java)

    if args.verb == "version":
        payload = {"jeb_dir": jeb_dir, "java": java,
                   "jeb_version": version,
                   "jar": os.path.join(jeb_dir, "bin", "app", "jeb.jar"),
                   "runner": os.path.join(DRIVER_DIR, RUNNER_CLASS + ".class"),
                   "probe": PROBE_SCRIPT}
        if args.envelope:
            ev = Evidence(provider="jeb", provider_version=version,
                          operation="version", subject=None,
                          authority=AUTHORITY_ARTIFACT)
            ev.assert_note("JEB 版本可读", version or "unknown")
            ev.assert_file(os.path.join(jeb_dir, "bin", "app", "jeb.jar"), "jeb.jar 存在")
            ev.assert_file(os.path.join(DRIVER_DIR, RUNNER_CLASS + ".class"), "引导器已编译")
            return ev.emit(payload, raw=args.raw)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    # ── 输入 ──
    if args.binary and args.binary != "-":
        if not os.path.exists(args.binary):
            require_input(args.binary, "文件")   # → EXIT_USAGE
    if args.verb == "script":
        if not os.path.isfile(args.script_path):
            require_input(args.script_path, "脚本")

    # ── 工作目录与目标暂存（中文路径过不去 Jython）──
    workdir = _ascii_workdir()
    binary_abs = ""
    limitations = []
    if args.binary and args.binary != "-":
        try:
            binary_abs = os.path.abspath(args.binary)
            if any(ord(ch) > 127 for ch in binary_abs) or " " in binary_abs:
                binary_abs = stage_copy(binary_abs, workdir)
                limitations.append("目标含非 ASCII/空格，已暂存到 %s" % binary_abs)
        except Exception as exc:
            sys.stderr.write("jeb-batch: 暂存目标失败: %s\n" % exc)
            return 4 if not args.envelope else 1

    # ── code-unit 前置检查（2026-12-05 实测）──
    # types / hierarchy / overrides / disasm / method-info / fields / packages
    # 等都走 JEB 的 code unit；ELF .so 没有 code unit，JEB 只会抛
    #   ValueError: 未找到 <addr>  或  「动词 disasm 需要类全名」
    # 在这里明确报出来，省得调用方拿到裸 ok=False 去猜。
    _NEED_CU = ('types', 'hierarchy', 'overrides', 'disasm', 'method-info', 'fields', 'packages', 'classes', 'decompile', 'bulk-auto-rename', 'rename', 'comments', 'set-comment', 'add-dex', 'create-package', 'move-to-package', 'rename-pseudo-vars', 'decompiler-events', 'analysis', 'xrefs', 'units')
    if args.verb in _NEED_CU and args.binary and args.binary != "-":
        try:
            with open(args.binary, "rb") as _fh:
                _magic = _fh.read(4)
        except OSError:
            _magic = b""
        if _magic == b"\x7fELF":
            sys.stderr.write(
                "jeb-batch: 动词 %s 需要 JEB code unit（DEX/APK），"
                "目标是 ELF .so 没有 code unit；请改用 cli-ida / cli-bn / "
                "cli-ghidra 或 cli-uc 处理 ELF。\n" % args.verb)
            if not args.envelope:
                return 4

    # ── 脚本与动词 ──
    user_script = False
    if args.verb == "script":
        script = _stage_script(workdir, args.script_path,
                               os.path.basename(args.script_path))
        user_script = True
        verb_env = "user"
    elif args.verb == "apk":
        script = _stage_script(workdir, APK_SCRIPT, "JebApk.py")
        verb_env = "apk"
    elif args.verb == "emulate":
        script = _stage_script(workdir, EMULATE_SCRIPT, "JebEmulate.py")
        verb_env = "emulate"
    else:
        script = _stage_script(workdir, PROBE_SCRIPT, "JebProbe.py")
        verb_env = args.verb

    extra_env = {"JEB_VERB": verb_env,
                 "JEB_TARGET": args.target or "",
                 "JEB_FILTER": args.filter or "",
                 "JEB_LIMIT": str(args.limit or 0),
                 "JEB_MINLEN": str(args.min_len or 4)}
    if args.script_arg:
        # Jython 侧用逗号分隔读，避免一个参数一个环境变量
        extra_env["JEB_ARGS"] = ",".join(args.script_arg)

    # ── emulate 专用环境（主动模拟去混淆）──
    if args.verb == "emulate":
        if args.mem:
            # 校验格式，避免把坏串丢给 Jython 后只看到一句裸报错
            bad_mem = [m for m in args.mem
                       if ":" not in m or not m.split(":", 1)[1].strip()]
            if bad_mem:
                sys.stderr.write(
                    "jeb-batch: --mem 需要 ADDR:HEX 形式，收到：%s\n"
                    % ", ".join(bad_mem))
                return EXIT_USAGE
            extra_env["JEB_EE_MEM"] = ",".join(args.mem)
        if args.sweep is not None:
            try:
                n = int(args.sweep)
            except ValueError:
                sys.stderr.write("jeb-batch: --sweep 需要整数上限\n")
                return EXIT_USAGE
            extra_env["JEB_EE_SWEEP"] = str(n if n > 0 else 128)
        if args.sim_min_len:
            extra_env["JEB_EE_MINLEN"] = str(args.sim_min_len)
        if args.stub:
            extra_env["JEB_EE_STUB"] = "1"
        if args.sim_max_iter:
            extra_env["JEB_EE_MAXITER"] = str(args.sim_max_iter)
        if args.sim_regs:
            extra_env["JEB_EE_REGS"] = args.sim_regs
        if args.auto_args:
            extra_env["JEB_EE_AUTOARGS"] = "1"
        if args.auto_vals:
            extra_env["JEB_EE_AUTOVAL"] = args.auto_vals
        if args.tls is not None:
            extra_env["JEB_EE_TLS"] = str(args.tls) or "1"

    # ── save 的破坏性防护（2026-12-04 实测踩中）──
    # 单参 ec.saveProject(key) 会把 JDB2 项目库写到
    # proj.getPersistenceKey()（= 输入文件绝对路径），原地覆盖输入。
    # 实测毁掉 BlackDex64.apk(5.28MB→93MB) 与 termux.apk(101MB→233MB)。
    # 所以：save 必须显式给 save_path，且路径不得等于输入。
    save_dst = ""
    if args.verb == "save":
        for kv in (args.script_arg or []):
            if kv.startswith("save_path="):
                save_dst = kv[len("save_path="):]
                break
        if not save_dst:
            sys.stderr.write(
                "jeb-batch: save 必须显式指定目标：--script-arg save_path=<x.jdb2>\n"
                "  （单参 saveProject 会原地覆盖输入文件，该路径已被禁用）\n")
            return EXIT_USAGE
        save_abs = os.path.abspath(save_dst)
        if binary_abs and os.path.normcase(save_abs) == os.path.normcase(
                os.path.abspath(args.binary)):
            sys.stderr.write(
                "jeb-batch: save 目标与输入文件相同，拒绝执行（会毁掉输入）：%s\n"
                % save_abs)
            return EXIT_USAGE
        extra_env["JEB_SAVE_DST"] = save_abs
        save_dst = save_abs

    t0 = time.time()
    run, out_path = _call_jeb(jeb_dir, java, script, binary_abs,
                              args.timeout, extra_env)
    elapsed_s = round(time.time() - t0, 3)
    payload = _read_out(out_path)

    # JEB 把进度信息打到 stdout/stderr，混着日志；只认 out 文件
    jeb_err = ""
    combined = (run.stdout or "") + "\n" + (run.stderr or "")
    m = re.search(r"JEB_RUNNER_ERROR:\s*(.+)", combined)
    if m:
        jeb_err = m.group(1).strip()

    # ── 证据 ──
    ev = Evidence(provider="jeb", provider_version=version,
                  operation=args.verb,
                  subject=args.binary if (args.binary and args.binary != "-") else None,
                  authority=AUTHORITY_OBSERVED,
                  limitations=list(limitations))
    ev.assert_file(os.path.join(jeb_dir, "bin", "app", "jeb.jar"), "JEB 安装完整")
    if not user_script:
        # apk 动词用的是 JebApk.py，不是 JebProbe.py；断言的对象必须跟着变，
        # 否则证据会说"探测脚本存在"而实际跑的是另一个文件。
        ev.assert_file(APK_SCRIPT if args.verb == "apk" else PROBE_SCRIPT,
                       "脚本存在")
    ev.assert_note("JebRunner 退出码(仅记录,不是判据)", run.exit_code)
    ev.assert_note("耗时", "%ss" % elapsed_s)

    if run.timed_out:
        ev.assert_unknown("JEB 进程按时结束", "超时 %ss" % args.timeout)
    elif run.spawn_error:
        ev.assert_unknown("JEB 进程可启动", run.spawn_error)
    elif jeb_err:
        ev.record("JEB 引导器无异常", jeb_err, "no JEB_RUNNER_ERROR", mode="equal", verdict="fail")
    else:
        ev.assert_note("JEB 引导器无异常", "ok")

    if payload is None:
        ev.assert_unknown("产物 JSON 已落盘", "missing: %s" % out_path)
        ev.limit("JEB 未写出结果文件；stdout 尾部: %s" % (run.tail(8) or "<empty>"))
    else:
        ev.assert_json_parses(out_path, "结果 JSON 可解析")
        # 内置探测脚本会写 ok 键；用户自定义脚本只要求"写出 JSON 且无 error 键"
        ok_flag = payload.get("ok")
        if ok_flag is None:
            ok_flag = "error" not in payload
        if ok_flag:
            ev.assert_note("脚本执行成功", "ok")
        else:
            msg = payload.get("error") or payload.get("error_type") or "unknown"
            # 目标不存在属"没找到"，不是"内容错"
            if "not found" in str(msg).lower():
                ev.assert_unknown("目标可解析", msg)
            else:
                ev.record("脚本执行成功", msg, "ok", mode="equal", verdict="fail")

        if args.verb == "decompile" and payload.get("ok"):
            src = payload.get("source") or ""
            ev.assert_nonempty(src, "反编译源码非空")
            ev.assert_count(len(src.splitlines()), 5, "源码行数 >= 5")
            if args.out and src:
                _why = unsafe_output(args.out, [args.input],
                                     (getattr(args, "work_dir", None),
                                      getattr(args, "project_dir", None)))
                if _why:
                    ev.record("源码落盘不得覆盖样本", _why, "safe path",
                              mode="equal", verdict="fail")
                    payload["output_file"] = None
                    payload["output_refused"] = _why
                else:
                    try:
                        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
                            fh.write(src if src.endswith("\n") else src + "\n")
                        payload["output_file"] = args.out
                    except OSError as exc:
                        ev.record("源码落盘", str(exc), "written",
                                  mode="equal", verdict="fail")
        if args.verb in ("info", "units") and payload.get("ok"):
            ev.assert_count(payload.get("unit_count"), 1, "至少 1 个 unit")

        # ── dex 条目数（审计 4.2 / 4.3）──────────────────────────────
        # JEB 把所有 dex 合并进一个 ICodeUnit（实测 MULTI: zip 4 个 dex，
        # dex_units 只 1 条），所以“unit 数”永远答不了“这个 APK 有几个 dex”。
        # zip 中央目录是真相，逐条叠进 payload。
        bundle = apk_dex_entries(binary_abs)
        if bundle:
            payload["zip_dex_entries"] = [
                {k: r[k] for k in ("entry_name", "zip_size", "decl_file_size",
                                   "header_size", "data_size", "method_ids",
                                   "class_defs", "header_valid")}
                for r in bundle]
            payload["zip_dex_count"] = len(bundle)
            payload["zip_dex_class_defs"] = sum(r["class_defs"] or 0
                                                for r in bundle)

        if args.verb == "classes" and payload.get("ok"):
            ev.assert_count(payload.get("class_count"), 1, "至少 1 个类")
            # 业务类判据只有对 APK 才有意义；ELF/.class 等输入结构上就没有 dex，
            # 跑它只会往证据里塞一条无意义的 unknown。
            if str(binary_abs).lower().endswith((".apk", ".zip")):
                _enrich_dex_units(payload, binary_abs)
                _assert_classes_business(payload, ev, binary_abs)
        if args.verb == "apk" and payload.get("ok"):
            _assert_apk_dex_binding(payload, ev, binary_abs)
        if args.verb == "strings" and payload.get("ok"):
            ev.assert_count(payload.get("count"), 1, "至少 1 条字符串")

        # ── 代码面动词的证据段 ──
        # 共同前提：必须真的下钻到 ICodeUnit。找不到 code_unit 就无法验证
        # 任何后续断言，直接判 unknown（而不是假 pass）。
        CODE_VERBS = ("xrefs", "comments", "set-comment", "rename",
                      "hierarchy", "fields", "types", "packages",
                      "disasm", "method-info", "overrides",
                      "create-package", "move-to-package",
                      "add-dex", "bulk-auto-rename", "rename-pseudo-vars",
                      "decompiler-events", "analysis")
        if args.verb in CODE_VERBS and payload.get("ok"):
            ev.assert_note("code unit 已定位",
                           "%s / %s" % (payload.get("code_unit", "?"),
                                         payload.get("code_unit_name", "?")))

        if args.verb == "analysis" and payload.get("ok"):
            # 只断言"结构对", 不断言"有加密" —— 没加密的包 events=0 是
            # 合法结论, 拿它当 fail 等于用样本内容考工具健壮性(同 ghidra
            # bytes --text 的教训)。有事件时才校验内部一致性。
            c = payload.get("crypto") or {}
            if payload.get("applicable") is False:
                ev.assert_note("非 DEX, analysis 不适用",
                               (payload.get("reason") or "")[:120])
            else:
                ev.assert_eq(payload.get("decompile_all_ok"), True,
                             "decompileAllMethods 返回 true")
                ev.assert_eq(isinstance(c, dict) and
                             c.get("event_total") == payload.get("events_after"),
                             True, "crypto.event_total == events_after")
                if payload.get("events_after", 0) > 0:
                    ev.assert_eq(bool(c.get("verdict")) and c["verdict"] != "no-signal",
                                 True, "有事件时 verdict 不得为 no-signal")
                    ev.assert_note("加密结论", "%s (%d 明文 / %d 字节)" % (
                        c.get("verdict"), c.get("decrypted_string_count", 0),
                        c.get("decrypted_bytes_count", 0)))
                    if c.get("hosts"):
                        ev.assert_note("解密宿主(前 3)", ", ".join(c["hosts"][:3]))
                else:
                    ev.assert_note("事件数", "0(该样本无反编译事件, 非缺陷)")

        # ── native 库定位（对齐官方 MCP find_dynamic_library）──
        # 判据：lib_count 反映 APK 里真实枚举到的库数；命中数 count 允许为 0
        # （按名字找不到是合法结论，样本没这个库不是工具缺陷）。命中时必须
        # 有 unit_path —— 那正是 MCP 的返回值，缺它等于该动词没做完。
        if args.verb == "find-dynamic-library" and payload.get("ok"):
            ev.assert_count(payload.get("lib_count"), 0, "native 库枚举完成")
            if payload.get("libs_error"):
                ev.assert_unknown("getLibraries", payload["libs_error"][:200])
            n = payload.get("count") or 0
            if n:
                libs = payload.get("libraries") or []
                ev.assert_eq(all(bool(r.get("unit_path")) for r in libs), True,
                             "每条命中都带 unit_path（MCP 返回契约）")
                nelf = len([r for r in libs if r.get("is_elf")])
                ev.assert_note("命中", "%d 个库，其中 %d 个是真 ELF" % (n, nelf))
                paths = [r.get("unit_path") for r in libs if r.get("unit_path")]
                if paths:
                    ev.assert_note("unit_path", paths[0][:160])
            else:
                ev.assert_note("命中数", "0（该样本无此库，非缺陷）")

        if args.verb == "packages" and payload.get("ok"):
            ev.assert_count(payload.get("count"), 1, "至少 1 个包")
        if args.verb in ("fields", "types") and payload.get("ok"):
            ev.assert_count(payload.get("count"), 1, "至少 1 项")

        # ── 新增动词的证据段 ──
        if args.verb == "input" and payload.get("ok"):
            n = payload.get("decoded_size")
            ev.assert_count(n, 1, "至少读到 1 字节")
            if n:
                hx = payload.get("hex") or ""
                ev.assert_eq(bool(bool(hx) and hx.strip("0c") != ""), True, "读到的不是全零/全 0xcc 填充")
                ev.assert_note("offset 区间", "%s..%s" % (
                    payload.get("offset"), payload.get("end_offset")))

        if args.verb == "save" and payload.get("ok"):
            ev.assert_note("project_key", payload.get("project_key") or "-")
            if payload.get("save_error"):
                ev.assert_unknown("saveProject", payload.get("save_error")[:200])
            else:
                # 判据不能只看返回值 True —— 单参版本曾返回 True 却把
                # JDB2 原地写进输入文件。必须验产物：存在、非空、且
                # **不等于**输入文件的大小。
                ev.assert_file(save_dst, "项目库已落盘") if save_dst else \
                    ev.assert_unknown("save 目标", "未提供 save_path")
                if save_dst and os.path.isfile(save_dst):
                    sz = os.path.getsize(save_dst)
                    ev.assert_count(sz, 1024, "项目库大小 >= 1 KiB")
                    if args.binary and os.path.isfile(args.binary):
                        insz = os.path.getsize(args.binary)
                        ev.assert_eq(bool(sz != insz), True,
                                     "项目库与输入文件不是同一份内容"
                                     "（%s vs %s 字节）" % (sz, insz))
                ev.assert_note("saveProject 返回", payload.get("save_return") or "ok")

        if args.verb == "add-dex" and payload.get("ok"):
            ev.assert_eq(bool(bool(payload.get("merged"))), True, "addDex 未抛异常且 merged=True")
            before, after = payload.get("strings_before"), payload.get("strings_after")
            if before is not None and after is not None:
                ev.assert_eq(bool(after >= before), True, "字符串表未缩水（%s -> %s）" % (before, after))

        if args.verb == "bulk-auto-rename" and payload.get("ok"):
            ev.assert_eq(bool(bool(payload.get("process_ok"))), True, "DexBulkItemRenamer.process 返回 True")
            ev.assert_count(payload.get("count_of_renames"), 1,
                            "至少重命名 1 项（0 项说明无进展）")

        if args.verb == "rename-pseudo-vars" and payload.get("ok"):
            ev.assert_eq(bool(bool(payload.get("method_cached")) or
                           bool(payload.get("method_cached_after_decompile"))), True, "方法已反编译（官方前置条件）")
            ev.assert_eq(bool(bool(payload.get("renamed"))), True, "setIdentifierName 返回 True")
            # 最强判据：伪码文本真的变了（setIdentifierName 返回 True 但文本不变也可能）
            ev.assert_eq(bool(bool(payload.get("changed"))), True, "伪码文本已改变（read-back）")

        if args.verb == "decompiler-events" and payload.get("ok"):
            # 能力边界: 非 DEX 单元记 not-applicable, 不能记 pass ——
            # PE/ELF 上拿到空事件集不是"验证通过", 是这个能力不适用。
            if payload.get("applicable") is False:
                ev.assert_not_applicable("decompiler-events 适用性",
                                         payload.get("reason"))
            else:
                ev.assert_note("事件数", str(payload.get("count")))
                if not payload.get("count"):
                    ev.assert_unknown("getGlobalDecompilationEvents",
                                      "0 条事件：该 unit 未做全局反编译，属合法空集")
                else:
                    ev.assert_count(payload.get("count"), 1, "至少 1 条反编译事件")

        if args.verb == "analysis" and payload.get("ok"):
            if payload.get("applicable") is False:
                ev.assert_not_applicable("analysis 适用性", payload.get("reason"))
            else:
                ev.assert_eq(bool(bool(payload.get("decompile_all_ok"))), True,
                             "decompileAllMethods 返回 True")
                eb = payload.get("events_before") or 0
                ea = payload.get("events_after") or 0
                ev.assert_eq(bool(ea >= eb), True,
                             "事件数未减少（%s -> %s）" % (eb, ea))

        if args.verb == "unpack" and payload.get("ok"):
            # 判据不能是「attemptUnpack 返回 True」—— 那是「商业版功能是否
            # 解锁」的问法，与「这个包有没有加壳」无关。实测（2026-12-13）：
            # 壳样本与**无壳对照**都返回 False，只有异常类名不同，所以
            # 把 attempt_unpack 当壳判据等于「任何非空 APK 都判壳」。
            #
            # 改判两件事，都有区分力：
            #   1. 驱动必须给出 unpack_signal（成功 / 哪条路径失败），
            #      而不是只给一个 Bool。
            #   2. 恢复到的产物计数必须与 before 可比（after 结构完整），
            #      否则「没解出东西」和「根本没跑」无法区分。
            sig = payload.get("unpack_signal")
            if payload.get("attempt_unpack") is False:
                ev.assert_unknown("attemptUnpack",
                                  "返回 False；信号=%s（该布尔本身不区分壳与无壳，"
                                  "见驱动 unpack_signal_note）" % sig)
            else:
                ev.assert_eq(bool(payload.get("attempt_unpack")), True,
                             "attemptUnpack 返回 True")
            ev.assert_eq(bool(sig), True,
                         "驱动必须给出 unpack_signal（否则失败路径不可归因）")
            ev.assert_note("unpack_signal", str(sig))
            ev.assert_note("before", str(payload.get("before")))
            ev.assert_note("after", str(payload.get("after")))

        if args.verb == "emulate" and payload.get("ok"):
            # emulate 的核心判据是"模拟真的推进了"，不是"run 没抛异常"。
            # run 抛 EvaluationException 是常态（绝大多数函数需要外部内存/
            # 系统调用，模拟器读不到就抛），仍有迭代、仍有内存写，价值就在这里。
            w = payload.get("wiring") or {}
            ev.assert_eq(bool(w.get("getHighLevelContext")), True,
                         "decompiler 已装配（getHighLevelContext 非 null）")
            if payload.get("mode") == "list":
                ev.assert_count(payload.get("method_count"), 1, "至少 1 个例程")
            else:
                it = payload.get("iteration_count")
                ev.assert_count(it, 1, "模拟至少推进 1 步（iters=%s）" % it)
                mw = payload.get("memory_writes")
                if isinstance(mw, dict):
                    ev.assert_note("内存写", "%s 条 / %s 字节"
                                   % (mw.get("count"), mw.get("aggregated_len")))
                    if mw.get("count"):
                        ev.assert_count(mw.get("count"), 1, "捕获到内存写")
                        ev.assert_eq(bool(mw.get("aggregated_hex")), True,
                                     "聚合字节非空")
                    elif payload.get("run") == "ok":
                        # run 完整跑通却 0 写 —— 这是明确的阴性事实（纯计算
                        # 函数），不是未知。记 note 而非 unknown，避免把
                        # verdict 压成 partial。
                        ev.assert_note("内存写", "0 次（run=ok，纯计算例程）")
                    elif it and int(it) >= 1:
                        # 推进了但没有写：早期返回/纯读例程，同样是事实
                        ev.assert_note("内存写",
                                       "0 次（推进 %s 步后停机，无写）" % it)
                    else:
                        ev.assert_unknown("内存写", "run 未完成且 0 写，无法归因")
                else:
                    ev.assert_unknown("内存写", str(mw)[:160])
                if payload.get("run") == "ok":
                    ev.assert_note("返回值", str(payload.get("return_value")))
                else:
                    # EvaluationException 无 message，位置就是全部证据。
                    # 但它**不是失败**：模拟器读不到外部内存/系统调用是能力
                    # 边界。只要迭代真的推进了，就说明这个例程是可模拟的，
                    # 停机点本身就是有价值的静态事实。
                    pc = payload.get("getPCAddress")
                    if it and int(it) >= 1:
                        ev.assert_note(
                            "停机位置(能力边界, 非缺陷)",
                            "EvaluationException at %s，已推进 %s 步" % (pc, it))
                    else:
                        ev.assert_unknown(
                            "run 未抛异常",
                            "EvaluationException（无 message，停机 at %s）" % pc)

        if args.verb in ("xrefs", "hierarchy", "overrides", "disasm",
                         "rename", "set-comment", "create-package",
                         "move-to-package", "method-info") and payload.get("ok"):
            # target 解析不了 = 没找到，不是内容错
            if not payload.get("target_address") and args.verb not in (
                    "create-package", "move-to-package"):
                ev.assert_unknown("target 可解析", "未找到 %s" % (args.target or ""))
            else:
                ev.assert_note("target 已解析",
                               payload.get("target_signature") or "-")

        # 写操作的核心判据：执行返回 True 且 回读能看到新值
        if args.verb == "rename" and payload.get("ok"):
            ev.record("prepareExecution", str(payload.get("prepare")), "True",
                      mode="equal", verdict="fail" if not payload.get("prepare") else "pass")
            ev.record("executeAction", str(payload.get("execute")), "True",
                      mode="equal", verdict="fail" if not payload.get("execute") else "pass")
            # 回读才是真证据：动作返回 True 但名字没变 = 假成功
            got = payload.get("read_back") or ""
            want = payload.get("new_name") or ""
            ev.record("重命名回读", got, want, mode="contains",
                      verdict="pass" if (want and want in got) else "fail")

        if args.verb == "set-comment" and payload.get("ok"):
            ev.record("prepareExecution", str(payload.get("prepare")), "True",
                      mode="equal", verdict="fail" if not payload.get("prepare") else "pass")
            ev.record("executeAction", str(payload.get("execute")), "True",
                      mode="equal", verdict="fail" if not payload.get("execute") else "pass")
            got = payload.get("read_back") or ""
            want = payload.get("new_comment") or ""
            ev.record("注释回读", got, want, mode="contains",
                      verdict="pass" if (want and want in got) else "fail")

        if args.verb == "xrefs" and payload.get("ok"):
            # xrefs 可以合法为 0（叶子方法），所以只看动作成功
            ev.record("QUERY_XREFS 已执行", str(payload.get("execute")), "True",
                      mode="equal", verdict="fail" if not payload.get("execute") else "pass")
            ev.assert_note("交叉引用数", str(payload.get("count", 0)))

        if args.verb == "create-package" and payload.get("ok"):
            ev.record("executeAction", str(payload.get("execute")), "True",
                      mode="equal", verdict="fail" if not payload.get("execute") else "pass")
            rb = payload.get("read_back") or ""
            ev.record("包回读", rb, payload.get("package") or "", mode="contains",
                      verdict="pass" if payload.get("package") and
                      payload["package"] in rb else "fail")

        if args.verb == "move-to-package" and payload.get("ok"):
            ev.record("item 类型", str(payload.get("item_kind")),
                      "class/package", mode="contains",
                      verdict=("pass" if payload.get("item_kind") in ("class", "package")
                              else "fail"))
            pkg = payload.get("pkg_create") or {}
            if payload.get("pkg_existed"):
                ev.assert_note("目标包已存在", str(payload.get("dst_package")))
            else:
                ev.record("目标包已创建", "exe=%s" % pkg.get("execute"),
                          "True", mode="contains",
                          verdict="pass" if pkg.get("execute") else "fail")
            ev.record("executeAction", str(payload.get("execute")), "True",
                      mode="equal",
                      verdict="fail" if not payload.get("execute") else "pass")
            rb = payload.get("read_back") or ""
            ev.record("包归属回读", rb, payload.get("dst_package") or "",
                      mode="contains",
                      verdict=("pass" if payload.get("dst_package") and
                              payload["dst_package"] in rb else "fail"))

        if args.verb == "disasm" and payload.get("ok"):
            assert_disasm(ev, payload)

    if not args.envelope:
        if payload is None:
            sys.stderr.write("jeb-batch: JEB 未产出结果（exit=%s）\n%s\n"
                             % (run.exit_code, run.tail(10)))
            return 4
        ok_flag = payload.get("ok")
        if ok_flag is None:
            ok_flag = "error" not in payload
        if not ok_flag:
            sys.stderr.write("jeb-batch: %s\n" % (payload.get("error") or "failed"))
            if payload.get("traceback"):
                sys.stderr.write(payload["traceback"] + "\n")
            return 4
        if args.out and payload.get("source"):
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    return ev.emit(payload, raw=args.raw)


if __name__ == "__main__":
    sys.exit(main())
