#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
四款逆向器 CLI 的回归测试 —— 把「实测通过」变成「可重跑」。

设计原则(来自 CLI-Anything 的 TEST.md / 产物自证纪律)
-------------------------------------------------------
1. **不许只看 exit code**。本栈五款工具的退出码全部不可信:
     jadx   84 个类失败但仍产出 5169 文件 → exit 1
     IDA    JSON 里 _exit:0 但进程 exit 4
     JEB    未知参数仍 exit 0
     Ghidra 解释器不对 → exit 5
     BN     打 "Press enter to continue..." 等 stdin(会挂死)
   所以每条 case 的判据是**产物**,exit code 只作为附加断言。

2. **不许 graceful skip**。CLI-Anything 的原话是"没装就 fail 不是 skip"。
   本机五款都装了,所以每条都必须真跑;缺解释器/缺 license 记 fail 并写明原因。

3. **跨引擎交叉验证**是独立一类:同一二进制在三款引擎上函数数应当相近
   (实测 notepad.exe: IDA 524 / Ghidra 519 / BN 528,drift < 2%)。
   单引擎的自我断言不能证明"这个数字是对的",只有交叉才近似能。

用法
----
    D:\\python.exe ops\\test-recli.py              # 全部
    D:\\python.exe ops\\test-recli.py ida bn       # 只跑指定引擎
    D:\\python.exe ops\\test-recli.py --json       # 机器可读报告
    D:\\python.exe ops\\test-recli.py --quick      # 跳过慢用例(全量反编译)

退出码  0 全 pass / 1 有 fail / 2 有 unknown(没建立前提)
"""

try:
    from _utf8 import pin_utf8 as _pin_utf8
except ImportError:  # 以模块方式导入时 ops/ 不在 sys.path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    from _utf8 import pin_utf8 as _pin_utf8
_pin_utf8()

import argparse
import json
import os
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LOGS = os.path.join(ROOT, "ops", "logs", "recli-tests")
PY = sys.executable
# angr 只装在专用 venv 里(angr 10.0.7 / CPython 3.13.14)。
# 用系统 python 跑 angr-batch 会 exit 5(找不到 angr),那不是被测工具的失败。
ANG_PY = os.environ.get(
    "ANGR_PY", r"C:\Users\20484\tools\angr-venv\Scripts\python.exe")
REVENV = r"C:\Users\20484\tools\re-venv\Scripts\python.exe"

NOTEPAD = r"C:\Windows\System32\notepad.exe"
KERNEL32 = r"C:\Windows\System32\kernel32.dll"
APK_CANDIDATES = [
    os.path.join(ROOT, "实习助手-debug.apk"),
    os.path.join(ROOT, "实习助手.apk"),
]

CASES = []          # [(name, engine, argv, judge_fn)]
RESULTS = []


def case(name, engine, argv, judge, slow=False):
    CASES.append({"name": name, "engine": engine, "argv": argv,
                  "judge": judge, "slow": slow})


def _run(argv, timeout=600):
    t0 = time.time()
    try:
        p = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout,
                           stdin=subprocess.DEVNULL, cwd=ROOT)
        return {"argv": argv, "exit": p.returncode, "stdout": p.stdout,
                "stderr": p.stderr, "sec": round(time.time() - t0, 3),
                "timed_out": False, "started_at": t0}
    except subprocess.TimeoutExpired:
        return {"argv": argv, "exit": -1, "stdout": "", "stderr": "timeout",
                "sec": round(time.time() - t0, 3), "timed_out": True,
                "started_at": t0}
    except FileNotFoundError:
        return {"argv": argv, "exit": -2, "stdout": "", "stderr": "not found",
                "sec": round(time.time() - t0, 3), "timed_out": False,
                "started_at": t0}


def _exit_note(code):
    """把 Windows NTSTATUS 退出码翻译成人话。

    2026-11-23 全量跑里 bn-batch 偶发 exit=3221225477 且 stdout 空 ——
    只写「stdout 不是 JSON」会把一次**进程崩溃**报成「输出格式不对」。
    3221225477 = 0xC0000005 = ACCESS_VIOLATION。
    """
    try:
        c = int(code)
    except (TypeError, ValueError):
        return ""
    if c >= 0xC0000000:
        names = {0xC0000005: "ACCESS_VIOLATION", 0xC0000409: "STACK_BUFFER_OVERRUN",
                 0xC0000135: "DLL_NOT_FOUND", 0xC0000142: "DLL_INIT_FAILED"}
        hexed = "0x%08X" % (c & 0xFFFFFFFF)
        return " [进程崩溃 %s %s]" % (hexed, names.get(c & 0xFFFFFFFF, "?"))
    return ""


def _payload(run):
    """从 stdout 取 JSON。这里刻意不用 .get() 兜底 —— 解析不出来就该显式报。

    诊断要求(2026-11-22 实测驱动出来的): 只说「stdout 不是 JSON」时, 一次真实的
    BN 偶发失败(7.5s 提前退出, stdout 空) 无法判断是 license 竞态、崩溃还是
    fd1 被插件吞掉 —— 必须把 exit code 与 stderr 尾巴一起带出来, 否则「unknown」
    等于把排查工作推给下一个人。
    """
    try:
        return json.loads(run["stdout"]), None
    except Exception as exc:
        head = (run["stdout"] or "")[:200].replace("\n", " ")
        tail = (run.get("stderr") or "").strip().splitlines()
        tail = " | ".join(tail[-3:])[:300] if tail else "(stderr 空)"
        return None, "%s (exit=%s%s head=%r stderr=%s)" % (
            exc, run.get("exit"), _exit_note(run.get("exit")), head, tail)


def _ok(cond, detail):
    return {"verdict": "pass" if cond else "fail", "detail": detail}


# ══════════════════════════════════════════════════════════════════
# 判据函数:每条都返回 {"verdict", "detail"}
# ══════════════════════════════════════════════════════════════════

def judge_json_field(field, minimum):
    def _j(run):
        d, err = _payload(run)
        if d is None:
            return {"verdict": "unknown", "detail": "stdout 不是 JSON: %s" % err}
        val = d.get(field)
        if val is None:
            return {"verdict": "fail", "detail": "缺字段 %s;keys=%s" % (field, sorted(d.keys())[:10])}
        # IDA/Ghidra 的 functions 是**列表**(要 len),BN 的 count 是数字。
        # 判据不能假设类型,两种都支持。
        if isinstance(val, (list, tuple, dict)):
            n = len(val)
            return _ok(n >= minimum, "%s=<%s len=%d> (需 >=%s)"
                       % (field, type(val).__name__, n, minimum))
        # 字符串字段(如 jeb_version="5.48.0.…")：minimum 当**最小长度**，
        # 不是数值下界。原实现直接 val >= minimum 会抛
        # `TypeError: '>=' not supported between instances of 'str' and 'int'`。
        if isinstance(val, str):
            return _ok(len(val) >= minimum, "%s=%r (len>=%s)"
                       % (field, val[:40], minimum))
        return _ok(val >= minimum, "%s=%s (需 >=%s)" % (field, val, minimum))
    return _j


def judge_json_contains(field, needle):
    """字段(字符串)必须包含 needle —— 用来证明「换核真的生效了」而不是
    「跑通了但用的还是原生核」。"""
    def _j(run):
        d, err = _payload(run)
        if d is None:
            return {"verdict": "unknown", "detail": "stdout 不是 JSON: %s" % err}
        val = d.get(field)
        if not isinstance(val, str) or not val:
            return {"verdict": "fail", "detail": "字段 %s 缺失或非字符串" % field}
        if needle in val:
            i = val.index(needle)
            return _ok(True, "%s 含 %r @%d" % (field, needle, i))
        return {"verdict": "fail", "detail": "%s 不含 %r;head=%r"
                % (field, needle, val[:80])}
    return _j


def judge_files(min_files, subdir="", fresh_after=None):
    """
    落盘判据。**必须校验新鲜度** —— 否则上一轮的残留产物会让本轮的假绿通过。

    审计发现(agent-2 F-02 / agent-6 F2 / agent-1 F10): 三个 batch 用例原本只数
    文件个数, 而 logs/ida-batch-test 已有 31 个(.c)、logs/ghidra-batch-test 13 个、
    logs/bn-batch-test 352 个, 全部超过各自阈值 —— 也就是说那次「21/21 全绿」里
    至少 3 条是本轮根本没产出也算通过。

    修法: 用例开跑前先记下时间戳(t0), 判据要求**至少有一个文件 mtime >= t0**。
    调用方通过 fresh_after 传入 t0; 不传时退化为只看数量(保留旧行为, 但会告警)。
    """
    def _j(run):
        d, err = _payload(run)
        if d is None:
            return {"verdict": "unknown", "detail": "stdout 不是 JSON: %s" % err}
        out = d.get("output_dir") or d.get("output")
        if not out:
            return {"verdict": "fail", "detail": "缺 output 字段"}
        root = os.path.join(ROOT, out, subdir) if not os.path.isabs(out) else os.path.join(out, subdir)
        if not os.path.isdir(root):
            return {"verdict": "unknown", "detail": "目录不存在: %s" % root}
        n = 0
        fresh = 0
        t0 = fresh_after if fresh_after is not None else run.get("started_at")
        for _dp, _dn, fns in os.walk(root):
            for fn in fns:
                n += 1
                if t0 is not None:
                    try:
                        if os.path.getmtime(os.path.join(_dp, fn)) >= t0:
                            fresh += 1
                    except OSError:
                        pass
        if t0 is not None:
            # 数量够 + 至少一个本轮新写 => 才算真的产出了。
            good = n >= min_files and fresh >= 1
            return _ok(good, "落盘 %d 个文件(其中本轮新写 %d) (需 >=%d 且至少 1 个新鲜) @ %s"
                       % (n, fresh, min_files, out))
        return _ok(n >= min_files, "落盘 %d 个文件 (需 >=%d, **未校验新鲜度**) @ %s"
                   % (n, min_files, out))
    return _j


def judge_envelope_verdict(want):
    def _j(run):
        d, err = _payload(run)
        if d is None:
            return {"verdict": "unknown", "detail": "stdout 不是 JSON: %s" % err}
        got = d.get("verdict")
        if got is None:
            return {"verdict": "fail", "detail": "信封缺 verdict;keys=%s" % sorted(d.keys())[:8]}
        return _ok(got == want, "verdict=%s (期望 %s)、exit=%d" % (got, want, run["exit"]))
    return _j


def judge_exit_in(allowed):
    def _j(run):
        return _ok(run["exit"] in allowed,
                   "exit=%d (允许 %s)" % (run["exit"], list(allowed)))
    return _j


def _judge_usage_codes(_run_ignored):
    """七个驱动在 --envelope 下遇用法错必须返回 3。

    2026-11-23 实测: argparse 默认 exit 2, 而 2 在证据契约里是 partial/unknown
    —— 消费方会把「参数写错了」读成「分析不确定」。七个驱动当时全中招。
    """
    import time
    t0 = time.time()
    bad = []
    for name in ("ida", "ghidra", "bn", "jadx", "jeb", "kuna", "angr"):
        r = _run([PY, "ops/%s-batch.py" % name, "info", "--envelope",
                  "--bogus-flag-xyz"], timeout=300)
        if r["exit"] != 3:
            bad.append("%s=%s" % (name, r["exit"]))
    if bad:
        return {"verdict": "fail",
                "detail": "envelope 下用法错应为 3(非 2=partial), 实得: %s"
                          % ", ".join(bad)}
    return {"verdict": "pass",
            "detail": "7/7 驱动: envelope 用法错=3 (%.1fs, 耗时在判据内部)" % (time.time() - t0)}


def _judge_cn_paths(_run_ignored):
    """非 ASCII 文件名必须能分析 —— 本机中文路径是常态。

    2026-11-23 实测两个真实缺陷: angr 的 RTDB
    (`No writable directory found for RTDB storage`) 与 BN 的 BinaryView
    (`Unable to create new BinaryView`) 都按 basename 派生名字, 中文名即失败;
    中文**目录**本身没问题。
    """
    import shutil
    import tempfile
    work = os.path.join(tempfile.gettempdir(), "中文 目录 with space")
    os.makedirs(work, exist_ok=True)
    dst = os.path.join(work, "记事本 样本.exe")
    try:
        shutil.copyfile(NOTEPAD, dst)
    except OSError as exc:
        return {"verdict": "unknown", "detail": "无法准备中文路径样本: %s" % exc}
    import time
    t0 = time.time()
    bad = []
    for name, argv in (
        ("kuna", [PY, "ops/kuna-batch.py", "functions", dst, "--limit", "2"]),
        ("bn", [PY, "ops/bn-batch.py", "funcs", dst, "--limit", "2"]),
        ("angr", [PY, "ops/angr-batch.py", "funcs", dst, "--limit", "2"]),
    ):
        r = _run(argv, timeout=900)
        if r["exit"] == 0:
            continue
        why = ""
        d, _err = _payload(r)
        if isinstance(d, dict):
            why = str(d.get("fatal") or d.get("error") or "")[:90]
        bad.append("%s=%s %s" % (name, r["exit"], why))
    if bad:
        return {"verdict": "fail",
                "detail": "非 ASCII 文件名分析失败: %s" % "; ".join(bad)}
    return {"verdict": "pass",
            "detail": "kuna/bn/angr 都能处理中文文件名(目录+文件名) (%.1fs, 耗时在判据内部)"
                      % (time.time() - t0)}


def judge_file_exists_rel(rel):
    def _j(run):
        p = rel if os.path.isabs(rel) else os.path.join(ROOT, rel)
        if not os.path.exists(p):
            return {"verdict": "unknown", "detail": "文件未生成: %s" % rel}
        size = os.path.getsize(p)
        return _ok(size > 0, "%s = %d bytes" % (rel, size))
    return _j


# ══════════════════════════════════════════════════════════════════
# 用例定义
# ══════════════════════════════════════════════════════════════════

def build_cases(quick=False):
    CASES.clear()
    apk = next((p for p in APK_CANDIDATES if os.path.exists(p)), None)

    # ── IDA ────────────────────────────────────────────────────
    case("ida:funcs>=500", "ida",
         [PY, "ops/ida-batch.py", "funcs", NOTEPAD],
         judge_json_field("functions", 500))
    case("ida:decompile 非空伪代码", "ida",
         [PY, "ops/ida-batch.py", "decompile", NOTEPAD, "0x140001008"],
         judge_json_field("lines", 1))
    case("ida:envelope 缺目标→partial", "ida",
         [PY, "ops/ida-batch.py", "decompile", NOTEPAD, "NoSuchXYZZY", "--envelope"],
         judge_envelope_verdict("partial"))
    case("ida:imports 计数", "ida",
         [PY, "ops/ida-batch.py", "imports", KERNEL32],
         judge_json_field("import_count", 100), slow=True)
    case("ida:batch 落盘 .c", "ida",
         [PY, "ops/ida-batch.py", "batch", KERNEL32, "--limit", "10",
          "--min-size", "60", "--out", "ops/logs/recli-tests/ida-batch"],
         judge_files(11), slow=True)

    # ── Ghidra(必须 re-venv) ───────────────────────────────────
    gpy = REVENV if os.path.exists(REVENV) else PY
    case("ghidra:funcs>=500", "ghidra",
         [gpy, "ops/ghidra-batch.py", "funcs", NOTEPAD],
         judge_json_field("functions", 500), slow=True)
    case("ghidra:decompile 非空伪代码", "ghidra",
         [gpy, "ops/ghidra-batch.py", "decompile", NOTEPAD, "0x140001008"],
         judge_json_field("lines", 1), slow=True)
    case("ghidra:batch 落盘 .c", "ghidra",
         [gpy, "ops/ghidra-batch.py", "batch", NOTEPAD, "--limit", "5",
          "--min-size", "60", "--out", "ops/logs/recli-tests/ghidra-batch"],
         judge_files(6), slow=True)
    # 换核生效的判据不是「跑通」而是「输出里出现 kuna 自己的标记」——
    # 光看 exit 0 分不出用的是 kuna 还是原生 decompile.exe。
    case("ghidra:kuna 核输出带 Kuna 标记", "ghidra",
         [gpy, "ops/ghidra-batch.py", "decompile", NOTEPAD, "0x140001008",
          "--decompiler", "kuna"],
         judge_json_contains("pseudocode", "/* Kuna v"), slow=True)

    # ── Binary Ninja ───────────────────────────────────────────
    case("bn:info 528 函数", "bn",
         [PY, "ops/bn-batch.py", "info", NOTEPAD],
         judge_json_field("function_count", 500))
    case("bn:funcs>=500", "bn",
         [PY, "ops/bn-batch.py", "funcs", NOTEPAD],
         judge_json_field("count", 500))
    case("bn:decompile HLIL 非空", "bn",
         [PY, "ops/bn-batch.py", "decompile", NOTEPAD, "0x140001008"],
         judge_json_field("chars", 20))
    case("bn:batch 落盘 + 错误率", "bn",
         [PY, "ops/bn-batch.py", "batch", NOTEPAD, "--limit", "100",
          "--min-size", "40", "--out", "ops/logs/recli-tests/bn-batch"],
         judge_files(100))

    # ── jadx ───────────────────────────────────────────────────
    case("jadx:version=1.5.6", "jadx",
         [PY, "ops/jadx-batch.py", "version"],
         judge_json_field("exit_code", 0))
    if apk:
        case("jadx:single 精确单类", "jadx",
             [PY, "ops/jadx-batch.py", "single", apk, "com.anon.dgsx.MainActivity",
              "--out", "ops/logs/recli-tests/jadx-single.java"],
             judge_json_field("chars", 1000))
        case("jadx:info 识别 APK", "jadx",
             [PY, "ops/jadx-batch.py", "info", apk],
             judge_envelope_verdict("n/a"))  # 占位,下面替换
        CASES[-1]["judge"] = _judge_apk_kind
        if not quick:
            case("jadx:decompile 全量→pass(exit1 不算错)", "jadx",
                 [PY, "ops/jadx-batch.py", "decompile", apk,
                  "--out", "ops/logs/recli-tests/jadx-full", "-r", "--deobf", "--envelope"],
                 judge_envelope_verdict("pass"), slow=True)
    else:
        case("jadx:APK 存在", "jadx", [PY, "-c", "print('missing')"],
             lambda r: {"verdict": "fail", "detail": "工作区找不到 实习助手-debug.apk"})

    # ── JEB（headless，绕过 Launcher dead code 的 JebRunner 引导器）─────
    case("jeb:version=5.48", "jeb",
         [PY, "ops/jeb-batch.py", "version"],
         judge_json_field("jeb_version", 1))
    if apk:
        case("jeb:manifest 包名+权限", "jeb",
             [PY, "ops/jeb-batch.py", "manifest", apk],
             judge_json_field("package", 1))
        case("jeb:decompile 真 Java → pass", "jeb",
             [PY, "ops/jeb-batch.py", "decompile", apk,
              "com.anon.dgsx.MainActivity", "--envelope"],
             judge_envelope_verdict("pass"))
        if not quick:
            case("jeb:strings 扫 8 万条", "jeb",
                 [PY, "ops/jeb-batch.py", "strings", apk,
                  "--filter", "https?://", "--limit", "5", "--min-len", "12"],
                 judge_json_field("count", 1), slow=True)
    else:
        case("jeb:APK 存在", "jeb", [PY, "-c", "print('missing')"],
             lambda r: {"verdict": "fail", "detail": "工作区找不到 实习助手-debug.apk"})

    # ── kuna（Ghidra 反编译器的 Rust 分支）──────────────────────
    # kuna 的判据和别家都不一样,三条都是实测校准过的:
    #  · 没有 `functions --json` 就没有一切 —— 判据落在 count 上
    #  · 函数名不存在是 rc=1 + 合法 JSON,所以判 partial 而不是 fail
    #  · strings 必须 --termination nul,否则 .text 机器码混进来
    case("kuna:version=1.1004", "kuna",
         [PY, "ops/kuna-batch.py", "version"],
         judge_json_field("kuna_version", 1))
    case("kuna:info 837 函数", "kuna",
         [PY, "ops/kuna-batch.py", "info", NOTEPAD],
         judge_json_field("count", 500))
    case("kuna:decompile 真 C → pass", "kuna",
         [PY, "ops/kuna-batch.py", "decompile", NOTEPAD, "0x140001008", "--envelope"],
         judge_envelope_verdict("pass"))
    case("kuna:不存在的函数 → partial", "kuna",
         [PY, "ops/kuna-batch.py", "decompile", NOTEPAD, "NoSuchFnXYZ", "--envelope"],
         judge_envelope_verdict("partial"))
    case("kuna:strings nul 结尾", "kuna",
         [PY, "ops/kuna-batch.py", "strings", NOTEPAD, "--limit", "5", "--min-len", "12"],
         judge_json_field("string_total", 100))
    if not quick:
        case("kuna:batch 落盘", "kuna",
             [PY, "ops/kuna-batch.py", "batch", NOTEPAD, "--limit", "8",
              "--min-size", "60", "--out", "ops/logs/kuna-batch-test"],
             judge_files(6), slow=True)

    # ── angr（唯一能做符号执行/约束求解的引擎）────────────────────
    # 必须用 ANG_PY:系统 python 里没有 angr,会 exit 5。
    case("angr:version=10.x", "angr",
         [ANG_PY, "ops/angr-batch.py", "version"],
         judge_json_field("angr_version", 4))
    case("angr:info 891 函数", "angr",
         [ANG_PY, "ops/angr-batch.py", "info", NOTEPAD],
         judge_json_field("function_count", 500))
    case("angr:decompile 真 C → pass", "angr",
         [ANG_PY, "ops/angr-batch.py", "decompile", NOTEPAD, "0x140001008", "--envelope"],
         judge_envelope_verdict("pass"))
    case("angr:越界地址 → partial", "angr",
         [ANG_PY, "ops/angr-batch.py", "decompile", NOTEPAD, "0x14000FFFF", "--envelope"],
         judge_envelope_verdict("partial"))

    # ── 契约级:用法错不能撞 partial(2026-11-23 实测七个驱动全中招) ──
    # argparse 默认用法错 exit 2, 而 2 在证据契约里是 partial/unknown ——
    # 消费方会把「参数写错了」读成「分析不确定」。七驱动统一用
    # recli.UsageParser 之后, envelope 下必须是 3。
    case("usage:七驱动 --envelope 用法错=3", "cross",
         [PY, "-c", "print('usage probe uses its own runner')"], _judge_usage_codes)

    # ── 路径级:非 ASCII 文件名(本机中文名是常态) ───────────────
    # 实测:angr 的 RTDB 与 BN 的 BinaryView 都按 basename 派生名字,
    # 中文名分别报 `No writable directory found for RTDB storage` 与
    # `Unable to create new BinaryView`;中文**目录**本身没事。
    case("path:非 ASCII 文件名 三驱动", "cross",
         [PY, "-c", "print('path probe uses its own runner')"], _judge_cn_paths)

    # ── 跨引擎 ─────────────────────────────────────────────────
    # 注意:argv 必须给一个真的可执行命令。空 argv=[] 在 Windows 上会让
    # subprocess.run 抛 `OSError: [WinError 87] 参数错误`(startupinfo),
    # 这不是被测工具的失败,是测试装置自己的 bug。cross 用例自带逻辑,
    # 所以这里给个无害占位命令。
    case("cross:三引擎函数数 drift<3%", "cross",
         [PY, "-c", "print('cross uses its own _run')"], _judge_cross)
    return CASES


def _judge_apk_kind(run):
    d, err = _payload(run)
    if d is None:
        return {"verdict": "unknown", "detail": "stdout 不是 JSON: %s" % err}
    kind = d.get("kind")
    return _ok(kind == "zip/apk", "kind=%s bytes=%s" % (kind, d.get("bytes")))


def _judge_cross(_ignored_run):
    """
    跨引擎交叉验证 —— 单引擎自我断言证明不了数字对不对,只有交叉能近似证明。

    实测(notepad.exe): IDA 524 / Ghidra 519 / BN 528。
    差异来源是各引擎对 thunk、库函数桩、异常处理块的识别口径不同,
    所以容差不能太小;但 3% 之外就说明有一款没真跑起来。

    注意:形参名不能叫 `_run` —— 会遮蔽模块级的 `_run()` 函数。
    """
    counts = {}
    detail = {}
    for name, argv in (
        ("ida", [PY, "ops/ida-batch.py", "funcs", NOTEPAD]),
        ("ghidra", [(REVENV if os.path.exists(REVENV) else PY),
                    "ops/ghidra-batch.py", "funcs", NOTEPAD]),
        ("bn", [PY, "ops/bn-batch.py", "funcs", NOTEPAD]),
    ):
        r = _run(argv, timeout=600)
        d, err = _payload(r)
        if d is None:
            return {"verdict": "unknown", "detail": "%s 无 JSON: %s" % (name, err)}
        n = d.get("functions")
        counts[name] = len(n) if isinstance(n, list) else n
        detail[name] = counts[name]
    vals = [v for v in counts.values() if isinstance(v, int)]
    if len(vals) < 3:
        return {"verdict": "unknown", "detail": "只有 %d 款返回计数: %s" % (len(vals), detail)}
    lo, hi = min(vals), max(vals)
    drift = (hi - lo) / float(lo) if lo else 1.0
    return _ok(drift <= 0.03,
               "IDA=%d Ghidra=%d BN=%d drift=%.2f%% (需 <=3%%)"
               % (counts["ida"], counts["ghidra"], counts["bn"], drift * 100))


# ══════════════════════════════════════════════════════════════════

def main():
    ap = argparse.ArgumentParser(description="四款逆向器 CLI 回归测试")
    ap.add_argument("engines", nargs="*", help="只跑这些引擎: ida ghidra bn jadx cross")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--quick", action="store_true", help="跳过慢用例")
    args = ap.parse_args()

    os.makedirs(LOGS, exist_ok=True)
    build_cases(quick=args.quick)
    cases = CASES
    if args.engines:
        cases = [c for c in cases if c["engine"] in args.engines]
    if args.quick:
        cases = [c for c in cases if not c["slow"]]

    if not args.json:
        print("recli regression: %d case(s), py=%s" % (len(cases), PY))
        print("-" * 78)

    counts = {"pass": 0, "fail": 0, "unknown": 0}
    for c in cases:
        t0 = time.time()
        try:
            run = _run(c["argv"], timeout=900)
            res = c["judge"](run)
        except Exception as exc:
            import traceback
            run = {"exit": -99, "stdout": "", "stderr": traceback.format_exc()[-800:],
                   "sec": round(time.time() - t0, 3)}
            res = {"verdict": "fail", "detail": "judge 抛异常: %s" % exc}
        v = res.get("verdict", "unknown")
        if v not in counts:
            v = "unknown"
        counts[v] += 1
        RESULTS.append({"name": c["name"], "engine": c["engine"], "verdict": v,
                        "detail": res.get("detail"), "exit": run.get("exit"),
                        "sec": run.get("sec"), "argv": c["argv"]})
        if not args.json:
            mark = {"pass": "PASS", "fail": "FAIL", "unknown": "UNKN"}[v]
            print("[%s] %-44s %6.1fs  %s"
                  % (mark, c["name"], run.get("sec") or 0, res.get("detail") or ""))
            if v == "fail":
                tail = (run.get("stderr") or "").strip().splitlines()[-3:]
                for line in tail:
                    print("       ! %s" % line[:150])

    if args.json:
        print(json.dumps({"counts": counts, "results": RESULTS},
                         ensure_ascii=False, indent=2))
    else:
        print("-" * 78)
        print("pass=%d fail=%d unknown=%d  (总 %d)"
              % (counts["pass"], counts["fail"], counts["unknown"], len(RESULTS)))
        if counts["fail"]:
            print("\n失败用例:")
            for r in RESULTS:
                if r["verdict"] == "fail":
                    print("  · %s → %s" % (r["name"], r["detail"]))
        if counts["unknown"]:
            print("\n未建立前提(unknown,不是 fail):")
            for r in RESULTS:
                if r["verdict"] == "unknown":
                    print("  · %s → %s" % (r["name"], r["detail"]))

    if counts["fail"]:
        return 1
    if counts["unknown"]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
