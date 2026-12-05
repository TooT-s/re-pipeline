#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
recli —— 逆向器 CLI 共享层：产物自证 + 证据信封 + 退出码纪律。

为什么要有它
------------
2026-11-21 实测五款逆向器的退出码**全部不可信**，且失败方式互不相同：

  JEB    `--version` → 未知参数，exit 0            (报错即成功)
  IDA    payload `_exit:0` 但进程 exit 4            (双信号冲突)
  jadx   84 个 error 仍出 5169 文件，exit 1         (有产物 + 部分失败)
  Ghidra 解释器不含 pyghidra → exit 5               (环境错伪装成工具错)
  BN     headless 仍打 "Press enter to continue"    (静默挂死等 stdin)

所以任何 `if exit_code == 0: success` 都是错的。本模块把 CLI-Anything
HARNESS.md 的验收哲学落成代码：**不许只看 exit code，必须程序化验证产物**，
并且把「没跑起来」与「跑了但结论相反」区分成 unknown / fail。

退出码纪律（与 ops/revidence.ps1 对齐）
--------------------------------------
  0 = 全部 pass
  1 = 有 fail        (产物可解析但结论被证伪)
  2 = partial/unknown (有 unknown；`unknown ≠ none`，不能当 0 用)
  3 = 用法错 / 输入不存在

CLI 约定
--------
  每个动词默认输出**证据信封 JSON**(--json)，也支持 --raw 只出原始 payload。
  信封字段与 revidence.ps1 的 New-Envelope 同名同义，可直接被 `revidence gate` 消费。

用法(在其它脚本里)
------------------
  from recli import Evidence, run_backend, EXIT_PASS

  ev = Evidence(provider="ida", provider_version="9.4", operation="decompile")
  r = run_backend([idat, "-A", "-S" + script, "-L" + log, sample], timeout=1800)
  ev.assert_exit(r.exit_code, 0, claim="idat 正常退出")
  ev.assert_json_parses(out_json, claim="产物是可解析 JSON")
  ev.assert_nonempty(payload.get("pseudocode"), claim="伪代码非空")
  raise SystemExit(ev.emit(payload))
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import uuid

# ── 退出码 ────────────────────────────────────────────────────────────────
EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_PARTIAL = 2
EXIT_USAGE = 3

# ══════════════════════════════════════════════════════════════════
# argparse: 用法错不能撞 partial
# ══════════════════════════════════════════════════════════════════

class UsageParser(argparse.ArgumentParser):
    """argparse 默认对用法错 `sys.exit(2)`。

    但 2 在证据契约里是 **partial/unknown** 的退出码 —— 于是
    `kuna-batch.py decompile x --envelope --bogus` 会让消费方读到
    「分析不确定」，而不是「你的命令写错了」。实测七个驱动全部中招。

    这里统一成: 命令行里带 `--envelope` 就返回 EXIT_USAGE(3), 否则沿用
    旧契约的 2。`--` 之后的参数可能是被透传的子命令, 不参与判断。
    """

    def error(self, message):
        argv = list(sys.argv[1:])
        if "--" in argv:
            argv = argv[:argv.index("--")]
        envelope = "--envelope" in argv
        self.print_usage(sys.stderr)
        sys.stderr.write("%s: error: %s\n" % (self.prog, message))
        raise SystemExit(EXIT_USAGE if envelope else 2)

def reexec_with(interpreter, probe, flag):
    """当前解释器导不进 `probe` 时,换个解释器重跑自己。

    为什么需要: `ops/angr-batch.py` / `ops/ghidra-batch.py` 的依赖(angr /
    pyghidra)只装在一个独立 venv 里。用户自然会敲 `D:\\python.exe
    ops/angr-batch.py funcs x`, 而那条路以前直接 exit 5 让他自己去读安装提示 ——
    明明已知 venv 在哪, 却要求调用方记住「必须用哪个解释器」, 这是驱动该自己
    消化的事(审计教训: 环境错不该变成使用者的知识负担)。

    flag 是防递归的环境变量名: 子进程里置 1, 换过去还是导不进就老实报错,
    不会无限 exec。
    """
    try:
        import importlib.util
        if importlib.util.find_spec(probe) is not None:
            return False
    except Exception:  # noqa: BLE001 - 父包缺失时 find_spec 也会抛
        pass
    if os.environ.get(flag):
        return False
    if not interpreter or not os.path.isfile(interpreter):
        return False
    try:
        same = os.path.normcase(os.path.abspath(interpreter)) == \
            os.path.normcase(os.path.abspath(sys.executable))
    except Exception:  # noqa: BLE001
        same = False
    if same:
        return False
    env = dict(os.environ)
    env[flag] = "1"
    sys.stderr.write("[recli] 当前解释器没有 %s, 切到 %s\n" % (probe, interpreter))
    sys.stderr.flush()
    sys.stdout.flush()
    # 用子进程而不是 os.execve: **Windows 上 execve 不传递子进程退出码**
    # (实测 execve 一个 sys.exit(7) 的子进程, 回到 shell 是 0)。本栈整套
    # 证据契约都靠退出码, 换解释器若能吞掉 rc, 就等于把「输入不存在(3)」
    # 报成「成功」。subprocess + sys.exit 才是 Windows 上正确的那条路。
    rc = subprocess.run([interpreter] + sys.argv, env=env).returncode
    raise SystemExit(rc)

_VERDICT_TO_EXIT = {"pass": EXIT_PASS, "fail": EXIT_FAIL, "partial": EXIT_PARTIAL}

# revidence.ps1 的四个 authority 等级
AUTHORITY_ORIGINAL = "original-files"
AUTHORITY_ARTIFACT = "shipped-artifact"
AUTHORITY_OBSERVED = "observed"
AUTHORITY_INFERRED = "inferred"


# ── 输出编码 ──────────────────────────────────────────────────────────────

def pin_utf8_streams():
    """
    把 stdout/stderr 钉成 utf-8。

    审计根因(10 份报告里 8 份独立命中)：`run_backend` 用 errors="replace" 读到
    后端的中文/GBK 字节时会产生 U+FFFD，而 `emit(ensure_ascii=False)` 再把它写回
    **cp936** 的 Windows 控制台 → `UnicodeEncodeError: 'gbk' codec can't encode
    character '\\ufffd'`，进程直接 exit 1 —— 等于把「后端说了中文」变成「结论被证伪」。

    读进来永不失败、写出去可能崩，这个不对称就是 bug。修法是在源头把输出流钉成
    utf-8；五款驱动里只有 jeb 之前自己做了这件事，其余四款都暴露在这个坑上。
    """
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is None or not hasattr(stream, "reconfigure"):
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
        except (ValueError, OSError):
            pass    # 已被重定向成不可重配的流，交给调用方自己处理


# 真正的修复点：任何 import recli 的驱动都自动获得干净的 utf-8 输出。
pin_utf8_streams()


# ── 后端进程 ──────────────────────────────────────────────────────────────

class BackendRun(object):
    """一次后端调用的观测结果。stdout/stderr 已解码，exit_code 是进程真实退出码。"""

    __slots__ = ("argv", "exit_code", "stdout", "stderr", "duration_ms", "timed_out",
                 "spawn_error", "started_at")

    def __init__(self, argv, exit_code, stdout, stderr, duration_ms, timed_out=False,
                 spawn_error=None, started_at=None):
        self.started_at = started_at if started_at is not None else (
            time.time() - (duration_ms or 0) / 1000.0)
        self.argv = argv
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr
        self.duration_ms = duration_ms
        self.timed_out = timed_out
        self.spawn_error = spawn_error

    def tail(self, n=12):
        """stderr 末 n 行 —— 失败时的第一现场。"""
        if not self.stderr:
            return ""
        return "\n".join(self.stderr.rstrip().splitlines()[-n:])

    def __repr__(self):
        return "<BackendRun exit=%s %.0fms%s>" % (
            self.exit_code, self.duration_ms, " TIMEOUT" if self.timed_out else "")


def run_backend(argv, timeout=1800, cwd=None, env=None, extra_stdin=None):
    """
    跑后端进程。三条硬纪律：

    1. **stdin 永远是 DEVNULL** —— BN headless 会打 "Press enter to continue..."
       等输入；不关 stdin 就静默挂死到超时(2026-11-21 实测)。
    2. **stdout/stderr 按编码链解码，不无脑 utf-8-replace** —— 逆向器爱打中文，
       而这台机器上 IDA/Ghidra/jadx 的本地化输出是 **cp936(GBK)**。统一按 utf-8
       解会用 U+FFFD 覆盖真实字符（审计: 10 份报告 8 份命中）。
    3. **超时不抛异常，返回 timed_out=True** —— 让调用方把超时记成 unknown
       而不是让整个 CLI 崩掉。
    """
    t0 = time.time()
    kw = dict(capture_output=True, cwd=cwd)
    if env is not None:
        kw["env"] = env
    # DEVNULL 而不是 pipe：既不阻塞后端等输入，也不让后端读到我们的字节
    kw["stdin"] = subprocess.DEVNULL

    try:
        # 关键：这里**不传 text/encoding**，拿原始字节，再由 _decode() 试着解。
        # 先按 utf-8 严格解，失败再试 cp936，最后才 latin-1 兜底 —— 三步都不会
        # 产生 U+FFFD，所以下游 encode 到任何控制台都不会崩。
        proc = subprocess.run(argv, timeout=timeout, **kw)
        return BackendRun(argv, proc.returncode,
                          _decode(proc.stdout), _decode(proc.stderr),
                          (time.time() - t0) * 1000.0)
    except subprocess.TimeoutExpired as exc:
        return BackendRun(argv, -1,
                          _decode(exc.stdout), _decode(exc.stderr),
                          (time.time() - t0) * 1000.0, timed_out=True)
    except FileNotFoundError as exc:
        return BackendRun(argv, -2, "", str(exc), (time.time() - t0) * 1000.0,
                          spawn_error="not found: %s" % (argv[0] if argv else "?")
                          if not str(exc) else str(exc))
    except OSError as exc:
        return BackendRun(argv, -3, "", str(exc), (time.time() - t0) * 1000.0,
                          spawn_error=str(exc))


# 逆向器输出的编码优先级：utf-8 是标准，cp936 是本机中文本地化的现实，
# latin-1 是永不失败的兜底（1 字节=1 字符，可逆）。
_DECODE_CHAIN = ("utf-8", "cp936", "latin-1")


def _decode(raw):
    """按编码链解码字节。三步都不产生 U+FFFD，因此永不把真实文本变成问号。"""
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


def _as_text(v):
    return _decode(v)


# ── 证据 ──────────────────────────────────────────────────────────────────

class Evidence(object):
    """
    收集断言并生成与 revidence.ps1 同构的证据信封。

    三类断言结果的语义(照抄 revidence 的 Compare-Verdict 判断)：
      pass    —— 断言成立
      fail    —— 断言被证伪(产物在，但内容不对)
      unknown —— 前提没建立(后端没跑起来/产物不存在)，既不是 pass 也不是 fail
    """

    def __init__(self, provider="unknown", provider_version=None, operation=None,
                 subject=None, authority=AUTHORITY_ORIGINAL, confidence="observed",
                 limitations=None):
        self.provider = provider
        self.provider_version = provider_version
        self.operation = operation
        self.subject_path = subject
        self.authority = authority
        self.confidence = confidence
        self._assertions = []
        self._limitations = list(limitations or [])
        self._total = None
        self._truncated = False

    # ── 断言原语 ───────────────────────────────────────────────────────

    # 合法的 verdict 三态。审计 F-03(agent-20/agent-21 独立命中):
    # 旧实现把调用方传进来的任意字符串原样存下, 而 `verdict` 属性只查
    # `"fail" in vs` / `"unknown" in vs` —— 于是 "FAIL"(大写)/"Failed"/
    # "error" 这类值既不算 fail 也不算 unknown, 直接落进最后的 `return "pass"`,
    # 把失败报成通过。revidence.ps1:194 是同源的同一个病。
    # 修法: 入口处归一化; 不认识的判定**不能**被当成通过, 一律降级为 unknown
    # (partial/exit 2), 让"看不懂"和"验过了"在数据上分开。
    _LEGAL_VERDICT = ("pass", "fail", "partial", "unknown", "error")

    def record(self, claim, observed, expect, mode=None, verdict=None):
        """记一条断言。verdict 不给就按 mode 推。

        `mode` 默认值必须是 None(自适应), 不能写死 "equal" —— 全仓 146 处
        record() 调用里 114 处直接给 verdict=, 第三个参数是给人读的中文说明
        (如 "全部落盘"), 拿它跟 "3/3" 做 equal 比较恒假。显式 verdict 时
        mode 取 "note"(纯记录), 缺省 verdict 时才按 "equal" 比较推导。
        """
        if mode is None:
            # 显式 verdict: 这条是**真断言**, 只是期望值不可比较(常是中文说明),
            # 用 "recorded"; 不能写 "note", 否则 only_notes() 会把整条
            # envelope 降级成 partial, 把真实的 pass 误报成"没验完"。
            mode = "recorded" if verdict is not None else "equal"
        if verdict is None:
            verdict = "pass" if _compare(observed, expect, mode) else "fail"
        else:
            v = str(verdict).strip()
            low = v.lower()
            if low.startswith("pass") or low in ("ok", "true", "yes"):
                verdict = "pass"
            elif low.startswith("fail") or low in ("error", "no", "false"):
                verdict = "fail"
            elif low.startswith(("unknown", "unk", "partial", "partial")):
                verdict = "unknown"
            else:
                # 不认识 -> 不能当通过
                verdict = "unknown"
                claim = "%s [未识别判定 %r 已降级为 unknown]" % (claim, v)
        # 显式 pass 与 mode 比较结果矛盾 -> 判据自相矛盾, 不能当通过。
        # (note/recorded/not-applicable 没有可比较的真值对, 不适用此规则)
        if verdict == "pass" and mode not in ("note", "recorded", "not-applicable"):
            if not _compare(observed, expect, mode):
                verdict = "fail"
                claim = "%s [显式 pass 与 %s 比较结果矛盾]" % (claim, mode)
        self._assertions.append({
            "claim": claim,
            "mode": mode,
            "expect": expect,
            "observed": _short(observed),
            "verdict": verdict,
        })
        return verdict == "pass"

    def assert_exit(self, exit_code, expect, claim):
        return self.record(claim, exit_code, expect, mode="equal")

    def assert_exit_nonzero(self, exit_code, claim):
        v = "pass" if exit_code != 0 else "fail"
        return self.record(claim, exit_code, "!=0", mode="notequal", verdict=v)

    def assert_file(self, path, claim):
        """
        产物存在且非空。不存在 → unknown,不是 fail。

        同时支持**目录**:不少驱动(bn-batch/jadx-batch/ghidra-batch)的产物是
        一个目录树而不是单个文件。原先只判 os.path.isfile,对目录一律记
        `missing`,于是 jadx 那 5169 个 .java 明明落在 ops/logs/jadx-full/sources,
        verdict 却被拉成 partial —— 这是判据错,不是工具错。

        目录的"非空"判据用**递归文件数 + 总字节**,不用 os.listdir(浅层可能空)。
        """
        if not path:
            return self.record(claim, "missing: <empty path>", "exists", verdict="unknown")
        if os.path.isdir(path):
            files = 0
            total = 0
            for dirpath, _dirnames, filenames in os.walk(path):
                for fn in filenames:
                    files += 1
                    try:
                        total += os.path.getsize(os.path.join(dirpath, fn))
                    except OSError:
                        pass
            v = "pass" if files > 0 and total > 0 else "fail"
            return self.record(claim, "dir: %d files / %d bytes" % (files, total),
                               ">0 files and >0 bytes", verdict=v)
        if not os.path.isfile(path):
            return self.record(claim, "missing: %s" % path, "file exists", verdict="unknown")
        size = os.path.getsize(path)
        v = "pass" if size > 0 else "fail"
        return self.record(claim, "%d bytes" % size, ">0 bytes", mode="notequal", verdict=v)

    def assert_json_parses(self, path, claim):
        """产物能被 json.load 解析 —— 这是"产物自证"的最小一条。"""
        if not path or not os.path.isfile(path):
            return self.record(claim, "missing", "parsable JSON", verdict="unknown"), None
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception as exc:
            self.record(claim, "parse error: %s" % exc, "parsable JSON", verdict="fail")
            return False, None
        self.record(claim, "parsed %d keys" % (len(data) if isinstance(data, dict) else 1),
                    "parsable JSON", verdict="pass")
        return True, data

    def assert_nonempty(self, value, claim):
        v = "pass" if value else ("unknown" if value is None else "fail")
        return self.record(claim, _short(value), "non-empty", mode="notequal", verdict=v)

    def assert_count(self, actual, minimum, claim):
        """计数下界。actual 为 None → unknown。"""
        if actual is None:
            return self.record(claim, "None", ">=%s" % minimum, verdict="unknown")
        v = "pass" if actual >= minimum else "fail"
        return self.record(claim, actual, ">=%s" % minimum, mode="ge", verdict=v)

    def assert_eq(self, actual, expect, claim):
        return self.record(claim, actual, expect, mode="equal")

    def assert_note(self, claim, observed):
        """纯记录，恒 pass —— **只**用于记录耗时/版本这类"没有真值可判"的观测。

        审计 F-02(agent-19/agent-20/agent-21 三份报告独立命中): 这个恒 pass 的
        便捷函数被当成"验证"用了 —— ghidra 的 xrefs/script、ida 的五个动词、
        jadx 的 plugins 都只调 assert_note, 于是空 payload `{}` 也判 pass/exit 0。
        判据不是判据, 结论就是假的。

        修法不是删掉它(耗时确实没法判真假), 而是把"这只是记录"写进 mode 与
        claim, 并在 verdict 聚合时**不计入证据强度**: 一条 envelope 里若
        **只有** note 型断言, 等价于没验 —— 落 partial 而不是 pass。
        """
        return self.record(claim, observed, observed, mode="note", verdict="pass")

    def only_notes(self):
        """整条 envelope 是否只有 assert_note 型断言(= 什么都没真验)。

        只认 mode == "note" —— "recorded"(显式 verdict) 与 "not-applicable"
        都是真断言, 不能算进"没验"。
        """
        return bool(self._assertions) and all(
            a.get("mode") == "note" for a in self._assertions)

    def assert_unknown(self, claim, why):
        """显式登记一个前提没建立的点，防止它被静默当成 pass。"""
        return self.record(claim, why, "established", verdict="unknown")

    def assert_not_applicable(self, claim, why):
        """工具**结构上不适用于**该样本 —— 恒 pass，但把理由写进断言。

        与 assert_unknown 的区别是这里的前提是**已建立**的：
        GoReSym 分析非 Go 样本必然报 `no valid pclntab found`，de4dot 对非 .NET
        程序集必然 0xE0434352 —— 这不是"没查到"，是"查了，答案是它不属于这一类"。
        用 unknown 会让整条 envelope 掉到 partial（exit 2），把"不适用"错报成
        "没验完"；而静默 pass 又会盖掉理由。所以单列一个恒 pass 的断言，理由留在
        observed 里，下游能看见"为什么是空的"。
        """
        return self.record(claim, why, "not applicable",
                           mode="not-applicable", verdict="pass")

    # ── 交叉验证 ───────────────────────────────────────────────────────

    def assert_cross_engine(self, mine, theirs, tol_ratio, claim):
        """
        两个独立引擎(如 IDA vs Ghidra)对同一输入的计数一致性。

        逆向器的强信号：函数数差 20% 以上通常意味着分析没跑完(不是引擎差异)。
        tol_ratio 给相对容差，例如 0.20 = 允许 20% 偏差。
        """
        if mine is None or theirs is None:
            return self.record(claim, "mine=%s other=%s" % (mine, theirs),
                               "both known", verdict="unknown")
        if not theirs:
            return self.record(claim, "other=0", ">0", verdict="unknown")
        drift = abs(mine - theirs) / float(theirs)
        v = "pass" if drift <= tol_ratio else "fail"
        return self.record(claim, "%d vs %d (drift %.1f%%)" % (mine, theirs, drift * 100),
                           "<=%.0f%%" % (tol_ratio * 100), verdict=v)

    # ── caps / limitations ────────────────────────────────────────────

    def cap(self, total):
        """登记"我返回了几条 / 上游一共几条"。total=None 表示未知(不是 0)。"""
        self._total = total

    def truncated(self, flag=True):
        self._truncated = bool(flag)

    def limit(self, text):
        self._limitations.append(text)

    # ── 输出 ──────────────────────────────────────────────────────────

    @property
    def verdict(self):
        vs = [a["verdict"] for a in self._assertions]
        if "fail" in vs or "error" in vs:
            return "fail"
        if not vs:
            # 审计 F-01(agent-2/e69bc52d): 空断言集原先恒判 pass。
            # 「什么都没验」不等于「验过了、通过」—— 这是把未知冒充结论,
            # 正是本栈要治的病。改判 partial(exit 2), 与"未建立前提"同级。
            return "partial"
        if "unknown" in vs:
            return "partial"
        # 只有 note 型断言(纯记录)= 什么都没判定, 不能算 pass
        if self.only_notes():
            return "partial"
        return "pass"

    @property
    def exit_code(self):
        return _VERDICT_TO_EXIT[self.verdict]

    def envelope(self, payload=None):
        return {
            "evidence_id": "ev-" + uuid.uuid4().hex[:12],
            "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "host": "win32 x64",
            "subject": {
                "path": self.subject_path,
                "sha256": _sha256(self.subject_path),
                "bytes": (os.path.getsize(self.subject_path)
                          if self.subject_path and os.path.isfile(self.subject_path) else None),
            },
            "provider": {"id": self.provider, "version": self.provider_version},
            "operation": self.operation,
            "confidence": self.confidence,
            "authority": self.authority,
            "caps": {
                "returned": len(self._assertions),
                "total": self._total,          # null = 未知
                "truncated": self._truncated,
            },
            "limitations": self._limitations,
            "assertions": self._assertions,
            "verdict": self.verdict,
            "payload": payload,
        }

    def emit(self, payload=None, raw=False):
        """
        打印结果并返回应该用的退出码。

        raw=True 时只打印 payload(给管道用)，但**仍然以 verdict 决定退出码** ——
        这正是五款原始工具做不到的那件事。
        """
        if raw:
            if payload is not None:
                json.dump(payload, sys.stdout, ensure_ascii=False, indent=2)
                sys.stdout.write("\n")
        else:
            json.dump(self.envelope(payload), sys.stdout, ensure_ascii=False, indent=2)
            sys.stdout.write("\n")
        return self.exit_code

    def fail_fast(self, payload=None, raw=False):
        """写 stderr 摘要 + stdout 信封，然后 SystemExit(verdict 退出码)。"""
        for a in self._assertions:
            if a["verdict"] == "fail":
                sys.stderr.write("[FAIL] %s: observed=%s expect=%s\n"
                                 % (a["claim"], a["observed"], a["expect"]))
            elif a["verdict"] == "unknown":
                sys.stderr.write("[UNKNOWN] %s: %s\n" % (a["claim"], a["observed"]))
        raise SystemExit(self.emit(payload, raw=raw))


# ── 小工具 ────────────────────────────────────────────────────────────────

def _compare(observed, expect, mode):
    try:
        if mode == "equal":
            return observed == expect
        if mode == "notequal":
            return observed != expect
        if mode == "contains":
            return expect in (observed if not isinstance(observed, str) else observed)
        if mode == "ge":
            # assert_count 把 expect 写成 ">=N"(给人看的形式), 而 float(">=1")
            # 抛 ValueError -> 恒 False。这个 bug 之前被 record() 的显式 verdict
            # 掩盖, 一旦加上"显式 pass 与比较矛盾即 fail"的守卫就会让所有
            # assert_count 都判 fail。这里剥掉前缀再比。
            #
            # 反驳审计 agent-23 追出第二层: 调用方还会写 ">=1 rules loaded"
            # 这类**带注释的自由文本**, 剥完前缀是 "1 rules loaded", float()
            # 仍然抛错被兜底成 False -> capa 解析出 812 条规则照样判 fail。
            # 所以这里改用正则只取前导数字, 后面的说明文字一律忽略。
            import re as _re
            e = str(expect).strip()
            op = ">="
            if e.startswith(">="):
                e = e[2:].strip()
            elif e.startswith(">"):
                op = ">"
                e = e[1:].strip()
            m = _re.match(r"[-+]?\d+(?:\.\d+)?", e)
            if not m:
                return False
            bound = float(m.group(0))
            got = float(observed)
            return got > bound if op == ">" else got >= bound
        if mode == "match":
            import re
            return re.search(str(expect), str(observed)) is not None
    except Exception:
        return False
    return False


def _short(v, n=400):
    if v is None:
        return None
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)
    return s if len(s) <= n else s[:n] + "…(+%d chars)" % (len(s) - n)


def _sha256(path):
    if not path or not os.path.isfile(path):
        return None
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def require_input(path, what="input"):
    """输入不存在 → EXIT_USAGE(3)，不是 fail(1)。"""
    if not path or not os.path.exists(path):
        sys.stderr.write("输入%s不存在: %s\n" % (what, path))
        raise SystemExit(EXIT_USAGE)


def pick_first(paths):
    """按顺序返回第一个存在的路径，全不存在返回 None。"""
    for p in paths:
        if p and os.path.exists(p):
            return p
    return None


def stage_copy(src, workdir, name=None):
    """
    把目标二进制复制到无空格工作目录里再交给逆向器。

    2026-11-21 实测：`idat -S` 对含空格的路径("Default Project")直接报
    `FATAL ERROR: /c/Users/…/Default: could not locate file` —— 它按空格切了 argv。
    复制到 temp 下是唯一稳的做法(也让 IDB 不污染源目录)。
    """
    dst = os.path.join(workdir, name or os.path.basename(src))
    if os.path.abspath(src) == os.path.abspath(dst):
        return dst
    shutil.copy2(src, dst)
    return dst


PROBES_NOTE = "probes 目录见 ops/probes/"
