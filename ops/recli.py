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
import itertools
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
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
                 "spawn_error", "started_at", "killed_pids")

    def __init__(self, argv, exit_code, stdout, stderr, duration_ms, timed_out=False,
                 spawn_error=None, started_at=None, killed_pids=None):
        self.started_at = started_at if started_at is not None else (
            time.time() - (duration_ms or 0) / 1000.0)
        self.argv = argv
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr
        self.duration_ms = duration_ms
        self.timed_out = timed_out
        self.spawn_error = spawn_error
        self.killed_pids = list(killed_pids or [])

    def tail(self, n=12):
        """stderr 末 n 行 —— 失败时的第一现场。"""
        if not self.stderr:
            return ""
        return "\n".join(self.stderr.rstrip().splitlines()[-n:])

    def __repr__(self):
        return "<BackendRun exit=%s %.0fms%s>" % (
            self.exit_code, self.duration_ms, " TIMEOUT" if self.timed_out else "")


def _kill_tree(proc, grace=2.0):
    """杀掉 proc 及其全部后代，先礼后兵。返回被杀掉的 pid 列表。

    ## 为什么必须收整棵树，而不是 `proc.kill()`

    2026-12-06 实测（`tmp/probe_pipe_hold.py`）：

        subprocess.run([...], timeout=2)  ->  60.1 s 才抛 TimeoutExpired

    `subprocess.run(timeout=T)` 在超时时只 kill **直接子进程**，然后调用
    `communicate()` 去读管道；而孙进程继承了 stdout/stderr 的写端还在跑，
    读端永远等不到 EOF —— **调用方的 timeout 被完全架空**。

    同一台机器上的真实后果：`cli-triage capa` 打一个 166.9 MB 的 UE4
    Shipping.exe，capa 自己起了子进程（capa.exe 21112 -> capa.exe 31352），
    两棵树 RSS 合计 8.66 GB，机器 16.8 GB 内存冲到 97.8%、只剩 0.4 GB；
    驱动 `--timeout 900` 在 900 s 后**没有返回**，是外层 `timeout 900`
    才把它切断（rc=124）。

    所以顺序是：先 terminate 整棵树 -> 等 grace -> 仍在的 kill -> 最后兜底
    kill 直接子进程。任何一步抛异常都不能让整个函数炸掉（超时本身已经够糟了）。
    """
    killed = []
    try:
        import psutil
    except ImportError:                                       # pragma: no cover
        # 没有 psutil 时退回"只杀直接子进程 + 关管道"，比不杀好
        try:
            proc.kill()
            killed.append(proc.pid)
        except Exception:                                     # noqa: BLE001
            pass
        return killed

    try:
        parent = psutil.Process(proc.pid)
        children = parent.children(recursive=True)
    except Exception:                                         # noqa: BLE001
        children = []
        parent = None

    # 1) 先礼：整棵树 terminate
    for p in children + ([parent] if parent else []):
        try:
            p.terminate()
        except Exception:                                     # noqa: BLE001
            pass

    # 2) 等 grace，收集还活着的
    t0 = time.time()
    alive = []
    for p in children + ([parent] if parent else []):
        try:
            remain = max(0.0, grace - (time.time() - t0))
            p.wait(timeout=remain)
        except Exception:                                     # noqa: BLE001
            alive.append(p)

    # 3) 后兵：kill。
    #
    # 记录规则：**凡是被我们 terminate 过的进程都记进 killed**，不管它自己
    # 后来是乖乖退出还是需要再 kill 一次。
    #
    # 这里踩过两次，都是"证据说了假话"的同一类：
    #   · 第一版只记 `terminate()` 之后仍然活着、又 `kill()` 一次的那批 ——
    #     一次**成功**的整树回收在 payload 里显示 `killed=[]`，读起来像
    #     "什么都没收"（2026-12-06 capa 超时现场）。
    #   · 第二版只补了孙进程（`children`），**直接子进程**仍然只在
    #     `proc.poll() is None` 时才被记 —— 而没有孙进程的单进程超时
    #     恰恰是最常见的形态，于是 `killed=[]` 依旧（实测：
    #     有孙进程 -> killed=[34360]；无孙进程 -> killed=[]）。
    # 判据不能是"我有没有再补一刀"，只能是"我动过谁"。
    killed.extend([p.pid for p in children])
    if parent is not None and parent.pid not in killed:
        killed.append(parent.pid)
    for p in alive:
        try:
            p.kill()
            if p.pid not in killed:
                killed.append(p.pid)
        except Exception:                                     # noqa: BLE001
            pass

    # 4) 兜底：直接子进程无论如何要没了
    if proc.poll() is None:
        try:
            proc.kill()
            if proc.pid not in killed:
                killed.append(proc.pid)
        except Exception:                                     # noqa: BLE001
            pass
    return killed


def _reap_orphans(parent_pid, since=0.0, settle=0.25):
    """父进程已退出后，把它留下的后代收掉。返回被杀的 pid 列表。

    ## 为什么不能再用 parent.children()

    父进程一退出，`psutil.Process(parent_pid)` 就是 NoSuchProcess，
    `children()` 无从谈起。但 **Windows 不会改写孤儿的 PPID 字段** ——
    孤儿进程的 PPID 仍然指向那个已经死掉的 pid。所以直接扫全表按
    `ppid == parent_pid` 找，反而比 `children()` 在父进程活着时更可靠
    （实测 gate 的 A/C 两段就是靠这个抓到残留 python.exe 的）。

    ## 防误杀

    pid 会被复用，光看 ppid 不够。加两道闸：
      · `create_time >= since - 2.0` —— 只收本次调用期间或之后诞生的；
      · `settle` 秒内的二次确认 —— 收之前先让进程表稳定一下，
        避免抓到正在退出的瞬时对象。
    两道之后仍然可能在 pid 复用的极端情况下误伤，所以被杀 pid 一律
    回传给调用方，进 payload 可见，而不是悄悄消失。
    """
    try:
        import psutil
    except ImportError:                                       # pragma: no cover
        return []
    time.sleep(settle)
    floor = (since or 0.0) - 2.0
    victims = []
    try:
        for p in psutil.process_iter(["pid", "ppid", "create_time", "name"]):
            info = p.info
            if info.get("ppid") != parent_pid or info.get("pid") == parent_pid:
                continue
            try:
                if (info.get("create_time") or 0) < floor:
                    continue
            except Exception:                                 # noqa: BLE001
                continue
            victims.append(info["pid"])
    except Exception:                                         # noqa: BLE001
        return []

    # 先礼后兵
    for pid in victims:
        try:
            psutil.Process(pid).terminate()
        except Exception:                                     # noqa: BLE001
            pass
    deadline = time.time() + 1.5
    while time.time() < deadline:
        if all(not psutil.pid_exists(p) for p in victims):
            break
        time.sleep(0.1)
    for pid in victims:
        try:
            if psutil.pid_exists(pid):
                psutil.Process(pid).kill()
        except Exception:                                     # noqa: BLE001
            pass
    return victims


# ── 最近一次 run_backend 的登记簿 ─────────────────────────────────────
# 为什么需要它：`note_run(run)` 要求**每个调用点**手工把 run 交给 Evidence，
# 而全仓 11 个驱动里 7 个从没调用过它（jeb/jadx/uc/angr/kuna/android/samples，
# 2026-12-08 实测 count=0）。后果不是"少一条 note"，而是
# `timing.timed_out` 恒为 False —— 信封**永远无法表达"这次跑了但超时"**，
# 与"跑完了，结果为空"在证据上完全等价。这正是本栈要治的病。
#
# 逐点补 note_run 治不了根：新加的调用点还是会漏。所以让 run_backend 自己
# 登记，Evidence 在构造时**自动认领**同一线程最近的那次 run。
# 手工调用 note_run(run) 仍然有效并优先（它可能带 runs= 重试序列）。
_LAST_RUN = threading.local()
_CLAIM_SEQ = threading.local()
_RUN_SEQ = itertools.count(1)


def _register_run(run):
    """记下本次 run，供同线程随后构造的 Evidence 认领。"""
    try:
        _LAST_RUN.value = (next(_RUN_SEQ), run)
    except Exception:                                            # noqa: BLE001
        pass
    return run


def _current_run_seq():
    """本线程已登记的最高序号；没有则 0。"""
    v = getattr(_LAST_RUN, "value", None)
    return v[0] if v else 0


def _last_claim_seq():
    """本线程最后一次**被认领走**的 run 序号；没有则 0。

    这是自动认领的起点，不能用「已登记的最高序号」（`_current_run_seq()`）：
    后者在「先跑后端、再建 Evidence」的顺序下恰恰等于那个待认领 run 自己的
    序号，于是 `seq > after_seq` 不成立，认领被当成陈旧数据丢掉 ——
    2026-12-13 实测 H2/H4 两条判据就是这么红的。
    用「上次认领的序号」则两种顺序都正确：Evidence 之前登记的 run 仍可认领，
    而被上一个信封取走的 run 不会被重复认领。
    """
    return getattr(_CLAIM_SEQ, "value", 0)


def take_last_run(after_seq=0):
    """取走并清空本线程最近一次 run（Evidence 落盘时用）。

    取走而不是只读：一次 run 只该被一个信封认领。否则重试序列里
    "上一次的 timed_out=True" 会渗进下一个无关信封，制造假超时 ——
    比漏记更坏，因为它是一句确定的错话。

    `after_seq` 是**陈旧性护栏**：只有序号大于它的 run 才会被认领。
    为什么必须有它：原实现在 `Evidence.__init__` 里无条件 take_last_run()，
    而调用方普遍是「先建 Evidence、再 run_backend」——
      2026-12-12 实测 gate_note_run 的 D 段：
      `ev2 = Evidence(...)` 认领了 **C 段遗留的 run**（8.0 s），
      随后 `ev2.note_run(run2)` 又记了真正的 8.0 s，
      信封里出现 16.0 s 的记录，而总墙钟只有 12.5 s，覆盖率 128%。
      单次记录超过总墙钟，物理上不可能。

    **after_seq 必须传「上次被认领的序号」`_last_claim_seq()`，不能传
    `_current_run_seq()`**：后者是已登记的最高序号，在「先跑后端、再建
    Evidence」的顺序下正好等于待认领 run 自己的序号，`seq > after_seq`
    不成立 → 认领被当成陈旧数据丢掉。2026-12-13 实测就是这样：
    机制在位、判据有、变异体全杀，而 `timing.timed_out` 仍然是恒 False。
    """
    v = getattr(_LAST_RUN, "value", None)
    if v is None:
        return None
    seq, run = v
    if seq <= after_seq:
        return None                     # 陈旧：属于更早的一次操作
    try:
        _LAST_RUN.value = None
        _CLAIM_SEQ.value = seq
    except Exception:                                            # noqa: BLE001
        pass
    return run


def run_backend(argv, timeout=1800, cwd=None, env=None, extra_stdin=None,
                reap=True):
    """
    跑后端进程。四条硬纪律：

    1. **stdin 永远是 DEVNULL** —— BN headless 会打 "Press enter to continue..."
       等输入；不关 stdin 就静默挂死到超时(2026-11-21 实测)。
    2. **stdout/stderr 按编码链解码，不无脑 utf-8-replace** —— 逆向器爱打中文，
       而这台机器上 IDA/Ghidra/jadx 的本地化输出是 **cp936(GBK)**。统一按 utf-8
       解会用 U+FFFD 覆盖真实字符（审计: 10 份报告 8 份命中）。
    3. **超时不抛异常，返回 timed_out=True** —— 让调用方把超时记成 unknown
       而不是让整个 CLI 崩掉。
    4. **超时（以及崩溃后）必须收掉整棵进程树** —— `subprocess.run(timeout=)`
       只 kill 直接子进程，孙进程握着管道写端会让 `communicate()` 无限等，
       timeout 形同虚设（实测 2 s 变 60.1 s）。详见 `_kill_tree` 的 docstring。
    5. **stdout/stderr 落临时文件，不走管道** —— 管道语义要求写端全部关闭才见
       EOF，而孙子进程从父进程继承了句柄。2026-12-06 实测：一个**正常退出**的
       后端因为孙进程还活着，`communicate(timeout=30)` 整整等满 30 s 才超时，
       于是「跑得快」也被记成 timed_out。落盘之后，直接子进程一退出就能读走
       全部输出，孙进程与判据彻底解耦。
    6. **正常退出后也要清树，除非 `reap=False`** —— 漏掉的孙进程会一直吃内存，
       到下一次调用才发现机器已经没内存了。但 `adb` 的 server 是**合法常驻**：
       杀它会让后续每条 adb 命令重新拉起 server。所以 adb 调用显式传
       `reap=False`，并自己负责在 payload 里记残留。
    """
    t0 = time.time()
    # DEVNULL 而不是 pipe：既不阻塞后端等输入，也不让后端读到我们的字节
    stdin = subprocess.DEVNULL

    tmpdir = tempfile.mkdtemp(prefix="recli-")
    out_path = os.path.join(tmpdir, "stdout.bin")
    err_path = os.path.join(tmpdir, "stderr.bin")
    proc = None
    try:
        with open(out_path, "wb") as fo, open(err_path, "wb") as fe:
            proc = subprocess.Popen(argv, stdin=stdin, stdout=fo, stderr=fe,
                                    cwd=cwd, env=env)
            timed_out = False
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                killed = _kill_tree(proc)
            else:
                killed = []
            # 正常/崩溃退出后，子进程可能留下仍然活着的后代（adb server 之外的
            # 都属于漏网）。reap=False 的调用方自己决定怎么处置。
            if not timed_out and reap:
                killed = killed + _reap_orphans(proc.pid, since=t0)
        # 进程已退（或被收掉），文件里是它已经写下的全部输出。
        # 不需要 EOF、不需要 communicate()、不需要等待任何孙进程。
        out = _read_bytes(out_path)
        err = _read_bytes(err_path)
        return _register_run(BackendRun(
            argv, -1 if timed_out else proc.returncode,
            _decode(out), _decode(err),
            (time.time() - t0) * 1000.0, timed_out=timed_out,
            killed_pids=killed))
    except FileNotFoundError as exc:
        return _register_run(BackendRun(
            argv, -2, "", str(exc), (time.time() - t0) * 1000.0,
            spawn_error="not found: %s" % (argv[0] if argv else "?")
            if not str(exc) else str(exc)))
    except OSError as exc:
        return BackendRun(argv, -3, "", str(exc), (time.time() - t0) * 1000.0,
                          spawn_error=str(exc))
    finally:
        # 无论走哪条路径，只要进程还活着就收掉（异常分支也走这里）
        if proc is not None and proc.poll() is None:
            _kill_tree(proc)
        shutil.rmtree(tmpdir, ignore_errors=True)


# 逆向器输出的编码优先级：utf-8 是标准，cp936 是本机中文本地化的现实，
# latin-1 是永不失败的兜底（1 字节=1 字符，可逆）。
_DECODE_CHAIN = ("utf-8", "cp936", "latin-1")

# 混合流里 UTF-8 可以容忍的坏字节占比。用来把「少量污染的正经 UTF-8」和
# 「真·GBK 流被误当 UTF-8」分开 —— 实测后者坏字节占比接近 100%，
# 两者差一个数量级，所以阈值取 0.15 是安全的宽区间，不是精确标定值。
_UTF8_CONTAMINATION_TOLERANCE = 0.15


def _surrogate_escape_bounds():
    """surrogateescape 用来标记「这个字节解不动」的字符区间。

    刻意写成 `chr(0xDC80)` / `chr(0xDCFF)` 而不是字面量转义：源码里出现
    孤立的代理字符转义会让某些工具链（含本仓的 py_compile → 输出路径）
    在 UnicodeEncodeError 上炸掉，而且 traceback 指向 import 行，极难定位。
    2026-12-06 在 `ops/recli.py` 与 `tmp/gate_decode.py` 上各踩一次。
    """
    return chr(0xDC80), chr(0xDCFF)


def _decode(raw):
    """把后端输出字节解成文本。判据是「哪种编码真的对」，不是「谁报错最少」。

    ## 为什么不能用「第一个 strict 解通的就用」

    旧实现是 for 循环 + strict：utf-8 解到一半遇到一个非法字节就整体失败，
    然后整条流改用 cp936 —— 于是**所有本来合法的 UTF-8 中文**一起变成乱码。
    2026-12-06 现场：capa 超时告警是一句完整 UTF-8 中文，中间夹了一个非 UTF-8
    字节，整句被 GBK 误读成一串看不懂的乱码。形态看起来像「我们的中文输出坏了」，
    不像「数据里有坏字节」，把排查引向了完全错误的方向。

    ## 为什么也不能用「U+FFFD 个数最少」

    我第二版就是这么写的，被 gate 当场否掉：**cp936 和 latin-1 几乎不对任何
    字节序列报错**（latin-1 是 1 字节=1 字符，永不失败；cp936 对大部分高位
    字节对都合法）。所以只要流里有一个坏字节，这两个候选就恒以 0 错误胜出，
    UTF-8 中文照样变成 `è¶…æ\x97¶`。判据本身选错了，修法再精致也没用。

    ## 现在的判据（顺序本身就是判据的一部分）

    1. **utf-8 严格解通 → 就是它。** 自校验性让这个判断几乎不会错。
    2. **utf-8 只坏了一点点（≤15%）→ 判「正经 UTF-8 被少量污染」**，
       用 `backslashreplace` 把坏字节落成 `\\xNN`（信息可见、不静默丢失）。
       **这一步必须排在其它编码的 strict 之前**：cp936 对绝大多数高位字节对
       都合法，所以「cp936 解通了」几乎不构成证据，而「UTF-8 只坏了一个字节」
       是强证据。我第一版把这步放后面，被 gate 的 C 段当场抓住。
    3. 其余编码按优先级试 strict（真·GBK 流在这里胜出）。
    4. 都不通就按最少 U+FFFD 选。
    """
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    if not raw:
        return ""

    # 1) utf-8 严格解通
    if "utf-8" in _DECODE_CHAIN:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            pass
        except LookupError:                                   # pragma: no cover
            pass

        # 2) utf-8 轻微污染
        lo, hi = _surrogate_escape_bounds()
        probe = raw.decode("utf-8", "surrogateescape")
        bad = sum(1 for ch in probe if lo <= ch <= hi)
        if bad and (bad / float(len(raw))) <= _UTF8_CONTAMINATION_TOLERANCE:
            return raw.decode("utf-8", "backslashreplace")

    # 3) 其余编码按优先级试 strict
    for enc in _DECODE_CHAIN:
        if enc == "utf-8":
            continue
        try:
            return raw.decode(enc)
        except LookupError:
            continue
        except UnicodeDecodeError:
            continue

    # 4) 都不通：按最少 U+FFFD 选
    best = None
    for enc in _DECODE_CHAIN:
        try:
            probe = raw.decode(enc, "replace")
        except LookupError:
            continue
        bad = probe.count("\ufffd")
        if best is None or bad < best[1]:
            best = (enc, bad)
            if bad == 0:
                break
    if best is None:                                          # pragma: no cover
        return raw.decode("latin-1", "backslashreplace")
    return raw.decode(best[0], "backslashreplace")


def _read_bytes(path, limit=None):
    """读走落盘的 stdout/stderr。文件可能被后端以独占方式留着句柄，
    在 Windows 上表现为 PermissionError；此时重试几次，最后降级成空。"""
    for attempt in range(4):
        try:
            with open(path, "rb") as fh:
                return fh.read() if limit is None else fh.read(limit)
        except FileNotFoundError:
            return b""
        except (PermissionError, OSError):
            if attempt == 3:
                return b""
            time.sleep(0.15 * (attempt + 1))
    return b""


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
        self._total = None          # 上游一共有几条记录；None = 未知
        self._returned = None       # 本次实际返回几条记录；None = 驱动未报
        # 截断的两个来源必须分开存：`_truncated_explicit` 是驱动明确告知的
        # （`ev.truncated(flag)`），`_truncated_derived` 是从 total/returned
        # 算出来的。原先只有一个字段 —— 一旦被写过就永久锁死：
        #   cap(3,3) → False；再 cap(3348,3) → 仍是 False
        # 因为 _derive_truncated() 开头 `if self._truncated is not None: return`。
        # 实测复现：cap(3,3) 后 cap(3348,3)，信封报 truncated=False，而
        # returned=3 / total=3348 —— 「没截断」是一句确定但错误的话，比
        # null（未知）更坏：null 会让人去查，false 不会。
        # 现在：显式值优先，没有显式值就每次按当前的 total/returned 重算。
        self._truncated_explicit = None   # None = 驱动没说过
        self._truncated_derived = None    # None = 两个数不齐，推导不出
        # 计时与阶段标记：没有它们，「后端跑了 300 s 才超时」和「后端立刻崩了」
        # 在信封里长得一模一样（2026-12-06 实测 capa 超时被报成 duration 0）。
        self._t0 = time.time()
        # 认领窗口的起点 = 上次被认领走的序号，**不是**已登记的最高序号。
        # 见 _last_claim_seq() 的 docstring：用最高序号会让「先跑后端、
        # 再建 Evidence」这种顺序永远认领不到，`timing.timed_out` 恒 False。
        self._birth_seq = _last_claim_seq()
        self._stage = None
        # timed_out 的唯一来源是 note_run()。但 note_run 是**手动的** ——
        # 全仓 11 个驱动里 7 个从没调用过（jeb/jadx/uc/angr/kuna/android/
        # samples，2026-12-08 实测 count=0）。于是 `timing.timed_out` 恒为
        # False，「跑了但超时」与「跑完了、结果为空」在证据上完全等价。
        #
        # 现在 run_backend 自己把 run 登记进线程局部（见 _register_run），
        # Evidence 构造时自动认领：没人手工调 note_run 也能拿到 timed_out。
        # 手工 note_run(run) 仍然有效（它可能带 runs= 重试序列），且会覆盖这里。
        self._timed_out = False

        # 自动认领本线程最近一次 run：take_last_run() 会**取走**它，
        # 保证一次 run 只归属一个信封（否则上一次的 timed_out 会渗进
        # 下一个无关信封，制造假超时 —— 比漏记更坏）。
        #
        # 但**不能在这里就把 limitation 写死**：2026-12-12 实测，
        # `ev = Evidence(...)`（自动认领 run A，label="backend"）之后
        # `ev.note_run(runA, label="probe", runs=[...])` 又会追加一遍，
        # 于是同一次 run 的 duration 被累加两次。gate_note_run 的 D 段
        # 因此报出 `唯一记录=16.0s / elapsed=12.4s / 覆盖率 129.3%` ——
        # 单次记录超过总墙钟，物理上不可能。
        # 更坏的是上面这句注释原本就写着「且会覆盖这里」，而实现只追加：
        # 注释描述的契约与代码不一致，是最难被发现的一种缺陷。
        #
        # 修法：认领时只**挂起**，等到 envelope() 落盘那一刻，如果同一
        # 个 run 没被任何手工 note_run 认走，才补记。timed_out 仍然在
        # 构造时立即置位 —— 那是 timing 的语义，不依赖 limitation 文本。
        # 自动认领本线程最近一次 run。
        #
        # 2026-12-13 修正：原实现只在 __init__ 里 take_last_run(after_seq=birth)
        # 认领一次，而 `_birth_seq` 取的是**构造时的当前序号**，take_last_run
        # 却要求 `seq > after_seq` —— 于是「构造时没有更新的 run」恒成立，
        # **自动认领永远返回 None**。加上 8 个驱动全是「先建 Evidence、
        # 再 run_backend」的顺序（E-first），这个机制从一开始就是死代码：
        # `timing.timed_out` 仍然恒 False，也就是它本该治的那个病。
        # 实测（2026-12-13）：H2/H4 两条判据红了，而 gate_envelope_mutations
        # 的 20 个变异体仍全 KILLED —— 因为没有一个变异体碰这条路径。
        #
        # 修法：把认领推迟到真正知道「这次操作做过哪些 run」的时刻，
        # 即 envelope() 落盘前（见 _flush_auto_run）。构造时只记下起点序号。
        self._auto_seq_floor = self._birth_seq
        self._auto_pending = False
        self._recorded_runs = []      # 已被手工 note_run 记过的 run 身份

    # ── 计时 ───────────────────────────────────────────────────────────

    def mark(self, stage):
        """记录当前阶段名，出现在信封的 timing.stage 里。"""
        self._stage = stage
        return self

    def note_run(self, run, label="backend", runs=None):
        """把一次 run_backend 的关键事实记进信封。

        `timed_out` 必须从 run 里抬出来：过去它只活在 payload 的某个字段里
        （甚至根本没有），于是消费方无法把「超时」与「产物不可解析」分开。

        `runs` 是**本次操作做过的全部尝试**（含因崩溃码重试的）。不传就只记
        `run` 这一次。为什么需要它：2026-12-06 一份 floss 信封上
        `timing.elapsed_s=794.33`、而 limitations 里写的是 `duration=600.4s`，
        差 194 秒。**没有任何一条记录能为这 194 秒作证** —— 事后只能怀疑
        是计时器漏了。真相是 `run_with_retry` 第一次跑 194 s 后 0xC0000005、
        第二次跑满 600 s 超时，而 `note_run` 只记最后一次。数字对不上是
        证据不完整，不是测量错误；不补全就会导出一条假的「计时器有 bug」。
        """
        if run is None:
            return self
        if getattr(run, "timed_out", False):
            self._timed_out = True

        # 记进 _recorded_runs：envelope() 最后会自动认领本窗口内的那次 run，
        # 凡是被手工记过的就不再补一遍（否则同一次 duration 计两次）。
        self._recorded_runs.append(run)

        seq = [r for r in (runs or []) if r is not None]
        if seq and run not in seq:
            seq.append(run)

        if len(seq) > 1:
            # 多次尝试：逐条摊开，并显式给出总耗时，让 elapsed_s 可对账。
            total = sum((getattr(r, "duration_ms", 0) or 0) for r in seq) / 1000.0
            for i, r in enumerate(seq, 1):
                self.limit(
                    "%s 第%d次: exit=%s duration=%.1fs timed_out=%s"
                    % (label, i, getattr(r, "exit_code", "?"),
                       (getattr(r, "duration_ms", 0) or 0) / 1000.0,
                       bool(getattr(r, "timed_out", False))))
            self.limit("%s 共 %d 次尝试，合计 %.1fs（重试的原因是崩溃码）"
                       % (label, len(seq), total))
        else:
            self.limit(
                "%s: exit=%s duration=%.1fs timed_out=%s"
                % (label, getattr(run, "exit_code", "?"),
                   (getattr(run, "duration_ms", 0) or 0) / 1000.0,
                   bool(getattr(run, "timed_out", False))))

        # 回收记录要覆盖所有尝试，而不只是最后一次
        killed = []
        for r in (seq or [run]):
            for pid in (getattr(r, "killed_pids", []) or []):
                if pid not in killed:
                    killed.append(pid)
        if killed:
            self.limit("回收进程树: %d 个 pid %s"
                                % (len(killed), killed[:12]))
        if getattr(run, "spawn_error", None):
            self.limit("启动失败: %s" % run.spawn_error)
        return self

    # ── 断言原语 ───────────────────────────────────────────────────────

    # 合法的 verdict 三态。审计 F-03(agent-20/agent-21 独立命中):
    # 旧实现把调用方传进来的任意字符串原样存下, 而 `verdict` 属性只查
    # `"fail" in vs` / `"unknown" in vs` —— 于是 "FAIL"(大写)/"Failed"/
    # "error" 这类值既不算 fail 也不算 unknown, 直接落进最后的 `return "pass"`,
    # 把失败报成通过。revidence.ps1:194 是同源的同一个病。
    # 修法: 入口处归一化; 不认识的判定**不能**被当成通过, 一律降级为 unknown
    # (partial/exit 2), 让"看不懂"和"验过了"在数据上分开。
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

    def assert_no_crash(self, exc, payload=None):
        """驱动自己抛异常 —— 这是 **fail**，不是 unknown。

        2026-12-06 实测：`ops/jadx-batch.py:703` 用了 `time.time()` 却没
        `import time`，`single` 动词每次必崩 `NameError`。而 7 个驱动
        （android/angr/jadx/kuna/samples/triage/uc）的顶层 `except` 全都写

            ev.assert_unknown("驱动未崩溃", payload["fatal"])

        于是一次必然复现的驱动崩溃被判成 `partial`（exit 2，语义是"没验完"），
        与"后端没启动"「样本格式不认识」撞在同一个判定上。`ops/test-recli.py`
        的 `jadx:single` 用例因此报错信息是"缺字段 chars"而不是"驱动崩了" ——
        判据把病因藏起来了。

        三分法：
          · **驱动自身 Traceback** → fail。它是我们自己的代码，不是被测对象
            的性质，出现了就是缺陷。
          · 后端没起来 / 超时 / 格式不支持 → unknown（前提没建立）。
          · 结构上不适用 → not_applicable。

        所以这里用显式 fail，并把异常类型、消息、末帧位置压进 observed，
        让"哪一行崩的"直接可读。
        """
        # 调用约定是「只在 except 块里调」—— 7 个驱动的顶层 except 全部如此。
        # 传 None 说明调用点写错了（把正常路径也走了进来），必须与真实异常
        # 区分开：否则信封上写 "NoneType: None"，看起来像一个真崩溃，
        # 排查会朝着错误方向走一整天。
        if exc is None:
            return self.record(
                "驱动未崩溃", "assert_no_crash(None) —— 调用点写错：本函数只在 except 块内调用",
                "an exception instance", mode="notequal", verdict="fail")
        detail = "%s: %s" % (type(exc).__name__, exc)
        tb = payload.get("traceback") if isinstance(payload, dict) else None
        if tb:
            # 末两帧最有信息量：驱动里的调用点
            frames = [ln.strip() for ln in tb.strip().splitlines() if ln.strip()]
            if frames:
                detail = "%s @ %s" % (detail, " | ".join(frames[-2:]))
        return self.record("驱动未崩溃", detail,
                           "no exception", mode="notequal", verdict="fail")

    def assert_driver_fatal(self, payload):
        """按 payload 判定一次 fatal 是「驱动崩了」还是「前提没建立」。

        bn-batch / ida-lib 的 `evaluate()` 拿不到 `exc`（异常在更外层的
        try/except 里就已经被压成 payload 了），但同样需要区分这两种情况：

          · `fatal` 以 `unhandled:` 开头 **且** 带 `traceback` → 驱动自身崩了 → fail
          · `fatal` 是「idalib 不可用」「找不到 XXX」这类 → 前提没建立 → unknown

        判据不能只看 `fatal` 非空：`idax 不可用` 是环境问题（unknown），
        而 `NameError: name 'time' is not defined` 是我们自己的代码缺陷（fail）。
        把两者混成同一个判定，就等于给缺陷发了免责声明。
        """
        if not isinstance(payload, dict):
            return self.assert_unknown("驱动产出结论", "payload 不是 dict")
        fatal = str(payload.get("fatal") or "")
        tb = payload.get("traceback")
        if fatal.startswith("unhandled:") and tb:
            frames = [ln.strip() for ln in str(tb).strip().splitlines() if ln.strip()]
            detail = fatal
            if frames:
                detail = "%s @ %s" % (fatal, " | ".join(frames[-2:]))
            return self.record("驱动未崩溃", detail, "no exception",
                               mode="notequal", verdict="fail")
        return self.assert_unknown("驱动产出了结论", fatal or "empty payload")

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

    def cap(self, total, returned=None):
        """登记「上游一共几条」与「本次返回几条」。

        两个数必须分开记 —— 2026-12-06 之前这里只收 total，而各驱动普遍把
        **本次返回条数**（payload["count"]，即 limit 之后的数）传进来，于是
        caps.total 系统性地把 unknown 伪装成 known：

            ghidra funcs --limit 3  ->  caps.total=3, truncated=false, verdict=pass
            而这个 .so 实际有 376 个函数

        消费者读到「这个二进制有 3 个函数」—— 一句确定但错误的话。这比
        unknown 更坏：unknown 会让人去查，假信息不会。

        truncated 由两个数推导，不再依赖调用方记得去调 truncated()：
        全仓 ev.truncated() 曾有 0 个调用点，于是 caps.truncated 恒为 false，
        截断在这套信封里**不可表达**。
        """
        self._total = total
        if returned is not None:
            self._returned = returned
        self._derive_truncated()

    def _derive_truncated(self):
        """能确定就确定，不能确定就留 None —— 绝不默认 False。

        **每次都重算**，不早退：total/returned 可能在一次 build 里被更新
        （同名动词既报全量又报分页数），用第一次的结果锁死会让后来的真值失效。
        """
        self._truncated_derived = None
        if self._total is None or self._returned is None:
            return
        try:
            self._truncated_derived = int(self._returned) < int(self._total)
        except (TypeError, ValueError):
            return

    @property
    def _truncated(self):
        """显式告知优先；否则用当前 total/returned 推导；都不成立则是 None。"""
        if self._truncated_explicit is not None:
            return self._truncated_explicit
        return self._truncated_derived

    def truncated(self, flag=True):
        """显式登记截断；不给参数即 True。

        驱动明确知道「我在 lim 处断了」时用它 —— 这比从 total/returned
        推导更可信，因为 count < total 也可能是过滤的结果（筛掉了不是截断）。
        显式值一旦给出就压过推导值。
        """
        self._truncated_explicit = bool(flag)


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

    def _flush_auto_run(self):
        """在 envelope() 落盘前认领本信封窗口内的那次 run。

        窗口 = (构造本 Evidence 时的序号, 落盘时的序号]。
        run_backend 自己登记，所以「先建 Evidence、再跑后端」的驱动
        （8/8 全是这个顺序）也能拿到 timed_out，不需要任何手工 note_run。

        只认领**没被手工 note_run 记过**的那一次：手工记账可能带 runs= 重试
        序列，自动补记再追加一遍会让同一次 run 的 duration 计两次 ——
        2026-12-12 实测 gate_note_run 的 D 段因此报出覆盖率 129.3%
        （单次记录超过总墙钟，物理上不可能）。

        已知边界：两个 Evidence 同时存活且各自之间都跑过后端时，后者可能
        认领到前者的 run。全仓 8 个驱动都是「建 Evidence → 跑 → emit」
        串行使用，没有嵌套；真出现嵌套时这条注释会被翻出来。
        """
        run = take_last_run(after_seq=self._auto_seq_floor)
        if run is None:
            return
        if any(r is run for r in self._recorded_runs):
            return                      # 已被手工 note_run 记过，不重复追加
        if getattr(run, "timed_out", False):
            self._timed_out = True
        self.note_run(run)

    def envelope(self, payload=None):
        # 落盘前认领自动 run：此时才知道这次操作到底跑过什么。
        self._flush_auto_run()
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
                # returned 是**记录**条数，不是断言条数。两者曾共用这个名字：
                # 本文件填 len(assertions)，而 revidence.ps1 的 total 也是
                # 断言数，于是 "returned(断言) vs total(记录)" 被并排放着，
                # 任何"是否截断"的推导都不成立。断言数单独报在下面。
                "returned": self._returned,     # null = 驱动未报
                "total": self._total,           # null = 未知
                "truncated": self._truncated,   # null = 未知（不是 False）
                "assertions": len(self._assertions),
            },
            "limitations": self._limitations,
            "assertions": self._assertions,
            "timing": {
                "stage": self._stage,
                "elapsed_s": round(time.time() - self._t0, 2),
                "timed_out": self._timed_out,
            },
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
