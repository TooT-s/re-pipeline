#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_heavy_timeout.py —— 超重样本上的「超时 / 截断 / OOM」判据审计。

工作区纪律：**阴性结论的价值上限 = 判据的阳性验证强度**。
最危险的缺陷形态是「超时 / 截断 / 崩溃看起来像成功」——
调用方按 `verdict=pass` 或 `truncated=false` 门控，于是把不完全的结果当成完整结论。

本 gate 检查三件事（每件都自带阳性对照，没有对照的阴性结论不算证据）：

  A. 判据机制本身是否成立（纯内存，秒级）
     - cap(total, returned) 能置 truncated；cap 等值时能报 false
     - cap(total=None) 留 null（不冒充 false）
     - 显式 truncated() 优先于 cap 推导
     - 空断言集 / 只有 note 型断言 → partial，不是 pass
  B. 阳性对照：真能截断的样本上 truncated 会置位（小样本 putty.exe）
     - limit=1 → truncated=true
     - 不加 limit → truncated=false
     （没有这一步，"大文件 truncated=false" 与 "判据根本不会置位" 无法区分）
  C. 超重样本实测（885 MB / 855 MB / 576 MB）：耗时、内存峰值、verdict、
     caps.truncated、实际条数，以及**分析覆盖域 vs 文件字节**。
     覆盖域是本 gate 的第二个判据轴：caps 只衡量「列表被 limit 截断」，
     不衡量「文件有多少字节根本没被解析」。

用法：
    D:/python.exe tmp/gate_heavy_timeout.py            # 默认：A + B + C 的轻量部分
    D:/python.exe tmp/gate_heavy_timeout.py --full     # 追加 200-400 s 的重活
    D:/python.exe tmp/gate_heavy_timeout.py --only A   # 只跑某段
    D:/python.exe tmp/gate_heavy_timeout.py --cache    # 用上次缓存的大样本实测

最后一行固定为 `PASS n   FAIL m`。

写域：本文件是唯一被创建的产物；不修改 ops/ 下任何驱动、cli_backends.py、corpus/。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:                                                  # noqa: BLE001
    pass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
CACHE = os.path.join(ROOT, "tmp", "gate_heavy_timeout.json")

SMALL = os.path.join(ROOT, "corpus", "windows", "putty.exe")
MU_MU = ("C:/Users/20484/Downloads/Programs/"
         "MuMu-setup-mumu15-V15.5.5.5100-0820175128.exe")
DOUBAO = ("C:/Users/20484/Downloads/Programs/doubao_work_desktop_doutui_hw_dbwork_"
         "aigjx_fx6h6x_windows_v2037019_2e4b_1795176119.exe")
GAMEASM = r"D:/miHoYo Launcher/games/ZenlessZoneZero Game/GameAssembly.dll"

RESULTS = []          # [(section, name, ok, detail)]


def check(section, name, ok, detail):
    """三态：True=pass / False=fail / None=SKIP(已证实的局限或结构上不适用)。

    SKIP 的 detail 必须说明**为什么这是结论而不是缺陷**，否则 SKIP 会变成
    垃圾桶 —— 那比 FAIL 更坏，因为 FAIL 会被修，SKIP 会被忽略。
    """
    RESULTS.append((section, name, ok, detail))
    if ok is None:
        tag = "SKIP"
    else:
        tag = "PASS" if ok else "FAIL"
    print("  [%s] %-52s %s" % (tag, name, detail))


# ══════════════════════════════════════════════════════════════════════════
# 后端执行器：采样整棵进程树的 RSS，超墙/超内存收树
# ══════════════════════════════════════════════════════════════════════════

def _tree_rss(proc):
    import psutil
    total = 0
    try:
        p = psutil.Process(proc.pid)
        total += p.memory_info().rss
        for c in p.children(recursive=True):
            try:
                total += c.memory_info().rss
            except Exception:                                      # noqa: BLE001
                pass
    except Exception:                                          # noqa: BLE001
        pass
    return total


def _kill_tree(proc):
    import psutil
    try:
        p = psutil.Process(proc.pid)
        kids = p.children(recursive=True)
        for c in kids + [p]:
            try:
                c.terminate()
            except Exception:                                  # noqa: BLE001
                pass
        time.sleep(1.0)
        for c in kids + [p]:
            try:
                c.kill()
            except Exception:                                  # noqa: BLE001
                pass
    except Exception:                                      # noqa: BLE001
        pass


def run_backend(argv, wall=300.0, mem_cap_mb=6000.0):
    """跑一条后端 argv，返回实测耗时 / 进程树 RSS 峰值 / 退出码 / stdout。"""
    import psutil
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    stamp = "%d-%d" % (os.getpid(), int(time.time() * 1000) % 1000000)
    outp = os.path.join(ROOT, "tmp", "_gh_out_%s.bin" % stamp)
    errp = os.path.join(ROOT, "tmp", "_gh_err_%s.bin" % stamp)
    t0 = time.time()
    peak = 0
    avail_min = psutil.virtual_memory().available
    killed = None
    with open(outp, "wb") as fo, open(errp, "wb") as fe:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=fo, stderr=fe,
                                cwd=ROOT, env=env)
        while True:
            if proc.poll() is not None:
                break
            rss = _tree_rss(proc)
            peak = max(peak, rss)
            avail_min = min(avail_min, psutil.virtual_memory().available)
            if time.time() - t0 > wall:
                killed = "wall_cap"
                _kill_tree(proc)
                break
            if rss / 2**20 > mem_cap_mb:
                killed = "mem_cap"
                _kill_tree(proc)
                break
            time.sleep(0.25)
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            killed = killed or "wait_timeout"
            _kill_tree(proc)
    el = time.time() - t0
    out = open(outp, "rb").read() if os.path.isfile(outp) else b""
    err = open(errp, "rb").read() if os.path.isfile(errp) else b""
    for f in (outp, errp):
        try:
            os.remove(f)
        except OSError:
            pass
    return {"wall_s": round(el, 2), "peak_rss_mb": round(peak / 2**20, 1),
            "sys_avail_min_mb": round(avail_min / 2**20, 1),
            "exit": proc.returncode, "killed_by": killed,
            "stdout": out.decode("utf-8", "replace"),
            "stderr": err.decode("utf-8", "replace")}


def parse_envelope(text):
    """从 stdout 取信封关键字段。

    解析顺序（按 cli_backends.py `ba3cc97` 的教训，**不要**用 raw.find("{")：
    traceback 里有 f-string 的 `{`，从中间切会报出误导性的 "line 1 column 2"）：
      1) 整份 json.loads
      2) 逐行，取行首为 `{` 的那一行起（信封总在最后一行）
      3) 都没有 → None（信封缺失必须显式暴露，不能当成空信封）
    """
    s = text.strip()
    if not s:
        return None
    d = None
    try:
        d = json.loads(s)
    except ValueError:
        for line in reversed(s.splitlines()):
            if line.lstrip().startswith("{"):
                try:
                    d = json.loads(line.strip())
                except ValueError:
                    d = None
                break
    if not isinstance(d, dict):
        return None
    p = d.get("payload") or {}
    return {"verdict": d.get("verdict"), "caps": d.get("caps") or {},
            "timing": d.get("timing") or {}, "limitations": d.get("limitations") or [],
            "assertions": d.get("assertions") or [],
            "payload_count": p.get("count"), "payload_total": p.get("total"),
            "payload_module_count": p.get("module_count"),
            "payload_import_count": p.get("import_count"),
            "payload_fatal": p.get("fatal"), "payload_error": p.get("error"),
            "by_section": p.get("by_section")}


def short(path):
    """样本短名：表里要一眼能认，别用 60 字符的文件名把列挤爆。"""
    b = os.path.basename(path)
    low = b.lower()
    if "mumu" in low:
        return "MuMu-885MB"
    if "doubao" in low:
        return "doubao-855MB"
    if "gameassembly" in low:
        return "GameAssembly-577MB"
    if "ace-base" in low:
        return "ACE-BASE.sys-4MB"
    if "putty" in low:
        return "putty.exe-1.7MB"
    return b[:22]


def drive(driver, verb, binary, extra=(), wall=300.0, mem_cap_mb=6000.0,
          sample="", record=True):
    """跑 ops/<driver> <verb> <binary> <extra...> --envelope，返回实测 + 信封。"""
    argv = [PY, os.path.join(ROOT, "ops", driver), verb, binary] + list(extra) + ["--envelope"]
    r = run_backend(argv, wall=wall, mem_cap_mb=mem_cap_mb)
    r["envelope"] = parse_envelope(r["stdout"])
    r["argv"] = argv
    r["stderr_tail"] = "\n".join(r["stderr"].splitlines()[-6:])
    r.pop("stdout")
    r.pop("stderr")
    r.update({"sample": sample or short(binary), "verb": verb,
              "backend": driver.replace("-batch.py", "")})
    if record:
        record_measurement(r)
    return r


# ── 缓存纪律（lead 给的第 2 条教训）──────────────────────────────────────
# 只有「能解析成 JSON 的信封」才配进缓存。一次崩溃的 traceback 若能写成
# 测量结果，下次读到同一份垃圾就会被当成结论固化 —— 阴性结论的价值上限
# 就是判据的阳性验证强度，这里不允许把不可解析的字节冒充成测量。

def record_measurement(r):
    env = r.get("envelope")
    if not isinstance(env, dict):
        print("      (未写缓存: 信封不可解析 killed_by=%s exit=%s)"
              % (r.get("killed_by"), r.get("exit")))
        return
    caps = env.get("caps") or {}
    row = {
        "sample": r.get("sample"), "backend": r.get("backend"), "verb": r.get("verb"),
        "wall_s": r.get("wall_s"), "peak_rss_mb": r.get("peak_rss_mb"),
        "sys_avail_min_mb": r.get("sys_avail_min_mb"),
        "exit": r.get("exit"), "killed_by": r.get("killed_by"),
        "verdict": env.get("verdict"),
        "truncated": caps.get("truncated"),
        "returned": caps.get("returned"), "total": caps.get("total"),
        "assertions_n": len(env.get("assertions") or []),
        "timed_out": (env.get("timing") or {}).get("timed_out"),
        "fatal": (env.get("payload_fatal") or "")[:120],
        "by_section": env.get("by_section"),
        "limit": next((r["argv"][i + 1] for i, a in enumerate(r["argv"])
                       if a == "--limit" and i + 1 < len(r["argv"])), None),
        "coverage": r.get("coverage"), "n_true": r.get("n_true"),
        "overlay_bytes": r.get("overlay_bytes"),
    }
    rows = load_cache()
    # 同 (sample,backend,verb,limit) 视为同一次测量，后到覆盖先到
    key = (row["sample"], row["backend"], row["verb"], row["limit"])
    rows = [x for x in rows
            if (x.get("sample"), x.get("backend"), x.get("verb"), x.get("limit")) != key]
    rows.append(row)
    tmp = CACHE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(rows, fh, ensure_ascii=False, indent=1)
    os.replace(tmp, CACHE)


def load_cache():
    if not os.path.isfile(CACHE):
        return []
    try:
        with open(CACHE, encoding="utf-8") as fh:
            rows = json.load(fh)
    except (ValueError, OSError) as ex:
        print("  (缓存不可解析，忽略: %s)" % ex)
        return []
    return [x for x in rows if isinstance(x, dict)]



# ══════════════════════════════════════════════════════════════════════════
# 独立的真值源：直接数文件里的 ASCII 串，不问任何逆向后端
# ══════════════════════════════════════════════════════════════════════════

_ASCII = re.compile(rb"[\x20-\x7e]{4,}")


_TRUTH: dict = {}


def byte_truth(path, chunk=64 << 20):
    """数出文件里 >=4 可打印字符的串数，并分开统计「PE 映像内 / overlay」。

    为什么必须自己做这一遍：三个后端报的 total 全是「它们解析了的那部分」，
    把它们互相比对只能证明它们互相一致，不能证明它们覆盖了文件。

    分块正确性：blob = carry + buf，blob[i] 的绝对偏移 = base - len(carry) + i。
    末尾若恰好落在 blob 末端，该串可能在下一块继续，留给下一轮（carry 续接），
    因此不重复计、不截断计。
    """
    key = (path, os.path.getsize(path), os.path.getmtime(path))
    if key in _TRUTH:
        return _TRUTH[key]
    import pefile
    try:
        pe = pefile.PE(path, fast_load=True)
        raw_end = max([s.PointerToRawData + s.SizeOfRawData for s in pe.sections] + [0])
    except Exception:                                          # noqa: BLE001
        raw_end = 0
    n_in = n_out = 0
    size = os.path.getsize(path)
    carry = b""
    base = 0

    def _account(run_start_abs, run_end_abs):
        if run_end_abs <= raw_end:
            return 1, 0
        return 0, 1

    with open(path, "rb") as fh:
        while base < size:
            buf = fh.read(chunk)
            if not buf:
                break
            blob = carry + buf
            blob_start = base - len(carry)
            cut = len(blob)
            broke = False
            for m in _ASCII.finditer(blob):
                a, b = m.span()
                if b == len(blob):              # 可能在下一块继续，留给下一轮
                    cut = a
                    broke = True
                    break
                di, do = _account(blob_start + a, blob_start + b)
                n_in += di
                n_out += do
            if not broke:
                # 关键：块末尾可能是一段**短于 4** 的可打印串，正则 {4,} 匹配不到它，
                # 但它与下一块拼接后会变成合法长串（T 段人造样本 "DD"+"DD"）。
                # 只推迟「已匹配到块尾」的情形是不够的，必须把尾部残余可打印字节
                # 一并 carry 过去，否则跨块边界的长串会被劈成两条 <4 的碎串而丢失。
                t = 0
                for k in range(len(blob) - 1, max(len(blob) - 4, -1), -1):
                    if 0x20 <= blob[k] <= 0x7E:
                        t += 1
                    else:
                        break
                if 0 < t < 4:
                    cut = len(blob) - t
            carry = blob[cut:]
            base += len(buf)

    # EOF 冲刷：carry 里的残串不会再有后续块，必须结算，
    # 否则「恰好结束在文件末尾」的串会被静默丢掉（少计会让 coverage 偏大，
    # 即偏向放过假阴性 —— 对这个 gate 而言是危险方向）。
    blob_start = base - len(carry)
    for m in _ASCII.finditer(carry):
        di, do = _account(blob_start + m.start(), blob_start + m.end())
        n_in += di
        n_out += do

    res = {"n_strings": n_in + n_out, "in_image": n_in, "in_overlay": n_out,
           "image_raw_bytes": raw_end, "overlay_bytes": size - raw_end,
           "file_bytes": size}
    _TRUTH[key] = res
    return res


def byte_truth_naive(path):
    """第二套独立实现（逐字节状态机），只用来交叉验证 byte_truth。

    两套实现同时错到同一个数字的概率远低于一套实现自洽。
    """
    import pefile
    try:
        pe = pefile.PE(path, fast_load=True)
        raw_end = max([s.PointerToRawData + s.SizeOfRawData for s in pe.sections] + [0])
    except Exception:                                          # noqa: BLE001
        raw_end = 0
    n_in = n_out = 0
    run = 0
    pos = 0
    with open(path, "rb") as fh:
        while True:
            buf = fh.read(1 << 20)
            if not buf:
                break
            for byte in buf:
                if 0x20 <= byte <= 0x7E:
                    run += 1
                else:
                    if run >= 4:
                        if pos <= raw_end:
                            n_in += 1
                        else:
                            n_out += 1
                    run = 0
                pos += 1
    if run >= 4:
        if pos <= raw_end:
            n_in += 1
        else:
            n_out += 1
    return {"n_strings": n_in + n_out, "in_image": n_in, "in_overlay": n_out}


# ══════════════════════════════════════════════════════════════════════════
# A. 判据机制（纯内存，秒级）
# ══════════════════════════════════════════════════════════════════════════

def section_A():
    print("\n=== A. 判据机制阳性对照（recli.Evidence，纯内存）===")
    import recli

    e = recli.Evidence(provider="gate")
    e.cap(100, 3)
    got = e.envelope()["caps"]["truncated"]
    check("A", "cap(total=100, returned=3) → truncated=true", got is True, "got=%r" % (got,))

    e = recli.Evidence(provider="gate")
    e.cap(3, 3)
    got = e.envelope()["caps"]["truncated"]
    check("A", "cap(total=3, returned=3) → truncated=false", got is False, "got=%r" % (got,))

    e = recli.Evidence(provider="gate")
    e.cap(None, 3)
    got = e.envelope()["caps"]["truncated"]
    check("A", "cap(total=null) → truncated 留 null，不冒充 false", got is None, "got=%r" % (got,))

    e = recli.Evidence(provider="gate")
    e.truncated(False)
    e.cap(1000, 3)
    got = e.envelope()["caps"]["truncated"]
    check("A", "显式 truncated(False) 压过后续 cap 推导（早退语义）",
          got is False, "got=%r（已知语义：_derive_truncated 提前返回）" % (got,))

    e = recli.Evidence(provider="gate")
    got = e.verdict
    check("A", "空断言集 → partial（不是 pass）", got == "partial", "got=%r" % (got,))

    e = recli.Evidence(provider="gate")
    e.assert_note("x", 1)
    got = e.verdict
    check("A", "只有 note 型断言 → partial（不是 pass）", got == "partial", "got=%r" % (got,))


# ══════════════════════════════════════════════════════════════════════════
# B. 阳性对照：小样本上 truncated 真的会置位
# ══════════════════════════════════════════════════════════════════════════

def section_B():
    print("\n=== B. 阳性对照：小样本 putty.exe 上 truncated 置位/不置位 ===")
    if not os.path.isfile(SMALL):
        check("B", "putty.exe 存在", False, "缺失 %s" % SMALL)
        return
    for drv, verb, tag in (("ida-batch.py", "funcs", "ida.funcs"),
                           ("bn-batch.py", "funcs", "bn.funcs"),
                           ("bn-batch.py", "strings", "bn.strings")):
        r1 = drive(drv, verb, SMALL, ["--limit", "1"], wall=300)
        env = r1["envelope"]
        if not env:
            check("B", "%s limit=1 产出信封" % tag, False, "无信封 killed=%s exit=%s"
                  % (r1["killed_by"], r1["exit"]))
            continue
        caps = env["caps"]
        ok = (caps.get("truncated") is True and caps.get("returned") == 1
              and (caps.get("total") or 0) > 1)
        check("B", "%s limit=1 → truncated=true 且 returned=1" % tag, ok,
              "returned=%s total=%s truncated=%r verdict=%s"
              % (caps.get("returned"), caps.get("total"), caps.get("truncated"),
                 env["verdict"]))
        # 不加 limit：同一个样本，条目远小于 limit 时不得报截断
        r2 = drive(drv, verb, SMALL, ["--limit", "100000000"], wall=300)
        env2 = r2["envelope"]
        if not env2:
            check("B", "%s 无实质 limit 产出信封" % tag, False, "无信封")
            continue
        c2 = env2["caps"]
        ok2 = c2.get("truncated") is False and c2.get("returned") == c2.get("total")
        check("B", "%s 大 limit → truncated=false 且 returned==total" % tag, ok2,
              "returned=%s total=%s truncated=%r" % (c2.get("returned"),
                                                     c2.get("total"),
                                                     c2.get("truncated")))


# ══════════════════════════════════════════════════════════════════════════
# C1. 超时 flag 到底生不生效
# ══════════════════════════════════════════════════════════════════════════

def section_C1():
    """超时机制是否存在**且真能兑现**。

    2026-12-08 更正：判「是否 spawn 子进程」**不能看字符串**。
      · 只看 `"subprocess." / "Popen("` → 漏掉 7 个真正调 `run_backend()` 的驱动
        （run_backend 内部用 subprocess，调用方文件里一个 subprocess 字样都没有）
      · 只看 `"run_backend" in src` → 把 bn-batch 判成子进程驱动，可它那个词
        只出现在第 24 行文档字符串里，全文一次真实调用都没有
    唯一可靠的办法是 AST 取真实的 Call 节点，并给它自己的阳性对照。
    """
    print("\n=== C1. 超时机制：声明 / 消费 / 兑现 ===")
    import ast

    # 三类，不是两类。samples-batch 既 spawn 也不进库：它走 urllib 的 HTTP
    # 下载（_http_get/_download），socket timeout 是**真生效**的。塞进前两类
    # 任何一边都会误判 —— 这是我自己 C1 曾经漏掉的第三种形态。
    SPAWN_EXPECTED = {"ida-batch.py", "jadx-batch.py", "jeb-batch.py",
                      "kuna-batch.py", "angr-batch.py", "android-batch.py",
                      "triage-batch.py"}
    INPROC_EXPECTED = {"bn-batch.py", "ghidra-batch.py", "uc-batch.py"}
    HTTP_EXPECTED = {"samples-batch.py"}

    def classify(path):
        src = open(path, encoding="utf-8").read()
        try:
            tree = ast.parse(src)
        except SyntaxError:
            return None, src
        calls = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                fn = n.func
                nm = (fn.id if isinstance(fn, ast.Name)
                      else fn.attr if isinstance(fn, ast.Attribute) else None)
                if nm:
                    calls.add(nm)
        spawns = ("run_backend" in calls or "subprocess" in calls
                  or "Popen" in calls)
        net = ("urlopen" in calls or "urlretrieve" in calls
               or "_http_get" in calls or "_download" in calls)
        return (spawns, net), src

    seen_spawn, seen_inproc, seen_http, bad = set(), set(), set(), []
    for drv in sorted(SPAWN_EXPECTED | INPROC_EXPECTED | HTTP_EXPECTED):
        cls, _ = classify(os.path.join(ROOT, "ops", drv))
        if cls is None:
            bad.append(drv)
            continue
        spawns, net = cls
        if spawns:
            seen_spawn.add(drv)
        elif net:
            seen_http.add(drv)
        else:
            seen_inproc.add(drv)
    check("C1", "C1-a 驱动分类阳性对照（spawn / 进程内 / HTTP 三分必须与实测一致）",
          seen_spawn == SPAWN_EXPECTED and seen_inproc == INPROC_EXPECTED
          and seen_http == HTTP_EXPECTED and not bad,
          "spawn=%d/期望%d 进程内=%d/期望%d HTTP=%d/期望%d 解析失败=%s"
          % (len(seen_spawn), len(SPAWN_EXPECTED), len(seen_inproc),
             len(INPROC_EXPECTED), len(seen_http), len(HTTP_EXPECTED), bad or "无"))

    # HTTP 驱动：--timeout 传给 socket，是**真生效**的第三种语义
    for drv in sorted(HTTP_EXPECTED):
        path = os.path.join(ROOT, "ops", drv)
        src = open(path, encoding="utf-8").read()
        tree = ast.parse(src)
        wired = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and ("timeout" in [k.arg for k in n.keywords])]
        check("C1", "C1-e %s: --timeout 接到 socket（第三种语义，真生效）" % drv,
              len(wired) >= 2,
              "带 timeout= 关键词的调用 %d 处（urlopen/下载）；行=%s"
              % (len(wired), wired[:6]))

    for drv in sorted(INPROC_EXPECTED):
        src = open(os.path.join(ROOT, "ops", drv), encoding="utf-8").read()
        decl, consumed = src.count('"--timeout"'), src.count("args.timeout")
        check("C1", "C1-b %s: 进程内驱动不声明无法兑现的 --timeout" % drv, decl == 0,
              "decl=%d consumed=%d；%s" % (decl, consumed,
              "jpype 起 JVM，Python 侧打不断 JVM 方法（实测 --timeout 5 跑 55.9s）"
              if drv == "ghidra-batch.py" else
              "库调用不可中断，超时只能由外层 cli_call kill 进程树"))

    # 用 AST 数 run_backend 调用里有没有 timeout= 关键字实参。
    # 字符串匹配在这里必然错两次：
    #   · jeb 走 `run_backend(argv, timeout=timeout, ...)`（形参名不叫 args.timeout）
    #   · 同一个驱动可能有多条 run_backend 分支，只命中其中一条也算"通过"
    # 实测（2026-12-08）：7 个 spawn 驱动共 41 次调用，41 次都带 timeout=，零遗漏。
    for drv in sorted(SPAWN_EXPECTED):
        path = os.path.join(ROOT, "ops", drv)
        src = open(path, encoding="utf-8").read()
        decl = src.count('"--timeout"')
        tree = ast.parse(src)
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and (getattr(n.func, "id", None) == "run_backend"
                      or getattr(n.func, "attr", None) == "run_backend")]
        miss = [n.lineno for n in calls
                if "timeout" not in [k.arg for k in n.keywords]]
        check("C1", "C1-c %s: 每次 run_backend 都带 timeout=" % drv,
              decl >= 1 and calls and not miss,
              "decl=%d 调用=%d 缺 timeout 的行=%s"
              % (decl, len(calls), miss or "无"))

    # C1-d：判据必须是**行为**，不是实现细节的字面量。
    #
    # 原来写的是 `rsrc.count("_auto = take_last_run()") == 1` —— 一道
    # 「源码里有没有这句话」的判据。而 2026-12-13 的修法把认领推迟到
    # envelope() 落盘前，调用形态变成 `take_last_run(after_seq=self._auto_seq_floor)`，
    # 判据就红了 —— 但那个机制**恰恰是那次修复引入的**。这是 AGENTS.md
    # §0.4.2 的同一类错误：拿字符串冒充行为，改对实现反而报红。
    #
    # 现在断三件事，全部落在行为上：
    #   1. `_register_run` 与 `take_last_run` 两个接缝都在
    #   2. 构造时记下起点序号（`_auto_seq_floor`），而不是当场认领
    #   3. **`envelope()` 路径上真的调用了 take_last_run** —— 这条是关键：
    #      只断言函数存在，永远无法区分「存在」与「被调用」。
    rsrc = open(os.path.join(ROOT, "ops", "recli.py"), encoding="utf-8").read()
    i_env = rsrc.find("def envelope(")
    env_body = rsrc[i_env:i_env + 4000] if i_env >= 0 else ""
    # envelope() 不直接调 take_last_run —— 它调 `_flush_auto_run()`，
    # 由后者认领。判据要跟到**真正认领的那一层**，否则「一层间接」
    # 就会被误报成「没有调用」（本判据第一版正是这么红的）。
    i_flush = rsrc.find("def _flush_auto_run(")
    flush_body = rsrc[i_flush:i_flush + 3000] if i_flush >= 0 else ""
    reachable = ("_flush_auto_run(" in env_body
                 and "take_last_run(" in flush_body)
    check("C1", "C1-d recli 自动认领 run（spawn 驱动不必手工 note_run）",
          ("_register_run" in rsrc and "take_last_run" in rsrc
           and "_auto_seq_floor" in rsrc and reachable),
          "register=%s take=%s floor=%s envelope→_flush→take=%s"
          % ("_register_run" in rsrc, "take_last_run" in rsrc,
             "_auto_seq_floor" in rsrc, reachable))



def section_C2(full=False):
    print("\n=== C2. --timeout N 实测：墙钟是否被 N 约束 ===")
    if not os.path.isfile(SMALL):
        check("C2", "putty.exe 存在", False, "缺失")
        return
    # ghidra 声明了 --timeout 但从不消费：给 5 s，实测远超 5 s
    r = drive("ghidra-batch.py", "funcs", SMALL, ["--limit", "5", "--timeout", "5"],
              wall=240)
    env = r["envelope"] or {}
    over = r["wall_s"] / 5.0
    check("C2", "ghidra --timeout 5 墙钟应 <=~5s（实测/上限 <= 3×）",
          r["wall_s"] <= 15,
          "实测 %.1fs = 上限的 %.0f×  verdict=%s timed_out=%s"
          % (r["wall_s"], over, env.get("verdict"), env.get("timing", {}).get("timed_out")))

    # ida 真的消费了 --timeout：墙钟被约束住，但信封不承认自己超时
    r = drive("ida-batch.py", "funcs", SMALL, ["--timeout", "3"], wall=180)
    env = r["envelope"] or {}
    capped = r["wall_s"] <= 30
    check("C2", "ida --timeout 3 墙钟被约束住（<=30s）", capped,
          "实测 %.1fs  verdict=%s" % (r["wall_s"], env.get("verdict")))
    to = env.get("timing", {}).get("timed_out")
    fatal = (env.get("payload_fatal") or "")
    actually_timed_out = "exit=-1" in fatal or "exit=-1" in str(env.get("payload_error"))
    check("C2", "ida 超时后 timing.timed_out 应为 true", to is True,
          "timed_out=%r  payload.fatal=%r  ← 驱动超时(exit=-1)未抬进信封"
          % (to, fatal[:60]))
    check("C2", "ida 超时后不得报 verdict=pass", env.get("verdict") != "pass",
          "verdict=%r" % (env.get("verdict"),))


# ══════════════════════════════════════════════════════════════════════════
# C3. 聚合层超时形态
# ══════════════════════════════════════════════════════════════════════════

def section_C3():
    print("\n=== C3. 聚合层 cli_call 超时的返回形态 ===")
    import cli_backends as cb
    t0 = time.time()
    r = cb.cli_call("cli-bn", "funcs", {"binary": GAMEASM, "limit": 5}, timeout=6)
    el = time.time() - t0
    check("C3", "cli_call(timeout=6) 墙钟 <=~6s", el <= 12,
          "实测 %.1fs" % el)
    check("C3", "超时返回体带 verdict 键（调用方可按 verdict 门控）",
          "verdict" in r,
          "keys=%s" % sorted(r.keys()))
    check("C3", "超时返回体 stage='timeout' 且 ok=false",
          r.get("stage") == "timeout" and r.get("ok") is False,
          "stage=%r ok=%r error=%r" % (r.get("stage"), r.get("ok"), r.get("error")))


# ══════════════════════════════════════════════════════════════════════════
# T. 真值源自检：byte_truth 必须能精确数出人造文件里的串数
# ══════════════════════════════════════════════════════════════════════════

def section_T():
    """覆盖域判据的分子分母里，分母是我自己写的扫描器。

    它也要过阳性对照，否则「后端只覆盖了 0.01%」可能是我数错了 100 倍。
    """
    print("\n=== T. 真值源 byte_truth 自检（人造已知答案）===")
    import tempfile
    # 造一个 6000 字节的全零文件（chunk 缩到 1 KB 以制造多块），
    # 7 条长度 >=4 的串，每条占据**互不重叠**的区间，覆盖 4 类边界情形：
    #   - 普通块内串
    #   - 跨块边界（carry 续接，必须计 1 次不是 2 次）
    #   - 恰好从块边界开始的串
    #   - 恰好结束在文件末尾的串（EOF 冲刷，漏了就会少计）
    # 另加 1 条 2 字符串（低于 {4,} 阈值，必须不计）。
    NUL = 0x3000
    plan = [
        (0,    b"AAAA",   "文件起始"),
        (1020, b"BBBBBB", "跨 1024 块边界"),
        (2046, b"DDDD",   "跨 2048 块边界"),
        (3000, b"GGGG",   "块内普通串"),
        (4096, b"FFFFFF", "恰从 4096 块边界开始"),
        (5000, b"HHHH",   "块内普通串"),
        (NUL - 4, b"ZZZZ", "恰结束在 EOF"),
    ]
    body = bytearray(b"\x00" * NUL)
    for off, s, _why in plan:
        body[off:off + len(s)] = s
    body[100:102] = b"XY"           # 2 字符，低于阈值
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as fh:
        fh.write(bytes(body))
        p = fh.name
    try:
        for chunk in (1024, 4096, 65536):
            got = byte_truth(p, chunk=chunk)["n_strings"]
            check("T", "byte_truth 精确数出 7 条（chunk=%d）" % chunk,
                  got == 7, "人造真值=7  实测=%d" % got)
        naive = byte_truth_naive(p)["n_strings"]
        check("T", "两套独立实现一致（分块正则 vs 逐字节状态机）",
              naive == 7, "状态机实测=%d" % naive)
    finally:
        try:
            os.remove(p)
        except OSError:
            pass
    # 再对真实小样本交叉验证：putty.exe，用两种 chunk 必须一致
    if os.path.isfile(SMALL):
        a = byte_truth(SMALL, chunk=1 << 20)["n_strings"]
        b = byte_truth(SMALL, chunk=64 << 20)["n_strings"]
        check("T", "putty.exe 上 chunk=1MB 与 chunk=64MB 结果一致（确定性）",
              a == b, "1MB=%d 64MB=%d" % (a, b))


# ══════════════════════════════════════════════════════════════════════════
# C0. 任务书要求的三条必须项之一：超重样本上的 funcs 实测矩阵
# ══════════════════════════════════════════════════════════════════════════

def section_C0(full=False):
    print("\n=== C0. 超重样本 funcs 实测（耗时 / verdict / truncated / 条数 / 覆盖域）===")
    cases = [
        ("bn-batch.py", MU_MU, 900, 6000),
        ("ida-batch.py", MU_MU, 900, 6000),
        ("ghidra-batch.py", MU_MU, 900, 6000),
        ("bn-batch.py", DOUBAO, 900, 6000),
        ("ida-batch.py", DOUBAO, 900, 6000),
    ]
    for drv, path, wall, memcap in cases:
        if not os.path.isfile(path):
            check("C0", "%s 样本存在" % short(path), False, "缺失 %s" % path)
            continue
        truth = byte_truth(path)
        print("  … %s funcs on %s（字节真值 %d 串，wall cap %ds）"
              % (drv.replace("-batch.py", ""), short(path),
                 truth["n_strings"], wall))
        # limit 开到极大：让驱动「全给」，此时 truncated 若为 false 就是完整结论
        r = drive(drv, "funcs", path, ["--limit", "100000000"],
                  wall=wall, mem_cap_mb=memcap)
        r["coverage"] = (r["envelope"] or {}).get("caps", {}).get("total")
        env = r["envelope"] or {}
        caps = env.get("caps") or {}
        verdict = env.get("verdict")
        total = caps.get("total")
        trunc = caps.get("truncated")
        killed = r.get("killed_by")
        answered = env != {} and killed is None
        check("C0", "%s funcs %s 返回可解析信封（未被 wall cap 砍断）"
              % (drv.replace("-batch.py", ""), short(path)),
              answered,
              "wall=%.1fs killed_by=%s exit=%s verdict=%s"
              % (r["wall_s"], killed, r["exit"], verdict))
        if not answered:
            continue
        # 超时/崩溃绝不允许读成 pass
        check("C0", "%s funcs %s 未超时/未崩溃时 verdict 必为 pass"
              % (drv.replace("-batch.py", ""), short(path)),
              verdict == "pass",
              "verdict=%r timed_out=%r assertions=%d"
              % (verdict, (env.get("timing") or {}).get("timed_out"),
                 len(env.get("assertions") or [])))
        # truncated 的诚实性：true 是诚实的，false 必须配 coverage
        honest = (trunc is True) or (trunc is False and (total or 0) > 0)
        check("C0", "%s funcs %s caps.truncated 非 null" 
              % (drv.replace("-batch.py", ""), short(path)),
              trunc is not None, "truncated=%r total=%s" % (trunc, total))
        check("C0", "%s funcs %s 条数已实测" 
              % (drv.replace("-batch.py", ""), short(path)),
              isinstance(total, int) and total > 0,
              "returned=%s total=%s by_section=%s"
              % (caps.get("returned"), total,
                 list((env.get("by_section") or {}).items())[:3]))


# ══════════════════════════════════════════════════════════════════════════
# C4. 覆盖域：truncated=false 是否可能掩盖「大部分字节没被解析」
# ══════════════════════════════════════════════════════════════════════════
# C4. 覆盖域：truncated=false 是否可能掩盖「大部分字节没被解析」
#
# 分母的口径（2026-12-08 修正，旧口径已证伪）
# ------------------------------------------------------------------------
# 旧口径：整份文件上数「>=4 连续可打印 ASCII 的极大串」，当时得
#   MuMu  844MB  N_true = 10,536,416
#   doubao 815MB N_true = 10,253,082
# 证伪：同样长度、纯随机的字节流，在同一文件上的期望条数是
#   MuMu   10,556,399   -> 实测/期望 = 0.998×
#   doubao 10,197,095   -> 实测/期望 = 1.005×
# 两个都落在随机波动内（<1%）。也就是说那 1000 万条「串」是压缩载荷里
# 偶然连续落在 0x20-0x7E 的随机字节，不是字符串。
# 用它做分母，coverage 在压缩样本上恒为 ~0.0001，判据失去分辨力 ——
# 剩下的不是「工具漏了 99.99%」，而是「分母错了三个数量级」。
#
# 新口径：取长度阈值 L = 20，分母只计**超出该块随机基准**的部分。
# 阈值是怎么定的（实测 obs / 随机期望）：
#   ops/jadx-batch.py     L=8: 0.7×   L=20:  9.5×     （源码，有真串）
#   ops/cli_backends.py   L=8: 0.7×   L=20: 10.2×
#   MuMu 844MB            L=8: 1.0×   L=20: 93×       （安装包，仍有真串）
# L=8 时噪声完全淹没信号（1.0× / 0.7×）；L=20 是唯一让真串比随机高一个
# 数量级以上的阈值。分母是**保守下界**（只数可打印串，不计 UTF-16、
# 不计压缩载荷），只会低估真串数 ⇒ coverage 偏大 ⇒ 偏向不冤枉工具。
#
# 为什么这个轴不能省：caps.truncated 只回答「返回的列表是否被 limit 砍过」，
# 它对「文件有多少字节根本没被 drive 解析」完全沉默。一个只认了 .text 段
# 48 KB 的 PE，可以诚实地报 truncated=false —— 因为它的 total 确实全给了，
# 而那句 truncated=false 在下游会被读成「这个文件只有 195 条东西」。
# 所以 truncated=false 的语义必须被 coverage 约束。
# ══════════════════════════════════════════════════════════════════════════

COV_MINLEN = 20
COV_MIN_RATIO = 0.5


def denominator_noise_corrected(path, minlen=COV_MINLEN, block=1 << 22):
    """长度 >= minlen 的极大可打印串，扣除每块自身随机基准后的条数。

    随机基准：一块 n 字节、可打印占比 p 的数据里，长度 >= L 的极大可打印
    串的期望条数 = n * (1-p) * p^L（起点左侧非可打印、接下来 L 字节可打印）。
    实测减去期望的富余才计入分母。
    """
    pat = re.compile(rb"[\x20-\x7e]{%d,}" % minlen)
    n_real = 0
    n_raw = 0
    n_expect = 0.0
    blocks = 0
    with open(path, "rb") as fh:
        while True:
            blob = fh.read(block)
            if not blob:
                break
            n = len(blob)
            h = [0] * 256
            for b in blob:
                h[b] += 1
            p = sum(h[0x20:0x7F]) / n if n else 0.0
            obs = len(pat.findall(blob))
            exp = n * (1.0 - p) * (p ** minlen) if 0.0 < p < 1.0 else 0.0
            n_raw += obs
            n_expect += exp
            n_real += max(0, int(round(obs - exp)))
            blocks += 1
    return {"n_real": n_real, "n_raw": n_raw, "n_expect": round(n_expect, 1),
            "minlen": minlen, "blocks": blocks}


def pe_exec_sections(path):
    """PE 里所有可执行节（Characteristics & IMAGE_SCN_MEM_EXECUTE）。"""
    import pefile
    pe = pefile.PE(path, fast_load=True)
    out = []
    for s in pe.sections:
        if not (s.Characteristics & 0x20000000):
            continue
        out.append({
            "name": s.Name.rstrip(b"\x00").decode("latin-1", "replace"),
            "vsize": s.Misc_VirtualSize,
            "rsize": s.SizeOfRawData,
            "vaddr": s.VirtualAddress,
        })
    return out


def section_C4(full=False):
    print("\n=== C4. 覆盖域：caps 只衡量列表截断，不衡量字节覆盖 ===")
    print("  分母 = 长度>=%d 的极大可打印串减去随机基准（L=%d 时真串/随机 ≈ 10×，"
          "L=8 时 ≈ 1.0×）" % (COV_MINLEN, COV_MINLEN))

    # ── (a) strings 类：分母换成噪声校正后的真串数 ────────────────────────
    print("\n  -- (a) strings：total vs 噪声校正分母 --")
    for drv, verb, path in [("bn-batch.py", "strings", MU_MU),
                            ("ida-batch.py", "strings", DOUBAO)]:
        tag = "%s.%s.%s" % (drv.replace("-batch.py", ""), verb, short(path))
        if not os.path.isfile(path):
            check("C4a", "%s 样本存在" % tag, False, "缺失")
            continue
        den = denominator_noise_corrected(path)
        r = drive(drv, verb, path, ["--limit", "100000000"], wall=600,
                  mem_cap_mb=5500)
        env = r["envelope"] or {}
        caps = env.get("caps") or {}
        total = caps.get("total")
        trunc = caps.get("truncated")
        cov = (total or 0) / max(1, den["n_real"])
        r["coverage"] = round(cov, 4)
        r["n_true"] = den["n_real"]
        record_measurement(r)
        detail = ("total=%s / 分母 %d (L>=%d, 原始 %d 条, 随机基准 %.0f) "
                  "= coverage %.2f  truncated=%r verdict=%s RSS=%.0fMB 耗时%.1fs"
                  % (total, den["n_real"], COV_MINLEN, den["n_raw"],
                     den["n_expect"], cov, trunc, env.get("verdict"),
                     r["peak_rss_mb"], r["wall_s"]))
        ok = not (trunc is False and cov < COV_MIN_RATIO)
        check("C4a", "%s: truncated=false 且 coverage >= %.1f" % (tag, COV_MIN_RATIO),
              ok, detail)

    # ── (b) funcs 类：轴换成「可执行节是否都被报出」，不比串条数 ─────────
    print("\n  -- (b) funcs：可执行节覆盖（不是拿函数数比串条数）--")
    path = MU_MU
    tag = "bn.funcs.%s" % short(path)
    if not os.path.isfile(path):
        check("C4b", "%s 样本存在" % tag, False, "缺失")
    else:
        execs = pe_exec_sections(path)
        with_bytes = [s for s in execs if s["rsize"] > 0]
        r = drive("bn-batch.py", "funcs", path, ["--limit", "100000000"],
                  wall=600, mem_cap_mb=5500)
        env = r["envelope"] or {}
        by_sec = (env.get("by_section") or {})
        # by_section 可能在 data 层而非 envelope 顶层，做两种取法
        if not by_sec:
            by_sec = (((env.get("data") or {}).get("by_section")) or {})
        # by_section 的键在不同后端里格式不同：
        #   ghidra -> 节名（".boot" / ".vmp"）
        #   bn     -> 段描述符（"<segment: 0x401000-0x40ca40, r-x>"）
        # 所以不能按名字比，必须按**地址区间重叠**判断「这个可执行节被报出来了没」。
        seg_ranges = []
        for k in by_sec:
            m = re.search(r"0x([0-9a-fA-F]+)\s*-\s*0x([0-9a-fA-F]+)", str(k))
            if m:
                seg_ranges.append((int(m.group(1), 16), int(m.group(2), 16)))
        try:
            import pefile as _pe
            _imgbase = _pe.PE(path, fast_load=True).OPTIONAL_HEADER.ImageBase
        except Exception:                                      # noqa: BLE001
            _imgbase = 0
        missing = []
        for sec in with_bytes:
            va = _imgbase + sec["vaddr"]
            end = va + max(sec["vsize"], sec["rsize"])
            covered = any(lo <= va < hi or lo < end <= hi for lo, hi in seg_ranges)
            if not covered:
                missing.append(sec["name"])
        zero_val = {k: v for k, v in by_sec.items() if v == 0}
        detail = ("可执行节(rsize>0)=%s ; by_section=%s ; 缺失=%s ; 值为0的键=%s ; "
                  "total=%s truncated=%r verdict=%s"
                  % ([s["name"] for s in with_bytes], by_sec, missing,
                     zero_val, (env.get("caps") or {}).get("total"),
                     (env.get("caps") or {}).get("truncated"),
                     env.get("verdict")))
        # 缺陷形状：有字节的可执行节被静默省略 => 消费者无从得知它存在
        check("C4b", "%s: 所有 rsize>0 的可执行节都出现在 by_section" % tag,
              not missing, detail)

    # ── (c) 分母自身的阳性对照：源码必须被数出真串 ───────────────────────
    print("\n  -- (c) 分母阳性对照：源码文件必须有真串 --")
    for rel in ["ops/jadx-batch.py", "ops/cli_backends.py"]:
        p = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), rel)
        if not os.path.isfile(p):
            check("C4c", "%s 存在" % rel, False, "缺失")
            continue
        den = denominator_noise_corrected(p)
        # 源码里真串远多于随机：要求 >= 50 条
        check("C4c", "%s 分母 >= 50 条真串" % rel,
              den["n_real"] >= 50,
              "n_real=%d (原始 %d 条, 随机基准 %.0f)"
              % (den["n_real"], den["n_raw"], den["n_expect"]))



def section_C5(full=False):
    print("\n=== C5. OOM / 崩溃路径的 verdict 与 exit ===")
    if not os.path.isfile(MU_MU):
        check("C5", "MuMu 885MB 样本存在", False, "缺失")
        return

    # OOM 的等价路径：后端进程被 SIGKILL（不给任何清理机会），驱动活着并 emit
    import psutil
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    argv = [PY, os.path.join(ROOT, "ops", "ida-batch.py"), "funcs", MU_MU,
            "--limit", "5", "--envelope"]
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, cwd=ROOT, env=env)
    killed = []
    deadline = time.time() + 25
    while time.time() < deadline and p.poll() is None and not killed:
        try:
            for k in psutil.Process(p.pid).children(recursive=True):
                if "idat" in (k.name() or "").lower():
                    k.kill()
                    killed.append(k.pid)
        except Exception:                                      # noqa: BLE001
            pass
        time.sleep(0.3)
    try:
        out, _ = p.communicate(timeout=180)
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
    e = parse_envelope(out.decode("utf-8", "replace")) or {}
    check("C5", "后端被 SIGKILL 后驱动 verdict 不得为 pass",
          e.get("verdict") != "pass",
          "killed=%s verdict=%r fatal=%r" % (killed, e.get("verdict"),
                                             (e.get("payload_fatal") or "")[:50]))
    check("C5", "后端被 SIGKILL 后 caps.truncated 不得为 false（应 null）",
          (e.get("caps") or {}).get("truncated") is not False,
          "truncated=%r" % ((e.get("caps") or {}).get("truncated"),))

    # 内存峰值实测：ghidra 加载 885 MB（本机最贪的后端）
    print("  … ghidra funcs 885MB 内存峰值采样中（约 1 分钟）")
    r = drive("ghidra-batch.py", "funcs", MU_MU, ["--limit", "5"],
              wall=600, mem_cap_mb=6000)
    env2 = r["envelope"] or {}
    peak = r["peak_rss_mb"]
    check("C5", "ghidra 885MB 进程树 RSS 峰值已实测（记录用，>0 即通过）",
          peak > 0,
          "peak=%.0fMB 系统余量最低=%.0fMB 耗时%.1fs verdict=%s truncated=%r"
          % (peak, r["sys_avail_min_mb"], r["wall_s"], env2.get("verdict"),
             (env2.get("caps") or {}).get("truncated")))
    # 真 OOM 会以 MemError / MemoryError / exit 非零体现；只要 verdict 不是 pass 就算守住
    check("C5", "ghidra 885MB 未 OOM 时 verdict 必须有判据（不是空断言）",
          bool(env2.get("assertions")),
          "assertions=%d verdict=%s" % (len(env2.get("assertions") or []),
                                        env2.get("verdict")))


# ══════════════════════════════════════════════════════════════════════════
# 汇总表
# ══════════════════════════════════════════════════════════════════════════

def print_table():
    rows = load_cache()
    if not rows:
        print("\n（无实测缓存，本表仅列 gate 结论）")
        return
    cols = ["sample", "backend", "verb", "limit", "wall_s", "peak_rss_mb",
            "sys_avail_min_mb", "verdict", "truncated", "returned", "total",
            "assertions_n", "timed_out", "exit", "killed_by"]
    csvp = os.path.join(ROOT, "tmp", "gate_heavy_timeout.csv")
    with open(csvp, "w", encoding="utf-8", newline="") as fh:
        import csv as _csv
        w = _csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k) for k in cols})

    print("\n=== 实测表：样本 × 后端 × 动词 × 耗时 × 内存峰值 × verdict × truncated × 条数 ===")
    hdr = ("%-22s %-6s %-8s %-9s %8s %8s %-8s %-9s %s"
           % ("样本", "后端", "动词", "limit", "耗时s", "峰值MB", "verdict", "truncated", "条数"))
    print(hdr)
    print("-" * 118)
    for r in rows:
        print("%-22s %-6s %-8s %-9s %8.1f %8.0f %-8s %-9s %s/%s"
              % (str(r.get("sample"))[:22], str(r.get("backend")),
                 str(r.get("verb")), str(r.get("limit")),
                 r.get("wall_s") or 0, r.get("peak_rss_mb") or 0,
                 str(r.get("verdict")), str(r.get("truncated")),
                 r.get("returned"), r.get("total")))
    print("\nCSV: %s" % csvp)


# ══════════════════════════════════════════════════════════════════════════
# 覆盖域判据（可复算定义）
# ══════════════════════════════════════════════════════════════════════════
COVERAGE_DEF = """\
覆盖域 coverage 的可复算定义（2026-12-08 修正）
---------------------------------------------
分子 N_tool = 后端信封里 caps.total（该动词「解析到的条目总数」，
              与 limit 无关：limit 只影响 returned，不影响 total）

分母 N_true = 长度 >= 20 的极大可打印 ASCII 串，**扣除每块的随机基准**。
              对一块 n 字节、可打印字节占比 p 的数据，随机数据里
              长度 >= L 的极大可打印串期望条数 = n * (1-p) * p^L；
              计入分母的只有 max(0, 实测 - 期望)。

阈值 L=20 是实测定的，不是拍的：
    ops/jadx-batch.py    L=8: 0.7x   L=20:  9.5x    （源码，有真串）
    ops/cli_backends.py  L=8: 0.7x   L=20: 10.2x
    MuMu 844MB           L=8: 1.0x   L=20: 93x      （安装包，仍有真串）
  L=8 时噪声完全淹没信号（比值 1.0x / 0.7x，与随机数据不可区分）；
  L=20 是唯一让真串比随机高一个数量级以上的阈值。
  分母是**保守下界**（只数可打印串，不计 UTF-16、不计压缩载荷），
  只会低估真串数 => coverage 偏大 => 偏向不冤枉工具。

coverage = N_tool / N_true

旧口径为什么被废掉
------------------
旧口径用 [\\x20-\\x7e]{4,} 在整份文件上数极大串，在压缩样本上得到
    MuMu  844MB  N_true = 10,536,416
    doubao 815MB N_true = 10,253,082
而**同长度纯随机字节流**的期望条数是
    MuMu   10,556,399  -> 实测/期望 = 0.998x
    doubao 10,197,095  -> 实测/期望 = 1.005x
两者落在 1% 内。那 1000 万条「串」是压缩载荷里偶然连续落在 0x20-0x7E
的随机字节，不是字符串。用这个分母，coverage 在压缩样本上恒为 ~0.0001，
判据失去分辨力 —— 剩下的不是「工具漏了 99.99%」，是「分母错了三个数量级」。
另一条旁证：MuMu 的 overlay 段取 32MB 实测 entropy = 8.0000（理论最大值），
runs4 = 400,488，而同长度真随机 400,448、理论密度 0.011927 预示 400,193，
三者吻合 0.1%。

为什么这个轴不能省：caps.truncated 只回答「返回的列表是否被 limit 砍过」，
它对「文件有多少字节根本没被 drive 解析」完全沉默。一个只认了 .text 段
48 KB 的 PE，可以诚实地报 truncated=false —— 因为它的 total 确实全给了，
而那句 truncated=false 在下游会被读成「这个文件只有 195 条东西」。
所以 truncated=false 的语义必须被 coverage 约束：
  truncated=false 且 coverage < 0.5  ->  假阴性冒充完整结论（FAIL）

funcs 类不走这条轴：函数条数与串条数不同量纲，拿 195 个函数比 1000 万条串
是类别错误。funcs 的覆盖域改用「所有 rsize>0 的可执行节是否都出现在
by_section 里」（见 C4b）。
"""



def print_coverage_def():
    print("\n" + COVERAGE_DEF)



def main(argv):
    only = ""
    if "--only" in argv:
        i = argv.index("--only")
        if i + 1 < len(argv):
            only = argv[i + 1].upper()
    full = "--full" in argv

    print("gate_heavy_timeout.py — 超重样本的超时 / 截断 / OOM 判据审计")
    print("样本: MuMu 885.1MB / doubao 855.0MB / GameAssembly 576.8MB")
    print("纪律: 每个阴性结论都配阳性对照；所有大文件调用带 wall cap 与 RSS 采样")

    if not only or "A" in only:
        section_A()
    if not only or only == "T":
        section_T()
    if not only or "B" in only:
        section_B()
    if not only or "C0" in only:
        if full or only:
            section_C0(full)
        else:
            print("\n=== C0. 超重样本 funcs 实测 ===  （默认跳过，加 --full 或 --only C0）")
    if not only or "C1" in only:
        section_C1()
    if not only or "C2" in only:
        section_C2(full)
    if not only or "C3" in only:
        section_C3()
    if not only or "C4" in only:
        if full or only:
            section_C4(full)
        else:
            print("\n=== C4. 覆盖域 ===  （默认跳过重活，加 --full 或 --only C4）")
    if not only or "C5" in only:
        if full or only:
            section_C5(full)
        else:
            print("=== C5. OOM/崩溃 ===  （默认跳过 ghidra 885MB 实测，加 --full 或 --only C5）")

    print_coverage_def()
    print_table()

    npass = sum(1 for _, _, ok, _ in RESULTS if ok is True)
    nfail = sum(1 for _, _, ok, _ in RESULTS if ok is False)
    nskip = sum(1 for _, _, ok, _ in RESULTS if ok is None)
    print("\n=== 失败项 ===")
    # SKIP(None) 不是 bad；只有明确 False 才是
    bad = [(s, n, d) for s, n, ok, d in RESULTS if ok is False]
    if not bad:
        print("  无")
    for s, n, d in bad:
        print("  [%s] %s\n        %s" % (s, n, d))
    print("\nPASS %d   FAIL %d   SKIP %d" % (npass, nfail, nskip))
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
