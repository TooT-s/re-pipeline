#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
静态特征与 Android 层的 headless 驱动，收敛成统一动词 + 证据信封。

为什么单独一层
--------------
这套工具和「反编译器」不是一类东西，用 ida/ghidra/bn 那套判据会误判：

· **capa / floss / goresym 的"没结果"不等于"失败"**。
  capa 对无能力的干净样本返回 capabilities 为空 —— 这是结论；
  GoReSym 对非 Go 二进制返回 `{"error": ...}` —— 这是"不支持该格式"，
  属 unknown，不是驱动崩溃。按 exit code 判会把这两类全打成 fail。

· **de4dot 是变换器不是分析器**。它的成功判据是"产物字节可解析且变了"，
  不是 stdout。`-d` 只探测、`-o` 才产出。拿 stdout 判成功必然错。

· **capa / floss 会把进度打出来**。capa 的 traceback 走 stderr 但 JSON 走
  stdout；floss 的 INFO/spinner 走 stderr。所以 stdout 需要"从中抠 JSON"
  而不是 `json.loads(整个 stdout)`。

· **die 的 JSON 用 CRLF 且字段是字符串化的数字**（`"offset": "0"`）。
  断言里做数值比较前必须先转 int。

MCP 侧一格都没有的能力
----------------------
· capa 的**能力识别**（"这个样本干了什么"）—— 全部 MCP 后端只有反编译
· floss 的**栈/紧凑/解码字符串**（静态 strings 提不到的东西）
· yara-x 的**规则扫描**（1.22.1 是 Rust 重写版，比旧 yara 快一个数量级）
· GoReSym 的 Go 符号/类型恢复（被 strip 的 Go 二进制唯一救法）
· de4dot 的 .NET 脱壳

用法
----
    D:\\\\python.exe ops\\\\triage-batch.py version
    ... capa     <binary> [--rules DIR] [--tag T]
    ... floss    <binary> [--min-len N] [--only static,stack,tight,decoded]
    ... die      <binary> [--deep] [--entropy]
    ... yara     <binary> [--rules PATH]        默认扫 tools/yara-rules
    ... goresym  <binary> [--strings] [--types]
    ... de4dot   <binary> [--detect] [--out DIR]
    ... apk      <apk>                            aapt2 badging + 关键项提取
    ... raw      -- <工具名> <任意参数>

退出码  0 成功 / 2 用法错 / 3 输入不存在 / 4 工具失败或产物不成立 / 5 找不到工具
        --envelope 后改用证据契约 0 pass / 1 fail / 2 partial|unknown / 3 用法错
"""

import argparse
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recli import (  # noqa: E402
    Evidence, run_backend, require_input,
    EXIT_USAGE, AUTHORITY_ARTIFACT,
    UsageParser,
)

VERBS = ("version", "capa", "floss", "die", "yara", "goresym", "de4dot", "apk", "raw")
NEEDS_BINARY = ("capa", "floss", "die", "yara", "goresym", "de4dot", "apk")

# vivisect 派生的后端(capa 与 floss 都建在它上面)**非确定性**崩:
# 同一 notepad.exe 连跑三次实测 rc = 0xC0000005 / 0 / 0。这是访存越界竞态,
# 不是"这个样本不支持"。只重试, 不能把单次崩溃当结论 —— 实测直接误判过两次。
_CRASH_CODES = (0xC0000005, 0xC0000409, 0xC00000FD)   # 访问越界 / 栈溢出 / 栈耗尽


def run_with_retry(argv, timeout=1800, retries=3):
    """
    跑后端, 遇到进程级崩溃码就重试。返回 (最后一次 BackendRun, 每次的 rc 列表)。

    为什么不能只判 exit: 崩溃时 stdout 是空的, 上层只能看到"没有 JSON",
    会把「floss 在这台机器上偶发崩」误读成「这个样本没有字符串」。重试一次
    就把 33% 的单发失败率降到 3.7%(0.33^3), 而代价只是一次进程启动。
    """
    runs = []
    run = run_backend(argv, timeout=timeout)
    runs.append(run.exit_code)
    while ((run.exit_code & 0xFFFFFFFF) in _CRASH_CODES
           and len(runs) < max(1, int(retries))):
        run = run_backend(argv, timeout=timeout)
        runs.append(run.exit_code)
    return run, runs

T = r"C:\Users\20484\tools"

TOOLS = {
    "capa":    [os.environ.get("CAPA", ""), rf"{T}\capa\capa.EXE"],
    "floss":   [os.environ.get("FLOSS", ""), rf"{T}\floss\floss.EXE"],
    "die":     [os.environ.get("DIEC", ""), rf"{T}\die\diec.exe"],
    "yara":    [os.environ.get("YR", ""), rf"{T}\yara-x\yr.EXE"],
    "goresym": [os.environ.get("GORESYM", ""), rf"{T}\goresym\GoReSym.EXE"],
    "de4dot":  [os.environ.get("DE4DOT", ""), rf"{T}\de4dot-cex\de4dot-x64.exe"],
    "aapt2":   [os.environ.get("AAPT2", ""),
                rf"{T}\android-sdk\build-tools\34.0.0\aapt2.exe"],
    "aapt":    [os.environ.get("AAPT", ""),
                rf"{T}\android-sdk\build-tools\34.0.0\aapt.exe"],
    "apksigner": [os.environ.get("APKSIGNER", ""),
                  rf"{T}\android-sdk\build-tools\34.0.0\apksigner.bat"],
    "adb":     [os.environ.get("ADB", ""),
                r"C:\MuMuPlayer2\nx_device\15.0\shell\adb.exe"],
}

# 默认 YARA 规则目录（有就用，没有就要求 --rules）
YARA_RULES = [os.environ.get("YARA_RULES", ""), rf"{T}\yara-rules"]
CAPA_RULES = [os.environ.get("CAPA_RULES", ""), rf"{T}\capa\rules"]

_VER_CACHE = {}


# --------------------------------------------------------------------------- 环境

def find_tool(name):
    for cand in TOOLS.get(name, []):
        if cand and os.path.isfile(cand):
            return cand
    return shutil.which(name)


def _first_dir(cands):
    for c in cands:
        if c and os.path.isdir(c):
            return c
    return None


# --------------------------------------------------------------------------- JSON 抠取

def json_blob(text):
    """从可能夹带噪声的 stdout 里抠出 JSON。

    capa/floss 的 stdout 通常是纯 JSON，但一旦工具打了 warning 前缀，
    `json.loads(whole)` 就全军覆没。策略：
      1) 整段直接 parse；
      2) 从每个 `{` / `[` 起点尝试 raw_decode，取**最长**的成功解析。
    取最长而不是第一个 —— capa 的结果文档内部还有嵌套对象，
    第一个 `{` 可能是 meta 里的小块，最长的一定是最外层文档。
    """
    if not text:
        return None
    s = text.strip()
    if not s:
        return None
    try:
        return json.loads(s)
    except ValueError:
        pass
    dec = json.JSONDecoder()
    best, best_len = None, 0
    for m in re.finditer(r"[{\[]", s):
        try:
            obj, end = dec.raw_decode(s[m.start():])
        except ValueError:
            continue
        if end > best_len:
            best, best_len = obj, end
    return best


# --------------------------------------------------------------------------- 子命令

def cmd_version(name, args, ev):
    exe = find_tool(name)
    if not exe:
        return {"mode": "version", "error": "找不到 %s" % name, "candidates": TOOLS.get(name)}
    flag = {"yara": "--version", "goresym": "-about"}.get(name, "--version")
    run = run_backend([exe, flag], timeout=60)
    raw = ((run.stdout or "") + "\n" + (run.stderr or "")).strip()
    m = re.search(r"(\d+\.\d+(?:\.\d+)*)", raw)
    ver = m.group(1) if m else ""
    if ver:
        _VER_CACHE[name] = ver
    ev.assert_nonempty(ver or raw, "%s 能报出版本" % name)
    return {"mode": "version", "tool": name, "version": ver, "entry": exe,
            "exit_code": run.exit_code, "raw": raw[:300]}


def capa_parse_hits(data):
    """从 capa `-j` 的 JSON 里抽出 (命中规则名, ATT&CK 技术, 输出形状, 规则数)。

    抽成模块级纯函数，是为了让 gate 能 import **同一份实现** ——
    2026-12-06 的 capa 缺陷之所以能藏住，就是因为 gate 里复制了一份
    解析逻辑来测合成 JSON：改驱动、gate 看不见，两边各自自洽。

    capa 10.0.0 起 `-j` 只有 {meta, rules} 两个顶层键，没有 `capabilities`；
    `rules` 里装的就是**已命中的**规则 {name: {meta, source, matches}}。
    capa <10 才有 capabilities: {scope: {rule: [{matches, attack}]}}。
    两种形状都要收，且都要排除 matches 为空的规则。
    """
    all_rules = data.get("rules") or {}
    caps = []
    for rname, rv in all_rules.items():
        if isinstance(rv, dict) and rv.get("matches"):
            caps.append(rname)
    new_shape = bool(caps)
    for _scope, by_rule in (data.get("capabilities") or {}).items():
        for rname, vals in (by_rule or {}).items():
            for v in vals or []:
                if isinstance(v, dict) and v.get("matches"):
                    caps.append(rname)
                    break
    seen, uniq = set(), []
    for c in caps:
        if c not in seen:
            seen.add(c)
            uniq.append(c)
    atk = set()
    for rname in uniq:
        rv = all_rules.get(rname) or {}
        for a in ((rv.get("meta") or {}).get("attack") or []):
            if isinstance(a, dict) and a.get("technique"):
                atk.add(a["technique"])
    for _s, br in (data.get("capabilities") or {}).items():
        for _r, vals in (br or {}).items():
            for v in (vals or []):
                if isinstance(v, dict) and v.get("attack"):
                    for a in v["attack"]:
                        if isinstance(a, dict) and a.get("technique"):
                            atk.add(a["technique"])
    return uniq, sorted(atk), ("rules-with-matches" if new_shape else "capabilities"), len(all_rules)


def capa_failure_reason(rc, tail):
    """把 capa 的 stderr 翻译成一句能直接照着改的 error。

    2026-12-06 实测的坑：把 `--rules` 指到一个不含 capa 规则集的目录时，
    capa 写 `invalid rule set: no rules selected` 到 stderr 然后 exit 12；
    旧驱动只写死一句「没有产出可解析的 JSON」，把根因埋在 stderr_tail 里。
    使用者看到的是「capa 坏了」，实际是「规则目录指错了」——两件事的修法
    完全不同，所以根因必须抬到顶字段。

    纯函数（不碰 ev / 文件系统），gate 直接 import 同一份实现。
    返回 "" 表示没有识别出已知形态。
    """
    t = tail or ""
    low = t.lower()
    if "invalid rule set" in low or "no rules selected" in low:
        return ("capa 规则目录里没有可用的 capa 规则集"
                "（capa 报 'invalid rule set: no rules selected'）。"
                "注意 --rules 指向的必须是 capa 规则库（含 *.yml 规则与 "
                "capa 的命名空间目录），不能是 yara 规则目录。")
    if "properly formatted capa rules" in low:
        return ("capa 规则集格式不合法，需换成标准 capa 规则库"
                "（capa-rules 仓库）。")
    if "not a supported file format" in low or "unsupported" in low and "format" in low:
        return "capa 不支持该文件格式（仅 PE/ELF/.NET 等可执行映像）。"
    if "unsupported architecture" in low:
        return "capa 不支持该样本的架构。"
    if "cannot find" in low and "rule" in low:
        return "capa 找不到规则文件：--rules 路径下有规则缺口。"
    if rc in (11, 12) and not t.strip():
        return "capa exit=%d 且 stderr 为空（无信息，需人工看 stdout）" % rc
    return ""


def cmd_capa(name, args, ev):
    exe = find_tool("capa")
    if not exe:
        return {"mode": "capa", "error": "找不到 capa.EXE"}
    argv = [exe, "-j"]
    rules = args.rules or _first_dir(CAPA_RULES)
    if rules:
        argv += ["-r", rules]
    if args.tag:
        argv += ["-t", args.tag]
    argv.append(args.binary)
    run, attempts = run_with_retry(argv, timeout=args.timeout,
                                    retries=getattr(args, "retries", 3))

    data = json_blob(run.stdout)
    payload = {"mode": "capa", "binary": args.binary, "exit_code": run.exit_code,
               "rules": rules, "argv": argv[1:]}
    if len(attempts) > 1:
        payload["attempts"] = attempts
    if isinstance(data, dict):
        ev.record("capa 输出是合法 JSON 文档", "parsed", "parsable JSON", verdict="pass")
        meta = data.get("meta") or {}
        # 解析抽在 capa_parse_hits() 里，gate 直接 import 同一份实现。
        uniq, atk, shape, n_rules = capa_parse_hits(data)
        payload.update({
            "capa_version": meta.get("version"),
            "sample": (meta.get("sample") or {}).get("sha256"),
            "output_shape": shape,
            "rule_count": n_rules,
            "capability_count": len(uniq),
            "capabilities": uniq[:args.limit or 200],
            "attack": atk,
        })
        if payload["capa_version"]:
            _VER_CACHE["capa"] = str(payload["capa_version"])
        # "没有命中任何能力" 是**结论**，不是失败。
        ev.record("capa 给出了规则库版本(rules loaded)", payload["rule_count"],
                  ">=1", mode="ge",
                  verdict="pass" if payload["rule_count"] >= 1 else "unknown")
        ev.assert_note("capa 命中的能力数(0 是合法结论)", payload["capability_count"])
    else:
        tail = (run.stderr or "")[-800:]
        # capa 在语法/格式不支持时会写 traceback 到 stderr、stdout 空。
        if run.exit_code in _CRASH_CODES:
            payload["crashed"] = True
            ev.assert_unknown("capa 能分析该样本",
                              "%d 次尝试全部崩溃 rc=0x%08X"
                              % (len(attempts), run.exit_code & 0xFFFFFFFF))
            payload["error"] = ("capa 的 vivisect 后端崩溃（0x%08X），%d 次重试后仍失败"
                                % (run.exit_code & 0xFFFFFFFF, len(attempts)))
        elif run.timed_out:
            ev.assert_unknown("capa 跑完", "超时 %ss" % args.timeout)
        else:
            ev.record("capa 输出是合法 JSON 文档", tail[:200] or "empty stdout",
                      "parsable JSON", verdict="fail")
            reason = capa_failure_reason(run.exit_code, tail)
            if reason:
                payload["error"] = reason
                payload["failure_kind"] = "rule_set" if "规则" in reason else "other"
                # 规则集坏了 → 前置条件没建立，不是「这个样本没有能力」。
                ev.assert_unknown("capa 规则集可用", reason[:180])
            else:
                payload["error"] = ("capa 没有产出可解析的 JSON（rc=%d，"
                                    "stderr 未匹配到已知形态）" % run.exit_code)
        payload["error"] = payload.get("error") or "capa 没有产出可解析的 JSON"
        payload["stderr_tail"] = tail[:800]
    return payload


def cmd_floss(name, args, ev):
    exe = find_tool("floss")
    if not exe:
        return {"mode": "floss", "error": "找不到 floss.EXE"}
    argv = [exe, "-j", "-n", str(args.min_len)]
    if args.only:
        # 顺序有硬要求：floss 的 argparse 用 nargs='+' 定义 --only，写成
        # `--only static <sample>` 会把 sample 吞进 --only 的列表里，然后报
        # "the following arguments are required: sample" 并 exit 0xFFFFFFFF。
        # 必须先给 sample，再给 --only。
        argv.append(args.binary)
        argv += ["--only"] + [x.strip() for x in args.only.split(",") if x.strip()]
    else:
        argv.append(args.binary)

    # floss 的 vivisect 后端**非确定性崩溃**：同一 notepad.exe 连跑三次实测
    # 0xC0000005 / 0 / 0 —— 是访存越界竞态，不是"这个样本不行"。
    # 所以必须重试，把崩溃当绝对结论会直接误判。
    run, attempts = run_with_retry(argv, timeout=args.timeout,
                                    retries=getattr(args, "retries", 3))
    CRASH = run.exit_code & 0xFFFFFFFF in (0xC0000005,)

    data = json_blob(run.stdout)
    payload = {"mode": "floss", "binary": args.binary, "exit_code": run.exit_code,
               "argv": argv[1:]}
    if len(attempts) > 1:
        payload["attempts"] = attempts

    if CRASH:
        ev.assert_unknown("floss 能分析该样本",
                          "%d 次尝试全部崩溃 rc=0x%08X（vivisect 访存越界竞态）"
                          % (len(attempts), run.exit_code & 0xFFFFFFFF))
        payload.update({
            "crashed": True,
            "error": "floss 的 vivisect 后端在 %d 次重试后仍崩溃（0xC0000005）" % len(attempts),
            "remedy": "--only static 可绕过（只做静态提取，不跑 vivisect）",
        })
        return payload
    if len(attempts) > 1:
        ev.assert_note("floss 崩溃后重试成功",
                       "前 %d 次 0xC0000005" % (len(attempts) - 1))

    if isinstance(data, dict):
        ev.record("floss 输出是合法 JSON", "parsed", "parsable JSON", verdict="pass")
        strings = data.get("strings") or {}
        counts = {k: len(v or []) for k, v in strings.items()}
        # total 只数真正提到的，不把 *_missed 算进去
        total = sum(v for k, v in counts.items() if not k.endswith("_missed"))
        meta = data.get("metadata") or {}
        analysis = data.get("analysis") or {}
        payload.update({
            "floss_version": (meta.get("version") or ""),
            "language": meta.get("language"),
            "min_length": meta.get("min_length"),
            "counts": counts,
            "total": total,
            # 哪些分析分支真的开着 —— 0 条是"没开"还是"真没有"，靠这个分
            "enabled": {k: v for k, v in analysis.items() if k.startswith("enable_")},
            "functions_analyzed": (analysis.get("functions") or {}).get("discovered"),
            # 栈字符串/解码字符串是静态 strings 提不到的 —— 单独点名
            "stack_strings": [s.get("string") for s in (strings.get("stack_strings") or [])][:args.limit or 50],
            "decoded_strings": [s.get("string") for s in (strings.get("decoded_strings") or [])][:args.limit or 50],
            "static_strings_sample": [s.get("string") for s in (strings.get("static_strings") or [])][:args.limit or 20],
        })
        if payload["floss_version"]:
            _VER_CACHE["floss"] = str(payload["floss_version"])
        ev.assert_count(total, 1, "floss 提取到字符串")
        # 提不到栈/解码串，但静态串有 —— 是"分支没开"，必须与"样本没有"区分开
        if total and not (counts.get("stack_strings") or counts.get("decoded_strings")):
            if not analysis.get("enable_stack_strings") and not analysis.get("enable_decoded_strings"):
                ev.assert_note("栈/解码串分支未启用（--only 收了范围）",
                               "static-only")
    else:
        tail = (run.stderr or "")[-800:]
        ev.record("floss 输出是合法 JSON", tail[:200] or "empty stdout",
                  "parsable JSON",
                  verdict="unknown" if run.timed_out else "fail")
        payload["error"] = "floss 没有产出可解析的 JSON"
        payload["stderr_tail"] = tail
    return payload


def cmd_die(name, args, ev):
    exe = find_tool("die")
    if not exe:
        return {"mode": "die", "error": "找不到 diec.exe"}
    argv = [exe, "-j"]
    if args.deep:
        argv.append("-d")
    if args.entropy:
        argv.append("-e")
    argv.append(args.binary)
    run = run_backend(argv, timeout=args.timeout)

    data = json_blob(run.stdout)
    payload = {"mode": "die", "binary": args.binary, "exit_code": run.exit_code,
               "argv": argv[1:]}
    if isinstance(data, dict):
        ev.record("diec 输出是合法 JSON", "parsed", "parsable JSON", verdict="pass")
        detects = []
        for d in (data.get("detects") or []):
            # die 把数值全字符串化（"offset": "0"），要转回来
            try:
                off = int(str(d.get("offset", "0")))
            except (TypeError, ValueError):
                off = None
            detects.append({
                "filetype": d.get("filetype"),
                "offset": off,
                "size": d.get("size"),
                "name": d.get("name"),
                "version": d.get("version"),
                "type": d.get("type"),
            })
        payload["detects"] = detects[:args.limit or 100]
        payload["filetype"] = detects[0]["filetype"] if detects else None
        payload["packer"] = [d["name"] for d in detects
                             if (d.get("type") or "").lower() in ("packer", "protector")
                             or "pack" in str(d.get("filetype") or "").lower()]
        ev.assert_count(len(detects), 1, "diec 至少认出一个类型")
        if payload["packer"]:
            ev.assert_note("diec 识别出疑似壳/保护", payload["packer"])
    else:
        tail = (run.stderr or "")[-800:]
        ev.record("diec 输出是合法 JSON", tail[:200] or "empty stdout",
                  "parsable JSON", verdict="fail")
        payload["error"] = "diec 没有产出可解析的 JSON"
        payload["stderr_tail"] = tail
    return payload


def cmd_yara(name, args, ev):
    exe = find_tool("yara")
    if not exe:
        return {"mode": "yara", "error": "找不到 yr.EXE（yara-x）"}
    rules = args.rules or _first_dir(YARA_RULES)
    if not rules:
        return {"mode": "yara", "error": "没有规则目录：设 --rules 或环境变量 YARA_RULES",
                "candidates": YARA_RULES}
    if not os.path.exists(rules):
        return {"mode": "yara", "error": "规则路径不存在: %s" % rules}

    argv = [exe, "scan", rules, args.binary]
    run = run_backend(argv, timeout=args.timeout)
    # yr scan 的 stdout 只有命中（每行 `rulename target`），
    # 编译告警与 include 错误全部走 **stderr** —— 2026-12-06 实测：
    # 拿 Yara-Rules/rules 整库去扫，stderr 有 14015 行 / 1565 个 error
    # （`include "./webshells/..." not found`），而 stdout 是 0 行。
    # 旧代码把 stdout 当命中、把 rc!=0 当"扫描失败"，于是这种情况报
    # 「hit_count=0 + rc=1」，与"跑完了但没命中"无法区分。
    # 整库不可用是**规则集的性质**，不是样本的性质。
    hits = [ln.strip() for ln in (run.stdout or "").splitlines() if ln.strip()]
    err_text = run.stderr or ""
    n_err = len(re.findall(r"^error:", err_text, re.M))
    n_missing_inc = len(re.findall(r"not found in any of the include directories",
                                  err_text))
    payload = {"mode": "yara", "binary": args.binary, "rules": rules,
               "exit_code": run.exit_code, "hit_count": len(hits),
               "hits": hits[:args.limit or 200], "argv": argv[1:],
               "rule_errors": n_err, "missing_includes": n_missing_inc}
    if n_err or n_missing_inc:
        # 规则集本身编不过 → 命中数没有意义，不能当结论
        ev.assert_unknown(
            "yara 规则集可编译",
            "%d 个 error / %d 个缺失 include（如 webshells/）——"
            "整库通常编不过，请给二级目录（crypto / capabilities / "
            "malware / cve_rules）" % (n_err, n_missing_inc))
        payload["error"] = ("规则集编译失败：%d error / %d missing include。"
                            "整库 Yara-Rules/rules 不能直接用，"
                            "传子目录（--rules ...\\crypto）"
                            % (n_err, n_missing_inc))
    else:
        # yr 的退出码：0=跑完（含 0 命中）、其余=错误。所以判据是 rc。
        ev.assert_eq(run.exit_code, 0, "yr scan 正常结束")
        ev.assert_note("yara 命中条数(0 是合法结论)", len(hits))
    if run.exit_code != 0:
        payload["stderr_tail"] = err_text[-800:]
    return payload


def cmd_goresym(name, args, ev):
    exe = find_tool("goresym")
    if not exe:
        return {"mode": "goresym", "error": "找不到 GoReSym.EXE"}
    argv = [exe]
    if args.strings:
        argv.append("-strings")
    if args.types:
        argv.append("-t")
    argv.append(args.binary)
    run = run_backend(argv, timeout=args.timeout)

    data = json_blob(run.stdout)
    payload = {"mode": "goresym", "binary": args.binary, "exit_code": run.exit_code,
               "argv": argv[1:]}
    if isinstance(data, dict) and data.get("error"):
        # 非 Go 二进制 —— 这是"不适用"，不是失败，也不是"没验完"。
        # 曾用 assert_unknown → envelope 判 partial → ok:false，等于把
        # "这文件不是 Go 写的"报成工具故障。
        ev.assert_not_applicable("GoReSym 适用性（非 Go 编译产物）",
                                 str(data.get("error"))[:200])
        payload.update({"applicable": False, "reason": data.get("error")})
    elif isinstance(data, dict):
        ev.record("GoReSym 输出是合法 JSON", "parsed", "parsable JSON", verdict="pass")
        meta = data.get("Metadata") or {}
        funcs = data.get("UserFunctions") or []
        std = data.get("StdFunctions") or []
        payload.update({
            "applicable": True,
            "go_version": meta.get("GoVersion") or meta.get("CompilerVersion"),
            "arch": meta.get("Arch"),
            "os": meta.get("OS"),
            "build_id": (meta.get("BuildId") or "")[:64],
            "pclntab": bool(meta.get("PclntabVA")),
            "func_count": len(funcs),
            "std_func_count": len(std),
            "funcs": [f.get("FullName") or f.get("Name") for f in funcs][:args.limit or 120],
            "types": [t.get("Str") for t in (data.get("Types") or [])][:args.limit or 60],
            "files": (data.get("Files") or [])[:40],
        })
        ev.assert_count(payload["func_count"], 1, "GoReSym 恢复了用户函数")
        if payload["go_version"]:
            ev.assert_note("Go 版本", payload["go_version"])
    else:
        tail = (run.stderr or "")[-800:]
        ev.record("GoReSym 输出是合法 JSON", tail[:200] or "empty stdout",
                  "parsable JSON", verdict="fail")
        payload["error"] = "GoReSym 没有产出可解析的 JSON"
        payload["stderr_tail"] = tail
    return payload


def cmd_de4dot(name, args, ev):
    """de4dot 是**变换器**：成功判据是产物变了且可解析，不是 stdout。"""
    exe = find_tool("de4dot")
    if not exe:
        return {"mode": "de4dot", "error": "找不到 de4dot-x64.exe"}
    # 参数顺序是硬要求（2026-12-06 在 de4dot v3.1.41592.3405 上实测）：
    #   de4dot <sample> -o <outfile>     ← 正确：加载样本，产出 outfile
    #   de4dot -o <dir>  <sample>        ← 错误：只打印 usage，rc=2，从不加载文件
    # 同一个真 .NET 程序（de4dot 自身）验证：正确形态 rc=0 产出 4608 字节，
    # 错误形态 rc=2 且输出里是 "Options:" 帮助文本。旧代码一直用的是第二种，
    # 所以变换路径从来没成功过一次，而失败形态是"有 rc 但没有产物"，
    # 与"这个样本没被混淆"看起来一样。
    outfile = args.out or (os.path.splitext(os.path.abspath(args.binary))[0]
                           + ".de4dot" + os.path.splitext(args.binary)[1])
    if args.detect:
        argv = [exe, "-d", args.binary]
    else:
        argv = [exe, args.binary, "-o", outfile]
    run = run_backend(argv, timeout=args.timeout)
    raw = ((run.stdout or "") + (run.stderr or ""))
    usage_shown = bool(re.search(r"^\s*(Usage|Options):", raw, re.M))

    payload = {"mode": "de4dot", "binary": args.binary, "exit_code": run.exit_code,
               "detect_only": bool(args.detect),
               "outfile": None if args.detect else outfile,
               "outdir": None if args.detect else os.path.dirname(outfile),
               "usage_shown": usage_shown,
               "argv": argv[1:], "log_tail": raw[-700:]}

    if usage_shown:
        # 参数被拒：de4dot 只打印 usage，**从未加载样本**。
        # 这是驱动/CLI 契约问题，不是样本的性质，必须显式区分，
        # 否则和"样本没被混淆"无法分辨。
        ev.assert_unknown(
            "de4dot 接受命令行参数",
            "打印 usage，rc=%s —— 参数被拒，样本未加载" % run.exit_code)
        payload["error"] = "de4dot 拒绝了参数（spawn 契约错误，非样本性质）"
    elif args.detect:
        # de4dot -d 真实输出形态（实测）：
        #   `Detected Unknown Obfuscator (C:\...\x.exe)`  ← 认不出，**不是**命中
        #   `Detected <Name> (vX)`                        ← 真的认出来了
        #   `Not obfuscated`
        # 原来的 `Detected\s+(.+?)\s*\(` 会把 "Unknown Obfuscator" 当成结果，
        # 于是每个正常 .NET 程序集都报"认出混淆器 1 个"——假阳性。
        found, unknown = [], False
        for m in re.finditer(r"Detected\s+([A-Za-z0-9_.\- ]+?)\s*\(", raw):
            nm = m.group(1).strip()
            if re.search(r"unknown|未知", nm, re.I):
                unknown = True
            else:
                found.append(nm)
        payload["obfuscators"] = sorted(set(found))
        payload["unknown_obfuscator"] = unknown
        # de4dot 对非 .NET 输入会抛异常并返回**非 0（Windows 上是无符号的 4e9 级）**，
        # 而 --help 里没写这个语义。不把 rc 当判据，但也不能装作成功。
        if found:
            ev.assert_count(len(set(found)), 1, "de4dot 认出混淆器")
        elif unknown:
            ev.assert_note("de4dot 认出了混淆迹象但未能识别具体混淆器", "Unknown Obfuscator")
        elif re.search(r"not obfuscated|未混淆", raw, re.I):
            ev.assert_note("de4dot 判定未混淆", "not obfuscated")
        elif run.exit_code != 0:
            # 非 .NET 程序集：de4dot 抛异常，rc 是 Windows 4e9 级无符号值。
            # 同样是"不适用"，不是"没验完"。
            ev.assert_not_applicable(
                "de4dot 适用性（非 .NET 程序集）",
                "rc=%s, %s" % (run.exit_code, raw.strip()[-160:]))
            payload["applicable"] = False
            payload["reason"] = "非 .NET 程序集或不是有效程序集（rc=0x%08X）" % (
                run.exit_code & 0xFFFFFFFF)
            payload["error"] = "de4dot 无法分析（非 .NET 或不是有效程序集）"
        else:
            ev.assert_unknown("de4dot 判定结论", raw[-200:] or "无输出")
    else:
        # 变换模式：判**单个产物文件**（de4dot 的 -o 是文件名，不是目录）。
        made = []
        if os.path.isfile(outfile) and os.path.getsize(outfile) > 0:
            made.append(outfile)
        payload["artifacts"] = made[:40]
        payload["artifact_count"] = len(made)
        if not made and run.exit_code != 0:
            # 非 .NET：异常退出、无产物。这是"不适用"，不是"变换失败"。
            ev.assert_not_applicable(
                "de4dot 变换适用性（非 .NET 程序集）",
                "rc=0x%08X，无产物" % (run.exit_code & 0xFFFFFFFF))
            payload["applicable"] = False
            payload["reason"] = "非 .NET 程序集，de4dot 无产物可出（rc=0x%08X）" % (
                run.exit_code & 0xFFFFFFFF)
        else:
            ev.assert_count(len(made), 1, "de4dot 产出了文件")
            if made:
                ev.assert_file(made[0], "产物非空")
    return payload


def cmd_apk(name, args, ev):
    """APK 元信息：aapt2 badging 是 AndroidManifest 的权威读法。"""
    aapt2 = find_tool("aapt2")
    aapt = find_tool("aapt")
    exe = aapt2 or aapt
    if not exe:
        return {"mode": "apk", "error": "找不到 aapt2 / aapt"}
    argv = [exe, "dump", "badging", args.binary]
    run = run_backend(argv, timeout=args.timeout)
    out = run.stdout or ""
    payload = {"mode": "apk", "apk": args.binary, "exit_code": run.exit_code,
               "tool": os.path.basename(exe)}

    def grab(rx):
        m = re.search(rx, out, re.MULTILINE)
        return m.group(1).strip() if m else None

    payload.update({
        "package": grab(r"^package: name='([^']+)'"),
        "version_name": grab(r"versionName='([^']*)'"),
        "version_code": grab(r"versionCode='([^']*)'"),
        "sdk_min": grab(r"sdkVersion:'([^']*)'"),
        "sdk_target": grab(r"targetSdkVersion:'([^']*)'"),
        "application_label": grab(r"^application-label:'([^']*)'"),
        "launchable": grab(r"^launchable-activity: name='([^']+)'"),
        "native_code": [x.strip().strip("'").strip() for x in
                        re.findall(r"^native-code: (.+)$", out, re.MULTILINE)],
        "permissions": re.findall(r"uses-permission: name='([^']+)'", out),
        "features": re.findall(r"uses-feature(?:-not-required)?: name='([^']+)'", out),
        # native-code 行在 CRLF 输出里带尾随 \r，split 后要 strip，否则 ABI 名脏
        "abis": sorted({p.strip().strip("'").strip()
                        for ln in re.findall(r"^native-code: (.+)$", out, re.MULTILINE)
                        for p in ln.split(",") if p.strip().strip("'").strip()}),
    })
    ev.assert_nonempty(payload["package"], "aapt2 读出了包名")
    ev.assert_note("权限条数", len(payload["permissions"]))
    if run.exit_code != 0:
        payload["stderr_tail"] = (run.stderr or "")[-600:]
    return payload


def cmd_raw(name, args, ev):
    """`raw -- <工具名> <参数...>` —— 透传到任一底层工具。"""
    extra = list(args.extra or [])
    if not extra:
        print("raw 需要 -- <工具名> <参数...>", file=sys.stderr)
        raise SystemExit(EXIT_USAGE if args.envelope else 2)
    tool = extra[0]
    exe = find_tool(tool)
    if not exe:
        return {"mode": "raw", "error": "找不到工具 %s" % tool,
                "known": sorted(TOOLS)}
    run = run_backend([exe] + extra[1:], timeout=args.timeout)
    payload = {"mode": "raw", "tool": tool, "argv": extra[1:],
               "exit_code": run.exit_code, "stdout": (run.stdout or "")[:8000],
               "stderr_tail": (run.stderr or "")[-1200:]}
    ev.assert_note("退出码(仅记录)", run.exit_code)
    if (run.stdout or "").strip():
        ev.record("%s 产出了 stdout" % tool, len(run.stdout), ">0")
    else:
        ev.assert_unknown("%s 产出了 stdout" % tool, "stdout 为空")
    return payload


# --------------------------------------------------------------------------- main

def main(argv=None):
    raw_argv, raw_sep = [], False
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "raw":
        if "--" in argv:
            i = argv.index("--")
            raw_argv = argv[i + 1:]
            argv = argv[:i]
            raw_sep = True
        else:
            raw_argv = argv[1:]
            argv = ["raw"]

    ap = UsageParser(prog="triage-batch",
                     description="静态特征 / Android 层的 headless 驱动")
    ap.add_argument("mode", choices=list(VERBS))
    ap.add_argument("binary", nargs="?", default="")
    ap.add_argument("--rules", default="", help="capa/yara 规则路径")
    ap.add_argument("--tag", default="", help="capa: 只跑带该 tag 的规则")
    ap.add_argument("--only", default="", help="floss: static,stack,tight,decoded")
    ap.add_argument("--min-len", type=int, default=6, help="floss: 最短字符串")
    ap.add_argument("--deep", action="store_true", help="diec: 深度扫描")
    ap.add_argument("--entropy", action="store_true", help="diec: 显示熵")
    ap.add_argument("--strings", action="store_true", help="GoReSym: 提取 Go 字符串")
    ap.add_argument("--types", action="store_true", help="GoReSym: 枚举类型")
    ap.add_argument("--detect", action="store_true", help="de4dot: 只探测不输出")
    ap.add_argument("--out", default="", help="de4dot: 输出文件名（de4dot 的 -o 是文件，不是目录）")
    ap.add_argument("--limit", type=int, default=0)
    # floss/vivisect 是竞态崩（同一文件时崩时好），必须允许重试。
    # 默认 3 次：实测单次崩溃率约 1/3，3 次全崩的概率 ≈ 3.7%。
    ap.add_argument("--retries", type=int, default=3, help="崩溃重试次数（floss）")
    ap.add_argument("--envelope", action="store_true")
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--timeout", type=int, default=1800)
    args = ap.parse_args(argv)
    args.extra = raw_argv
    args.raw_sep = raw_sep

    if args.mode in NEEDS_BINARY and not args.binary:
        print("%s 需要 <binary>" % args.mode, file=sys.stderr)
        return EXIT_USAGE if args.envelope else 2
    if args.mode == "raw" and not args.extra:
        print("raw 需要 -- <工具名> <参数...>", file=sys.stderr)
        return EXIT_USAGE if args.envelope else 2
    if args.mode in NEEDS_BINARY:
        if not os.path.exists(args.binary):
            print("输入不存在: %s" % args.binary, file=sys.stderr)
            return EXIT_USAGE if args.envelope else 3
        require_input(args.binary, "输入文件")

    provider = "triage" if args.mode in ("version", "raw") else args.mode
    ver = _VER_CACHE.get(provider, "")
    ev = Evidence(provider=provider, provider_version=ver, operation=args.mode,
                  subject=args.binary or "triage", authority=AUTHORITY_ARTIFACT)

    handlers = {"version": cmd_version, "capa": cmd_capa, "floss": cmd_floss,
                "die": cmd_die, "yara": cmd_yara, "goresym": cmd_goresym,
                "de4dot": cmd_de4dot, "apk": cmd_apk, "raw": cmd_raw}
    try:
        if args.mode == "version":
            payload = handlers[args.mode](args.extra[0] if args.extra else "capa", args, ev)
        else:
            payload = handlers[args.mode](args.mode, args, ev)
    except SystemExit:
        raise
    except Exception as exc:                                 # noqa: BLE001
        import traceback
        payload = {"mode": args.mode, "fatal": "unhandled: %s" % exc,
                   "traceback": traceback.format_exc()[-1500:]}
        ev.assert_unknown("驱动未崩溃", payload["fatal"])

    payload.setdefault("_host", "triage cli")
    payload["_provider_version"] = _VER_CACHE.get(provider, "")

    if args.out and args.mode not in ("de4dot",):
        parent = os.path.dirname(os.path.abspath(args.out))
        if parent:
            os.makedirs(parent, exist_ok=True)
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
