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

# ## 「找不到工具」是环境问题，不是样本问题 —— 必须有自己的退出码
#
# 文件头（`:45`）早就承诺
#     退出码  0 成功 / 2 用法错 / 3 输入不存在 / 4 工具失败或产物不成立 / 5 找不到工具
# 但 `main()` 尾部只有
#     if payload.get("fatal") or payload.get("error"): return 4
#     return 0
# —— **5 在这份文件里从来不存在**（`grep EXIT_NO_TOOL` 零命中）。于是
# 「我环境没装 capa」与「这个样本 capa 分析失败」撞进同一个 4。
#
# 这正是 AGENTS.md §0.4 第 5 条禁止的混用：下游拿 4 去门控时，会把「机器没配好」
# 当成「样本有问题」，然后整批样本看起来全坏。
#
# 2026-12-08 gate G12 实测：`raw -- __gate_no_such_tool__ x` 的真 rc=4。
EXIT_NO_TOOL = 5
# 诚实边界：超时（`failure_kind="timeout"`）目前仍走 4，与「产物不成立」同码。
# 那**也是**一处混用，但改它要动 `cli_backends` 之外的消费方契约，
# 超出本次批准的写域与范围，故只在此注明，留作独立议题。


def _not_found(payload):
    """`{"error": "找不到 X"}` 这类出口打标记，供 `main()` 选退出码。

    逐个 `return {"error": "找不到 …"}` 改成 `return _not_found({...})`
    而不是在每个出口手动 `sys.exit(5)`：动词函数的返回约定是 **payload**，
    在里面 raise SystemExit 会跳过信封生成，调用方拿不到任何诊断。
    """
    if isinstance(payload, dict):
        payload["failure_kind"] = payload.get("failure_kind") or "tool_missing"
        payload["tool_missing"] = True
    return payload


VERBS = ("version", "capa", "floss", "die", "yara", "goresym", "de4dot", "apk", "raw")
NEEDS_BINARY = ("capa", "floss", "die", "yara", "goresym", "de4dot", "apk")

# vivisect 派生的后端(capa 与 floss 都建在它上面)**非确定性**崩:
# 同一 notepad.exe 连跑三次实测 rc = 0xC0000005 / 0 / 0。这是访存越界竞态,
# 不是"这个样本不支持"。只重试, 不能把单次崩溃当结论 —— 实测直接误判过两次。
_CRASH_CODES = (0xC0000005, 0xC0000409, 0xC00000FD)   # 访问越界 / 栈溢出 / 栈耗尽


def run_with_retry(argv, timeout=1800, retries=3):
    """
    跑后端, 遇到进程级崩溃码就重试。返回 (最后一次 BackendRun, 每次的 rc 列表, 全部 BackendRun)。

    为什么不能只判 exit: 崩溃时 stdout 是空的, 上层只能看到"没有 JSON",
    会把「floss 在这台机器上偶发崩」误读成「这个样本没有字符串」。重试一次
    就把 33% 的单发失败率降到 3.7%(0.33^3), 而代价只是一次进程启动。

    为什么还要返回**全部** run: 重试是把一段墙钟时间切成几段, 而信封里只有
    一个 `elapsed_s`。只记最后一次, 就会出现「elapsed_s=794 但 duration=600」
    这种对不上的数, 事后无从解释那 194 秒 (2026-12-06 floss_ids 现场)。
    调用方把 runs 传给 `Evidence.note_run(runs=...)` 才能逐条摊开对账。
    """
    runs = []
    done = []
    run = run_backend(argv, timeout=timeout)
    runs.append(run.exit_code)
    done.append(run)
    while ((run.exit_code & 0xFFFFFFFF) in _CRASH_CODES
           and len(runs) < max(1, int(retries))):
        run = run_backend(argv, timeout=timeout)
        runs.append(run.exit_code)
        done.append(run)
    return run, runs, done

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

def _repair_json_escapes(text):
    r"""把 JSON 里**非法**的反斜杠转义双写，其余字节一律不动。

    ## 为什么需要它（2026-12-08 实测）

    `GoReSym.EXE` 在打不开文件时，会把用户给的路径原样塞进 `error` 字段：

        {"error": "Failed to parse file: invalid file: open C:\Users\...\base..apk: ..."}

    注意这是**文件里的真实字节**：`C:\Users` 那一段是**单个**反斜杠，不是两个。
    于是 `\U` 是非法 JSON 转义，`json.loads` 抛 `Invalid \escape`，驱动把它
    记成「GoReSym 没有产出可解析的 JSON」—— 判据的输入量被读坏了，而结论
    看起来完全正常（verdict=fail，一个干净的失败）。

    后果是 **verdict 随路径分隔符变化**：同一个 APK，`C:/.../base..apk` 得到
    `pass` + `applicable=False`（正确：不是 Go 产物），`C:\...\base..apk` 得到
    `fail` + `applicable=None`（错误：谎称工具坏了）。同一份文件、同一个
    exit_code=1，两个相反的结论。

    ## 修法为什么不是 `json.loads(s, strict=False)`

    `strict=False` 会**放过**非法转义，但把 `\b` 解释成退格符 —— 实测
    `...Downloads\base..apk` 变成 `...Downloads\x08ase..apk`。那不是修好，
    是把「解析失败」换成「字符串被静默污染」，后者更难发现。

    这里只做一件事：扫一遍，凡是反斜杠后面跟的字符不构成合法 JSON 转义
    （`"` `\\` `/` `b` `f` `n` `r` `t` `u`）的，就把那个反斜杠双写。
    合法转义原样保留。纯字节层修复，不猜语义。

    ## 诚实边界

    如果工具输出的字符串里本来就有一个「合法转义字符但语义是字面路径」的
    序列（例如路径里真有 `\t` 两个字符），本函数无法区分「作者想写字面
    反斜杠 + t」与「作者想写制表符」—— **JSON 本身就无法区分**，任何修复都
    只能二选一。那种情况下路径字符串会带一个制表符，但 **JSON 仍然可解析、
    结论仍然正确**：本驱动只要 `error` 是否存在 / `applicable` 的值，不需要
    路径逐字符正确。
    """
    out = []
    i, n = 0, len(text)
    legal = '"\\/bfnrtu'
    while i < n:
        c = text[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        nxt = text[i + 1] if i + 1 < n else ""
        if nxt and nxt in legal:
            # 合法转义：**成对消费**。`\\` 是两个字符组成的完整转义，
            # 不是「一个反斜杠 + 一个待判定的反斜杠」—— 逐字符判断会把
            # 第二个反斜杠再当成裸反斜杠双写，把合法 JSON 改坏
            # （2026-12-08 gate G20d 抓到：`back\\slash` → `back\\\\\slash`）。
            out.append(c)
            out.append(nxt)
            i += 2
            continue
        out.append("\\\\")
        i += 1
    return "".join(out)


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
    # 严格解析失败 → 用「非法反斜杠双写」再试一次。
    # 见 `_repair_json_escapes` 的 docstring：工具会把用户路径原样写进
    # 错误信息，Windows 反斜杠是非法 JSON 转义，读坏了就会被误记成
    # 「工具没有产出可解析的 JSON」。修复后仍失败才走下面的宽松扫描。
    repaired = _repair_json_escapes(s)
    if repaired != s:
        try:
            return json.loads(repaired)
        except ValueError:
            pass
        s = repaired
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
        return _not_found({"mode": "version", "error": "找不到 %s" % name, "candidates": TOOLS.get(name)})
    flag = {"yara": "--version", "goresym": "-about"}.get(name, "--version")
    run = run_backend([exe, flag], timeout=60)
    # `note_run` 是 `timing.timed_out` 的**唯一来源**（`ops/recli.py:597`）。
    # 少了它，一次真超时在信封上 `timing.timed_out` 仍是 False，
    # 消费方看到的是「工具跑完了、只是没输出」。
    ev.note_run(run, label="version")

    raw = ((run.stdout or "") + "\n" + (run.stderr or "")).strip()
    m = re.search(r"(\d+\.\d+(?:\.\d+)*)", raw)
    ver = m.group(1) if m else ""
    if ver:
        _VER_CACHE[name] = ver
    # ## 判据不能把「工具有输出」当成「能报出版本」
    #
    # 旧代码：`ev.assert_nonempty(ver or raw, "%s 能报出版本" % name)`
    #
    # `ver or raw` 的意思是「抽不到版本号时，只要有任何输出就算通过」——
    # 而 claim 说的是「能报出版本」。2026-12-08 实测（stub 往 stderr 打两行
    # ERROR 后 exit 1）：
    #     version=''  raw="ERROR: failed to load library 'libcapstone.dll'..."
    #     payload.exit_code=1   verdict=pass   claim=pass
    # 「工具坏了、没有版本号」被记成「capa 能报出版本」，错误方向固定：永远读成正常。
    #
    # 判据改成三段，主语统一到「版本号」：
    #   有版本号            -> pass
    #   没版本号但进程正常  -> unknown（工具跑了，没按 --version 的约定报版本）
    #   没版本号且进程失败  -> fail（工具自己坏了）
    # 注释里点明「没有版本号」这件事仍留在 payload.raw 里，供人看原文。
    if ver:
        ev.record("%s 能报出版本" % name, ver, "非空版本号", verdict="pass")
    elif run.timed_out:
        ev.assert_unknown("%s 能报出版本" % name,
                          "version 调用超时（%ss），未给出结论" % args.timeout)
    else:
        ev.record("%s 能报出版本" % name, ver, "非空版本号",
                  verdict="fail" if run.exit_code != 0 else "unknown")
    return {"mode": "version", "tool": name, "version": ver, "entry": exe,
            "exit_code": run.exit_code, "raw": raw[:300],
            # 没有版本号时把「为什么」结构化写出来 —— 只留 raw 会让
            # 消费方以为「这个字段没实现」。
            "version_source": "stdout+stderr regex" if ver else None}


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
    # ## capa 的 stderr 是**按终端宽度折行**的富文本，整串字面永远不出现
    #
    # 2026-12-08 gate G13 实测（`--rules tmp/NO_SUCH_RULES_DIR`，capa 10.0.0）：
    # capa 的真实 stderr 是
    #   "ERROR    capa: rule path tmp\\NO_SUCH_RULES_DIR does not exist or    main.py:681\r\n"
    #   "         cannot be accessed                                            \r\n"
    #   "ERROR    capa: Make sure your file directory contains properly      main.py:682\r\n"
    #   "         formatted capa rules. ..."
    # —— 列宽填充把 `properly formatted capa rules` 拆成
    # `properly      main.py:682\r\n         formatted capa rules`。
    # 于是旧代码这条 `if "properly formatted capa rules" in low` **恒不命中**，
    # 目录不存在的根因被判成 `failure_kind="unparsable"` → `verdict=fail` →
    # exit=1：把「我规则目录配错了」报成「这个样本分析失败」。
    # 判据必须按**单行子串**匹配，不能要求跨行整句。
    if ("rule path" in low and ("does not exist" in low
                                or "cannot be accessed" in low)):
        return ("capa 规则目录不存在或无法访问（capa 报 'rule path ... does not "
                "exist or cannot be accessed'）。--rules 指向的必须是已存在的 "
                "capa 规则库目录。")
    if ("formatted capa rules" in low
            or ("properly" in low and "format" in low and "rule" in low)):
        # 折行后的 `properly` / `formatted capa rules` 分处两行，但两段都在
        # 同一份 stderr 里；判「formatted capa rules 整段」或
        # 「properly + format + rule 三者同时出现」都已足以定位到规则格式。
        # 不能只判 `format`+`rule`：`ERROR    capa:` 前缀让 `capa` 恒真，
        # 那样会抢在下面「不支持的文件格式」之前吃掉它的根因。
        return ("capa 规则集格式不合法或目录里没有标准 capa 规则库"
                "（capa 提示需 properly formatted capa rules）。")
    if "invalid rule set" in low or "no rules selected" in low:
        return ("capa 规则目录里没有可用的 capa 规则集"
                "（capa 报 'invalid rule set: no rules selected'）。"
                "注意 --rules 指向的必须是 capa 规则库（含 *.yml 规则与 "
                "capa 的命名空间目录），不能是 yara 规则目录。")
    if "properly formatted capa rules" in low:
        return ("capa 规则集格式不合法，需换成标准 capa 规则库"
                "（capa-rules 仓库）。")
    if ("does not appear to be a supported" in low
            or "not a supported file format" in low):
        # 同上折行问题：真实 stderr 是
        #   "ERROR    capa:  Input file does not appear to be a supported     helpers.py:272\r\n"
        #   "         file."
        # —— `not a supported file format` 整串同样不存在。
        return "capa 不支持该文件格式（仅 PE/ELF/.NET 等可执行映像）。"
    if "unsupported" in low and "format" in low:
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
        return _not_found({"mode": "capa", "error": "找不到 capa.EXE"})
    argv = [exe, "-j"]
    rules = args.rules or _first_dir(CAPA_RULES)
    if rules:
        argv += ["-r", rules]
    if args.tag:
        argv += ["-t", args.tag]
    argv.append(args.binary)
    run, attempts, all_runs = run_with_retry(argv, timeout=args.timeout,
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
        # ## 「规则加载」与「命中数」是两个量，旧代码把后者当前者
        #
        # 2026-12-07 实测（`tmp/probe_capa_cap.py`）：capa `-j` 的 `rules` 字典里
        # **只装命中的规则**，没命中的规则根本不出现。所以 `len(rules)` 是
        # **命中规则数**，不是加载规则数。旧代码把它记成
        # `record("capa 给出了规则库版本(rules loaded)", rule_count, ">=1")`
        # —— 于是一个真实 0 命中的合法 PE（`tmp/corrupt_tail.exe` +
        # `-t discovery`，rc=0、stderr 只有 CRLF）会落 verdict=unknown、
        # 整条 envelope 掉 partial，看起来像「capa 规则库没加载」。
        # 而同一份 JSON 的 `meta.analysis.rules` 明明是
        # `["C:/.../Temp/_MEI124642/rules"]` —— 规则加载得好好的。
        #
        # 判据换成 `meta.analysis.rules`（capa 自己报的规则目录），
        # 命中数只当 note（0 是合法结论）。
        rules_loaded = [r for r in
                        ((meta.get("analysis") or {}).get("rules") or []) if r]
        payload["rules_loaded"] = rules_loaded
        # ## 缺陷 15（2026-12-08 gate G29 实测）：rules_loaded 可能指向一个
        # ## 进程退出即消失的路径
        #
        # 这不是「规则没加载」—— 那部分判据是对的，capa 确实加载了。缺的是
        # **可复核性**：`%TEMP%\_MEI<pid>\rules` 是 PyInstaller 的进程级解包
        # 目录，capa 一退出 `os.path.isdir()` 就是 False（G29b 实测）。而驱动
        # 把它当 `verdict="pass"` 的证据留在信封里，事后任何人拿到这份 envelope
        # 都无法验证规则到底加载了没有。
        #
        # 一个不可复核的「已加载」和「没加载」在取证上等价，所以必须**显式
        # 承认**它是 ephemeral，而不是默默留一个死路径当证据。
        # 判据只认 `_MEI` 这个 PyInstaller 解包目录标记 —— 用户显式 `-r` 给的
        # 稳定路径不受影响，不会把正常情况也标成 ephemeral。
        _EPHEMERAL_MARKS = ("_MEI",)
        payload["rules_ephemeral"] = any(
            any(mk in str(r) for mk in _EPHEMERAL_MARKS) for r in rules_loaded)
        if payload["rules_ephemeral"]:
            ev.assert_note(
                "capa 的规则目录是 PyInstaller 进程级临时解包目录，"
                "进程退出后不可复核", rules_loaded)
        ev.record("capa 加载了规则集（meta.analysis.rules 非空）",
                  rules_loaded or "empty",
                  "non-empty", mode="notequal",
                  verdict="pass" if rules_loaded else "unknown")
        ev.assert_note("capa 命中的规则数(0 是合法结论)", payload["rule_count"])
        # ## capa 自己声明「结果不完整」时必须抬到 payload 上
        #
        # 2026-12-07 在 DiskGenius.exe（真 VMProtect）上实测：capa 10.0.0 会命中
        # 内部规则 `(internal) packer file limitation`，并在 stderr 打 6 行
        # "This sample appears to be packed. / capa cannot handle obfuscation well
        # using static analysis. This means the results may be misleading or
        # incomplete." —— 也就是说 **capa 自己说这份结果被截断了**。
        # 而 `-vv` 并不会解锁（实测 A1 vs A2 都是 6 条，集合完全相同）。
        #
        # 旧驱动不看这两处信号，于是 payload 是 `verdict=pass` + 6 条能力，
        # 下游读起来像「capa 完整分析完了，这个壳只有 6 个能力」。同一份输出里
        # 还有 `packed with Themida` —— 而样本是 VMProtect，这条是误判。
        # 「被截断的结果」与「完整的结果」必须能分开，否则能力数就是假的。
        packed_internal = any("packer file limitation" in c for c in uniq)
        packed_warn = "appears to be packed" in (run.stderr or "")
        payload["result_truncated"] = bool(packed_internal or packed_warn)
        if payload["result_truncated"]:
            payload["truncation_basis"] = (
                "capa 内部规则 '(internal) packer file limitation' 命中"
                if packed_internal else
                "capa stderr 报 'This sample appears to be packed'")
            ev.assert_unknown(
                "capa 的能力集是完整的（未因加壳被截断）",
                "capa 自己声明结果可能 misleading/incomplete：%s"
                % payload["truncation_basis"])
    else:
        tail = (run.stderr or "")[-800:]
        # ## 根因判据读**完整** stderr，尾部截断只用于展示
        #
        # 2026-12-08 gate G13 实测（`--rules tmp/NO_SUCH_RULES_DIR`）：
        # capa 的 stderr 是 **891 字节**，而 `rule path ... does not exist or
        # cannot be accessed` 正好落在**前 91 字节**里 —— 被 `[-800:]` 整个截掉。
        # 于是 `capa_failure_reason(rc, tail)` 只能看到后半段的
        # 「contains properly ... formatted capa rules」，根因被判成
        # `unparsable` → `verdict=fail` → exit=1：把「我规则目录配错了」
        # 报成「这个样本分析失败」。
        #
        # 尾部截断是**展示**需要（payload 里不该塞整份 stderr），不能拿它当
        # 判据的输入量。两个量分开：`full` 判根因，`tail` 进 payload。
        full = run.stderr or ""
        # capa 在语法/格式不支持时会写 traceback 到 stderr、stdout 空。
        if run.exit_code in _CRASH_CODES:
            payload["crashed"] = True
            ev.assert_unknown("capa 能分析该样本",
                              "%d 次尝试全部崩溃 rc=0x%08X"
                              % (len(attempts), run.exit_code & 0xFFFFFFFF))
            payload["error"] = ("capa 的 vivisect 后端崩溃（0x%08X），%d 次重试后仍失败"
                                % (run.exit_code & 0xFFFFFFFF, len(attempts)))
        elif run.timed_out:
            # 超时必须**自带结论**。旧代码只记 unknown 不设 error，随后被
            # `payload["error"] = ... or "没有产出可解析的 JSON"` 覆盖成
            # 「capa 跑了但输出不是 JSON」——可它根本没跑完。
            # 2026-12-06 在 166.9 MB 的 Client-Win64-Shipping.exe 上实测到：
            # verdict=partial、error=「没有产出可解析的 JSON」，而真相是 180 s
            # 超时被整树回收。两个完全不同的事实撞进同一个字段。
            payload["error"] = ("capa 超时（%ss）—— 未跑完，不是「没有能力」也不是"
                                "「输出不可解析」" % args.timeout)
            payload["failure_kind"] = "timeout"
            payload["timed_out"] = True
            if run.killed_pids:
                payload["killed_pids"] = run.killed_pids
            ev.assert_unknown("capa 跑完", "超时 %ss" % args.timeout)
        else:
            # ## 「已知前提缺失」不能落成「样本分析失败」
            #
            # 2026-12-08 gate G1b 实测：`--rules` 指向只有 `.yar` 的目录时，
            # capa 报 `invalid rule set: no rules selected` + exit 12。驱动正确
            # 识别了根因（capa_failure_reason 命中、failure_kind=rule_set、也
            # 写了 assert_unknown），但信封仍是 **verdict=fail / exit=1** ——
            # 因为下面这条「输出不是合法 JSON」先落了一条 fail，而
            # `Evidence.verdict()` 里 `if "fail" in vs: return "fail"` 优先于
            # unknown，那条更精确的 assert_unknown 永远没机会翻盘。
            #
            # 修在消费侧，不动 Evidence.verdict() 的全局优先级（那会影响所有
            # 动词）：规则集坏 / 工具缺 属于**我方前提**没建立，关于样本我们
            # 一无所知，只能报 unknown；其余形态（样本格式不支持、输出真坏）
            # 才是关于样本的结论，保留 fail。
            # 判据输入量是**完整** stderr（见上面 `full` 的注释）：根因常在首行，
            # 而 `tail` 只有最后 800 字节。展示仍用 tail。
            reason = capa_failure_reason(run.exit_code, full)
            # 「规则」出现在 reason 里 = 指向的是我方规则集的两条已知根因
            # （no rules selected / 规则文件找不到）。这两条的主语都是我方的
            # 前提，不是样本。
            kind = "rule_set" if (reason and "规则" in reason) else (
                "other" if reason else "unparsable")
            payload["failure_kind"] = kind
            if kind == "rule_set":
                # 不落 fail：这条断言的主语是「我方的规则集」，不是样本。
                ev.assert_unknown("capa 规则集可用", reason[:180])
                payload["error"] = reason
            else:
                ev.record("capa 输出是合法 JSON 文档",
                          tail[:200] or "empty stdout",
                          "parsable JSON", verdict="fail")
                payload["error"] = reason or (
                    "capa 没有产出可解析的 JSON（rc=%d，"
                    "stderr 未匹配到已知形态）" % run.exit_code)
        # 兜底不能覆盖已经确定的结论（超时/崩溃/规则集都自带 error）
        payload["error"] = payload.get("error") or "capa 没有产出可解析的 JSON"
        payload["stderr_tail"] = tail[:800]
    # 一次性把本次 run 的事实抬进信封：exit / duration / timed_out / 回收的 pid。
    # 没有这一行，信封里看不到「跑了 180 s」与「立刻退出」的区别。
    ev.note_run(run, label="capa", runs=all_runs)
    return payload


def yara_pick_rules(rules_dir):
    """把 Yara-Rules 整库换成**能编译的**子目录集合。

    ## 为什么默认不能是整库

    `Yara-Rules/rules` 的顶层 `index.yar` 与 `*_index.yar` 里有 1440 个
    `include "./webshells/..."` 之类的相对引用，而克隆下来的仓库不带这些文件
    —— 于是**任何**传整库的调用都是 `rule_errors=1 / missing_includes=1440`，
    编译直接失败。表现是 `verdict=partial` + `hit_count=0`。

    2026-12-06 在四个强防护样本上撞出来：4/4 全是 `partial / 命中=0`。
    这个「一致的 0」看起来像「样本太干净/防守成功」，实际是**我方规则集编不过**。
    同一个 ACE-Base64.dll 改成 `--rules .../crypto` 立刻 26 条命中。

    ## 做法

    优先用调用方给的目录（不猜）；没给就用仓库里已知可编译的子目录，
    逐个试到第一个 `rule_errors==0` 的为止，并把选中的目录写进 payload，
    让消费方知道「这次的命中来自哪一套规则」。
    整库仍然可以作为显式选择（`--rules <root>`），只是不再当默认。
    """
    if rules_dir:
        return [rules_dir], None
    root = rf"{T}\yara-rules"
    if not os.path.isdir(root):
        return [], "找不到 yara 规则库（%s）" % root
    # 已知自带完整 include 依赖的子目录。顺序按信噪比排：
    # capabilities/malware 针对行为，crypto 针对加密常量，antidebug 针对反调试。
    preferred = ["capabilities", "malware", "crypto", "antidebug_antivm", "cve_rules"]
    return [os.path.join(root, d) for d in preferred
            if os.path.isdir(os.path.join(root, d))], None


def cmd_floss(name, args, ev):
    exe = find_tool("floss")
    if not exe:
        return _not_found({"mode": "floss", "error": "找不到 floss.EXE"})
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
    run, attempts, all_runs = run_with_retry(argv, timeout=args.timeout,
                                             retries=getattr(args, "retries", 3))
    # ## 崩溃码必须与 run_with_retry 用**同一个集合**
    #
    # `run_with_retry` 按 `_CRASH_CODES`（访问越界 / 栈溢出 / 栈耗尽）重试，
    # 但旧代码这里只写死 `(0xC0000005,)`。于是当 floss 以 0xC0000409 或
    # 0xC00000FD 退出时：retry 循环认为「是崩溃，该重试」→ 重试 3 次仍崩 →
    # 本处 CRASH=False → 继续走 `data = json_blob(...)` → data 为 None →
    # payload 里变成 `error="floss 没有产出可解析的 JSON"` + `verdict=fail`
    # （或 timed_out 时 unknown）。
    # 于是「后端崩溃」被报成「输出格式不对」——两件事的修法完全不同，
    # 而且这正好是「失败形态看起来正常」：一个 crash 变成了一条格式错误。
    #
    # 判据统一到 _CRASH_CODES：崩溃就是崩溃，重试耗尽后如实报崩溃。
    CRASH = (run.exit_code & 0xFFFFFFFF) in _CRASH_CODES
    # 一次 floss 可以跑 143 s（ACE-Base64.dll 实测），超时与「样本没字符串」
    # 在 payload 里长得一样。note_run 把它们分开。
    ev.note_run(run, label="floss", runs=all_runs)

    payload = {"mode": "floss", "binary": args.binary, "exit_code": run.exit_code,
               "argv": argv[1:]}
    # 同 die：被杀进程的 stdout 是前缀，不是结论。
    if not CRASH and _mark_not_run(ev, payload, run, "floss", args.timeout):
        return payload
    data = json_blob(run.stdout)
    if len(attempts) > 1:
        payload["attempts"] = attempts

    # ## 「重试过」这件事必须在**两条路径**上都留下可核对的痕迹
    #
    # 旧代码只记一句 note「前 N 次 0xC0000005」。但 5 次实测表明：DiskGenius
    # 上的 floss 是全 5/5 rc=0，notepad 也是 5/5 rc=0 —— 崩溃是**偶发**，
    # 一旦重试成功，payload 里除了那句 note 就再没有任何「这次跑的是第 2 次
    # 尝试」的证据，`retries_used` 根本不存在。消费方无法回答
    # 「这条结论是第一次就干净跑出来的，还是靠重试捡回来的」。
    #
    # 赋值放在 `if CRASH` **之前**，两条路径共用一份（2026-12-08 gate G4b
    # 抓到过反例：这份赋值原在 `if CRASH: return` 之后，于是「重试耗尽」——
    # 最需要它的那条路径 —— 反而拿不到这两个字段，只有裸 attempts）。
    # 不要再把赋值复制进 CRASH 分支：两份赋值就是下一个不同步点。
    if len(attempts) > 1:
        payload["retries_used"] = len(attempts) - 1
        payload["attempt_exit_codes"] = ["0x%08X" % (c & 0xFFFFFFFF)
                                         for c in attempts]

    if CRASH:
        ev.assert_unknown("floss 能分析该样本",
                          "%d 次尝试全部崩溃 rc=0x%08X（vivisect 访存越界竞态）"
                          % (len(attempts), run.exit_code & 0xFFFFFFFF))
        payload.update({
            "crashed": True,
            "crash_code": "0x%08X" % (run.exit_code & 0xFFFFFFFF),
            "error": ("floss 的 vivisect 后端在 %d 次重试后仍崩溃（rc=0x%08X）"
                      % (len(attempts), run.exit_code & 0xFFFFFFFF)),
            "remedy": "--only static 可绕过（只做静态提取，不跑 vivisect）",
        })
        if payload.get("retries_used"):
            ev.assert_note("floss 重试耗尽仍崩溃",
                           "%d 次尝试全崩（%s），retries_used=%d"
                           % (len(attempts), payload["attempt_exit_codes"],
                              payload["retries_used"]))
        return payload

    if payload.get("retries_used"):
        ev.assert_note("floss 崩溃后重试成功",
                       "前 %d 次崩溃（%s），第 %d 次成功"
                       % (len(attempts) - 1, payload["attempt_exit_codes"][:-1],
                          len(attempts)))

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

        # ## 语言级能力缺口：floss 自己在 stderr 里声明「这一类能力还没实现」
        #
        # 2026-12-08 实测（lead 在 dotnet-Hello / dotnet-Confuser 上先发现，我复核）：
        # .NET 样本上 floss 逐字打三条，但**成功路径从来不读 stderr**，于是信封里
        # 一个字都没有：
        #
        #   WARNING: floss: .NET language-specific string extraction is not supported yet
        #   WARNING: floss: FLOSS does NOT attempt to deobfuscate any strings from .NET binaries
        #   INFO:    floss: disabled string deobfuscation
        #
        # 实测 clr_metadata_zeroed.exe：language=dotnet、
        # `language_strings=0`、`language_strings_missed=0`、verdict=pass。
        # 而 `language_strings_missed=0` 会让下游更确信「提取器跑过了、确认没有」——
        # 实际是**提取器不存在**。「未实现」与「实现了但没找到」在证据上完全同形。
        #
        # 这与 VMP 那两簇（`discovered=2`）是同一族：**0 是没分析，不是不存在**。
        # 已经修了 VMP 那一支（`_FLOSS_MIN_FUNCS`），.NET 这一支在这里补。
        #
        # 判据是 **floss 自己的声明**，不是我对 .NET 的判断：
        #   —— 所以它是 `assert_not_applicable`（前提已建立：工具明说没实现），
        #      不是 `assert_unknown`（前提没建立）。
        #   —— `ops/recli.py:838-839` 的 `only_notes()` 只认 `mode=="note"`，
        #      not-applicable 型**计入**证据强度，所以单这一条也能撑起 pass；
        #      而 `assert_note` 恒 pass 且不算证据，会让它和「跑过了但没内容」
        #      混在一起（`recli.py:821-824` 记的就是这个历史缺陷形态）。
        gap_lines = [ln.strip() for ln in (run.stderr or "").splitlines()
                     if re.search(r"\.NET\b.*not supported"
                                  r"|does NOT attempt to deobfuscate"
                                  r"|disabled string deobfuscation", ln)]
        if gap_lines:
            payload["capability_gaps"] = gap_lines
            ev.assert_not_applicable("floss 能对该样本做语言级去混淆",
                                     gap_lines[0])
            # language_strings_missed 在能力缺失时是 0，而 0 会被读成「确认没有」。
            # 必须显式说清它这个 0 的含义。
            if counts.get("language_strings") == 0:
                ev.assert_note("language_strings 的 0 不是「确认没有」",
                               "语言级提取器对该样本类型**未实现**，"
                               "language_strings_missed=0 不代表「查过且没有」")
        # ## 三个模拟分支的 0 有两种病因，floss 的 `functions.discovered` 是唯一的分离判据
        #
        # 2026-12-08 在 `corpus/hard-manifest.json` 上标定（`tmp/_calib_floss.py`）：
        #
        #   样本              discovered  static  stack  decode  tight
        #   notepad.exe              457    1099      1       0      0
        #   putty.exe               2854    8013      1       0      4
        #   7z2408-x64.exe           132    2921      0       8      1
        #   hrkill(VMP)                2    6888      0       0      0
        #   DiskGenius(VMProtect)      2   26759      0       0      0
        #
        # `stack_strings` / `decoded_strings` / `tight_strings` 三个分支**都建在
        # vivisect 的函数发现之上**；只有 `static_strings` 是纯字节扫描、不需要函数表。
        # 两个 VMP 样本上 floss 只 "发现" 2 个函数（stderr 自己打 `0/2 [00:00<?, ?
        # functions/s]`、`decoding_function_scores` 只有 2 条），而该样本的可执行节
        # 合计 9495552 字节（无名节 rsize=2535936 + .boot 6959616 + .vmp 0，
        # 节名被 VMP 抹成 8 个空格）—— 2 个函数 = 4.75 MB/函数。
        # 真实函数发现不会产出这种密度（x86-64 一个函数几十到几百字节）。
        # 这个数是**读 PE 节表实测**的（gate G14c 现算），不是估的：
        # 我第一版把 ACE-BASE.sys 的 3348/3545 当成这里的函数数、第二版又编了
        # 一组节大小，两次都是「凭记忆写数字」，两次都被 gate 打红。
        #
        # 旧代码此时只看到 `total=26759`（全是 static）+ 三个模拟分支 0，且
        # `enable_*` 全 true，于是两个分支都不进：**verdict=pass**。下游读到的形状是
        # 「floss 完整跑完了，这个壳里没有栈串、没有解码串、没有紧致串」，
        # 而事实是「那三个分支根本没跑起来」。这正是「阴性结论的价值上限 =
        # 判据阳性验证强度」那条纪律：0 是**没分析**，不是**不存在**。
        #
        # 判据用 `discovered` 而不是比率：比率会给 7z（132/2921）这种真的跑了但没提
        # 到栈串的样本判 unknown。标定分布里 ≥132 全都真有产出，≤2 全都全 0，
        # 中间没有样本 —— 阈值取 10 落在两簇之间的空档，不是拍脑袋的百分比。
        # 超过阈值仍全 0 → 就是「这个样本没有这类串」，那是合法结论，保持不动。
        #
        # ⚠ 这里**不能**说「别的引擎在同一样本上有几千个函数」。实测 DiskGenius
        # 上 cli-ghidra 也只报 total=2（by_section={".boot":2,"SECTION.0":0,".vmp":0}），
        # 只有 cli-bn 报 314 —— 加壳样本上各家函数发现都塌，ghidra 和 floss 在这点上
        # 是一致的。能站住脚的只是「2 个函数不足以支撑关于整个二进制的阴性结论」：
        # 该样本 .text 的 rsize 是 2535936 字节，2 个函数等于 1.2 MB/函数，
        # 任何真实函数发现都不会产出这种比值。
        _FLOSS_MIN_FUNCS = 10
        n_funcs = (analysis.get("functions") or {}).get("discovered")
        sim_total = sum(counts.get(k) or 0 for k in
                        ("stack_strings", "decoded_strings", "tight_strings"))
        if total and sim_total == 0:
            if not analysis.get("enable_stack_strings") and not analysis.get("enable_decoded_strings"):
                # ## 「未启用」有两个病因，旧代码一律归给 `--only`
                #
                # 2026-12-08 阳性对照（`tmp/probe_floss_attribution.py` 形态）：
                #
                #   sample              有 --only  enable_stack  enable_decoded  旧 note
                #   .NET(BSJB)            无          False         False        --only 收了范围  ← 错
                #   .NET + --only static  有          False         False        --only 收了范围  ← 对
                #   putty(native)         无          True          True         (不进分支)      ← 对
                #
                # 第一行 argv 里根本没有 `--only`，但 note 说「--only 收了范围」。
                # 真相：**floss 对 .NET 样本自己关掉这三个分支**（走 `language_strings`
                # 路径），与调用方传没传 `--only` 无关。下游读到那句会去查自己的
                # 命令行，而原因在样本的 `language` 上。
                #
                # 错误方向是固定的：它永远指向「你限制了范围」，永不指向
                # 「这个样本类型不适用」—— 与 floss 三分支那条缺陷同一个形态
                # （「空」被表达成「不存在」），只是这一处表达的是「谁的错」。
                #
                # 判据输入量：`args.only`（调用方真的传了吗）+ `meta.language`
                # （floss 自己判的样本语言）。**注意 language 在 `metadata` 里，
                # 不在 `analysis` 里** —— 我第一版读了 `analysis.get("language")`，
                # 输出 `language=?`，又是一次「读到的是我以为的结构」。
                # 这里复用上面已经解出的 payload 字段，别再猜路径。
                _floss_lang = payload.get("language")
                if args.only:
                    _why = ("调用方用 --only=%s 收了范围，栈/解码分支未跑"
                            % args.only)
                else:
                    _why = ("未传 --only；是 floss 对 language=%s 这类样本自己关掉了"
                            "栈/解码分支（.NET 走 language_strings 路径），"
                            "与调用方参数无关" % (_floss_lang or "?"))
                ev.assert_note("栈/解码串分支未启用", _why)
            elif n_funcs is not None and n_funcs < _FLOSS_MIN_FUNCS:
                # 前提没建立 → unknown，不是 fail：floss 本身没崩、静态串也正常，
                # 「这个样本有没有栈串/解码串」我们**还没有答案**。
                ev.assert_unknown(
                    "floss 的栈/解码/紧致串分支真的跑过",
                    "只发现 %s 个函数（<%d），三个模拟分支全 0 —— 0 是「没分析」"
                    "不是「不存在」。加壳样本上函数发现会整片塌掉（同一样本 "
                    "cli-bn 报 314 个、也谈不上完整），2 个函数不足以支撑关于整个"
                    "二进制的阴性结论。静态串 %s 条不受影响（纯字节扫描）。"
                    % (n_funcs, _FLOSS_MIN_FUNCS, counts.get("static_strings")))
    else:
        tail = (run.stderr or "")[-800:]
        payload["stderr_tail"] = tail
        # 旧代码无条件写 `payload["error"] = "floss 没有产出可解析的 JSON"`，
        # 于真超时（gate G9b：wall=1.11 s）的信封上 verdict=partial 而 error
        # 说「输出不可解析」—— 消费方会去查格式，而真相是进程被杀。
        ev.record("floss 输出是合法 JSON", tail[:200] or "empty stdout",
                  "parsable JSON", verdict="fail")
        payload["error"] = "floss 没有产出可解析的 JSON"
    return payload


def die_parse_detects(data):
    """从 diec 默认模式（`-j`）的 JSON 里抽 detects + 保护信息。

    ## 为什么不能直接读 `detects[].type`

    2026-12-06 拿 7 个真实样本实测 diec（v3.10，`C:\\Users\\20484\\tools\\die\\diec.exe`），
    `detects[]` 的**顶层键恒为**
    `filetype / offset / parentfilepart / size / values` ——
    **没有 `type`，也没有 `name`**。壳/编译器/链接器全塞在 `values[]` 里：

        {"filetype": "PE32", ..., "values": [
            {"type": "Linker",  "name": "Microsoft Linker",    "version": "14.00.24215"},
            {"type": "Packer",  "name": "UPX",                 "version": "3.91"},
            ...]}

    旧代码读 `d.get("type")` 和 `d.get("name")`，两者恒为 None ——
    于是 `packer` 永远是 `[]`，`UPX 3.91` 的真加壳样本报「无壳」。
    失败形态是「成功但列表为空」，与「样本真的没加壳」无法区分。

    实测到的 `type` 取值全集（7 个样本）：`Archive / Compiler / Linker / Packer /
    Sign tool / Tool`。按 DIE 的语义再加 `Protector / Crypter / Obfuscator /
    Installer`（这四类在 DIE 的签名库里存在，只是本机样本没覆盖到）。
    """
    protection_types = ("packer", "protector", "crypter", "obfuscator",
                        "installer")
    detects, protections = [], []
    for d in (data.get("detects") or []):
        # die 把数值全字符串化（"offset": "0"），要转回来
        try:
            off = int(str(d.get("offset", "0")))
        except (TypeError, ValueError):
            off = None
        vals = []
        for v in (d.get("values") or []):
            if not isinstance(v, dict):
                continue
            vtype = (v.get("type") or "")
            vals.append({"type": vtype, "name": v.get("name"),
                         "version": v.get("version"), "info": v.get("info"),
                         "string": v.get("string")})
            if vtype.strip().lower() in protection_types:
                protections.append({"type": vtype, "name": v.get("name"),
                                    "version": v.get("version")})
        detects.append({
            "filetype": d.get("filetype"),
            "offset": off,
            "size": d.get("size"),
            "part": d.get("parentfilepart"),
            "values": vals,
        })
    return detects, protections


def die_parse_entropy(data):
    """解析 `-j -e` 的输出。

    **`-e` 会把整个输出契约换掉**，不是"在 detects 上加字段"：

        默认:  {"detects": [{"filetype": "PE32", ..., "values": [...]}]}
        -e:    {"records": [{"entropy": 7.93, "name": "Section(1)['UPX1']",
                             "offset": 1024, "size": 2215936,
                             "status": "packed"}],
                "status": "packed", "total": 7.92}

    实测 `-d -e` 同样只给 records —— 想同时要分类与熵必须跑两次。
    旧代码在 `-e` 下仍读 `data["detects"]` → 空列表 → `assert_count(0, 1)` 判 fail，
    报「diec 至少认出一个类型」失败，而 diec 其实**跑得完全正常**（rc=0）。
    """
    records = []
    for r in (data.get("records") or []):
        if not isinstance(r, dict):
            continue
        try:
            off = int(str(r.get("offset", "0")))
        except (TypeError, ValueError):
            off = None
        try:
            ent = float(r.get("entropy"))
        except (TypeError, ValueError):
            ent = None
        records.append({"name": r.get("name"), "offset": off,
                        "size": r.get("size"), "entropy": ent,
                        "status": r.get("status")})
    total = data.get("total")
    try:
        total = float(total)
    except (TypeError, ValueError):
        total = None
    return records, data.get("status"), total


def cmd_die(name, args, ev):
    exe = find_tool("die")
    if not exe:
        return _not_found({"mode": "die", "error": "找不到 diec.exe"})
    base = [exe, "-j"]
    if args.deep:
        base.append("-d")
    run = run_backend(base + [args.binary], timeout=args.timeout)
    ev.note_run(run, label="die")
    payload = {"mode": "die", "binary": args.binary, "exit_code": run.exit_code,
               "argv": (base + [args.binary])[1:]}
    # ## 守卫必须在**解析之前**，不是解析失败之后
    #
    # 直觉写法是「解析不出 JSON 时再问是不是超时」。但被杀的进程留下的 stdout
    # 是**前缀**，而前缀完全可能本身就是一份合法 JSON —— 2026-12-08 实测：
    # `--timeout 0` 下 GoReSym 在被杀之前已经写出了完整的
    # `{"error":"Failed to parse file: no valid pclntab found"}`，于是
    # 「解析成功」→ 走 not_applicable 分支 → 超时这个事实被彻底吞掉，
    # 信封上 `verdict=pass`。那份 JSON 是真的，但它不是**结论**，因为我们
    # 没等它跑完。
    #
    # 判据：进程没跑完 ⇒ 它的输出不能被当成结论，无论能否解析。
    if _mark_not_run(ev, payload, run, "diec", args.timeout,
                     claim="diec 跑完并给出结论"):
        return payload
    data = json_blob(run.stdout)

    if not isinstance(data, dict):
        tail = (run.stderr or "")[-800:]
        # 旧代码无条件落 `verdict=fail`（gate G9b：wall=1.13 s 时 diec 一个字
        # 都没写，这条断言却变成「关于样本的负面结论」）。
        ev.record("diec 输出是合法 JSON", tail[:200] or "empty stdout",
                  "parsable JSON", verdict="fail")
        payload["error"] = "diec 没有产出可解析的 JSON"
        payload["stderr_tail"] = tail
        return payload

    ev.record("diec 输出是合法 JSON", "parsed", "parsable JSON", verdict="pass")

    # 分类（filetype + 壳/编译器/签名）永远走不带 -e 的那次调用。
    detects, protections = die_parse_detects(data)
    payload["detects"] = detects[:args.limit or 100]
    payload["filetype"] = detects[0]["filetype"] if detects else None
    payload["protection"] = protections
    # 兼容旧字段名，但**内容来自 values[]**，不再是恒空的 detects[].name
    payload["packer"] = [p["name"] for p in protections if p.get("name")]
    ev.assert_count(len(detects), 1, "diec 至少认出一个类型")

    if args.entropy:
        # 第二次调用：契约不同（records/status/total）。合进同一个 payload，
        # 这样调用方拿到的永远是超集，不必知道 -e 换过契约。
        erun = run_backend([exe, "-j", "-e"] + (["-d"] if args.deep else [])
                           + [args.binary], timeout=args.timeout)
        # 同一个动词的**第二次** run_backend 也要记：`-e` 单独超时时，
        # 主调用的 note_run 已经记过 timed_out=False，这条不记就成了漏网。
        ev.note_run(erun, label="die-entropy")
        edata = json_blob(erun.stdout)
        payload["entropy_exit_code"] = erun.exit_code
        if isinstance(edata, dict) and ("records" in edata or "total" in edata):
            records, estatus, etotal = die_parse_entropy(edata)
            payload["entropy"] = {"records": records[:args.limit or 100],
                                  "status": estatus, "total": etotal}
            ev.assert_count(len(records), 1, "diec -e 至少给出一条熵记录")
            # 高熵段是加壳/加密的**独立证据源**：与 values[] 里的 Packer 互相印证。
            # 阈值 7.0 是 DIE 自己判 "packed" 用的量级（实测 UPX1 = 7.93、
            # .rsrc = 5.90 判 not packed），这里只做"存在高熵段"的记录，不下结论。
            hot = [r for r in records
                   if (r.get("entropy") or 0) >= 7.0]
            payload["high_entropy_segments"] = [
                {"name": r["name"], "entropy": r["entropy"]} for r in hot]
        else:
            payload["entropy"] = None
            payload["entropy_error"] = "diec -e 没有产出 records/total"
            payload["entropy_stderr_tail"] = (erun.stderr or "")[-400:]
            ev.assert_unknown("diec -e 的输出可解析", payload["entropy_error"])

    # 壳的结论必须落在证据上：values[] 里的 Packer 或 -e 的高熵段任一成立。
    prot_names = payload["packer"]
    if prot_names:
        ev.assert_eq(True, True, "diec 在 values[] 中报告保护/壳: %s"
                     % ", ".join(prot_names))
    return payload



def _yara_norm(p):
    """路径比较键。

    `yr.EXE` 把 `--> ` 后面的路径按**输入时的分隔符**回显，而 `os.walk`
    遍历时给的又是另一种分隔符。2026-12-07 实测：规则根是
    `C:/Users/…/malware`（正斜杠），`os.path.join` 产出的却是
    `C:/Users/…/malware\\APT_CrashOverride.yar`（混合）；而 stderr 里是
    `--> C:/Users/…/malware\\APT_CrashOverride.yar:10:6`，剥掉行号后
    `replace("/", os.sep)` 变成全反斜杠 —— 两边字符串**不相等**，
    于是 culprit 一个都匹配不上，`_recover_hits` 报「全部 406 个文件都坏」。
    这个 bug 的形态是「隔离清单看起来很有说服力」（406 个文件名整整齐齐），
    但真值只有 3 个。所以比较一律走 normcase+normpath，不做字符串替换。
    """
    return os.path.normcase(os.path.normpath(os.path.abspath(p)))


def _yara_rule_files(d):
    """目录下所有 .yar/.yara（递归，与 `yr scan <dir>` 的遍历范围一致）。"""
    out = []
    for root, _dirs, files in os.walk(d):
        for f in files:
            if f.endswith((".yar", ".yara")):
                out.append(os.path.join(root, f))
    return sorted(out)


def _yara_scan_argv(exe, rules, binary):
    return [exe, "scan"] + list(rules) + [binary]


def _yara_recover_hits(exe, d, binary, timeout):
    """目录里**有一个文件编不过**时，`yr scan <dir>` 会整批失败、一条命中都不给。

    ## 这是本项目最贵的一类缺陷：命中被静默清零

    2026-12-07 实测（`tmp/probe_yara_drop.py` + 真样本）：

      * 造一个目录 = `gate_positive_marker`（必然命中）+ 一条正则能匹配空串的坏规则
        → `yr scan` rc=1、stdout **0 行**、stderr 一条 `error:`；而同目录只有好规则时
        命中 1 条。
      * 真实库 `Yara-Rules/malware/`：363 个规则文件里**只有 3 个**编不过
        （`APT_CrashOverride.yar:10` 类型错、`RAT_PlugX.yar:59` 无效转义、
        `RAT_PoetRATPython.yar:13` 空匹配正则）。整目录扫描 → 0 命中。
        把 360 个好文件显式传进去分批扫 → **WannaCry 命中 7 条**
        （WannaDecryptor / WannaCry_Ransomware / ransom_telefonica / …），耗时 1.2 s。
      * 端到端复现（驱动层）：`cli-triage yara <WannaCry> --rules …\\malware`
        给出 **`hit_count=0`**，而真相是 7 条。

    ## 为什么解析 stderr 而不是二分

    第一版用「二分切半、逐半重扫」，在真库上把 **57 个文件**隔离掉，其中 5 个
    单独跑是 rc=0（2026-12-07 逐个复核：`APT_Cobalt.yar` / `MALW_Mirai.yar` /
    `TOOLKIT_PassTheHash.yar` / `MALW_Tinba.yar` / `RAT_Njrat.yar` 全部正常）。
    原因是 `max_depth=6` 在 406 个文件上只切到 ~7 文件一桶，坏文件恰好落在同一桶里
    就把整桶判死 —— **隔离清单本身成了误导**，而这正是本任务要防的
    「失败形态看起来正常」。

    `yr.EXE` 的每条编译错误都自带文件位置（`--> <path>:<line>:<col>`），
    所以直接读出来、剔掉、整批重扫即可：轮数 = 坏文件数，不是 log n。

    返回 (hits, bad_files)。
    """
    files = _yara_rule_files(d)
    if not files:
        return [], []
    hits, bad = [], []

    def scan(subset):
        r = run_backend(_yara_scan_argv(exe, subset, binary), timeout=timeout)
        err = r.stderr or ""
        # `yr.EXE` 每条错误是 `error[E0xx]: ...`，末尾另有一行
        # `error: N error(s) found` 汇总。两种都要认。
        return (r,
                [ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip()],
                bool(re.search(r"^error[:\[`]", err, re.M))
                or "not found in any of the include directories" in err,
                err)

    remaining = list(files)
    for _round in range(64):
        run, h, bad_compile, err = scan(remaining)
        if not bad_compile:
            hits.extend(h)
            return hits, bad
        # ## 只收 `error` 块里的 `-->`，不收 `warning` 的
        #
        # `yr.EXE` 用同一种 `--> <path>:<line>:<col>` 形状标注**告警**和错误：
        #   warning[duplicate_pattern_value]:
        #      --> …\APT_APT1.yar:562:9
        #   error[E002]: wrong type
        #      --> …\APT_CrashOverride.yar:10:6
        # 第一版不分级别地抓所有 `-->`，于是每个带告警的好文件也被当成坏文件隔离。
        # 2026-12-07 实测：真库 406 个文件里坏文件是 **3** 个，而这一版隔离了
        # **92** 个（89 个带告警的 + 3 个真错），并且因为每轮只剔一部分，
        # 64 轮上限被耗尽、命中仍然是 0 —— 又一次「隔离清单看起来很有说服力」。
        # 所以这里按诊断块走：只有当前块是 error 才记路径。
        named, level = [], None
        for ln in err.splitlines():
            head = re.match(r"^(error|warning)[\[:]", ln)
            if head:
                level = head.group(1)
                continue
            if level != "error":
                continue
            m = re.match(r"^\s*-->\s+(.+?):\d+:\d+\s*$", ln)
            if m:
                named.append(m.group(1))
        by_norm = {_yara_norm(p): p for p in remaining}
        culprits = []
        for p in named:
            key = _yara_norm(p.strip())
            if key in by_norm and by_norm[key] not in culprits:
                culprits.append(by_norm[key])
        if not culprits:
            # 错误没有指名到具体文件（例如 include 缺失）→ 无法安全隔离，
            # 保持 0 命中但把事实讲清楚，绝不假装扫过了。
            bad.extend(remaining)
            return hits, bad
        for c in culprits:
            bad.append(c)
            remaining.remove(c)
    bad.extend(remaining)
    return hits, bad


def cmd_yara(name, args, ev):
    exe = find_tool("yara")
    if not exe:
        return _not_found({"mode": "yara", "error": "找不到 yr.EXE（yara-x）"})
    # 默认从「整库」改成「已知能编译的子目录集合」——见 yara_pick_rules()。
    rule_dirs, why = yara_pick_rules(args.rules)
    if not rule_dirs:
        return {"mode": "yara",
                "error": why or "没有规则目录：设 --rules 或环境变量 YARA_RULES",
                "candidates": YARA_RULES}
    for d in rule_dirs:
        if not os.path.exists(d):
            return {"mode": "yara", "error": "规则路径不存在: %s" % d}

    # 多目录 = 逐个扫再合并。任一个编不过就记下来，但不因此丢掉其它目录的命中。
    all_hits, err_total, miss_total, per_dir, failed = [], 0, 0, [], []
    timed_out_dirs = []
    recovered, isolated = [], []
    last_run, last_argv = None, None
    for d in rule_dirs:
        argv = [exe, "scan", d, args.binary]
        run = run_backend(argv, timeout=args.timeout)
        last_run, last_argv = run, argv
        # yr scan 的 stdout 只有命中（每行 `rulename target`），
        # 编译告警与 include 错误全部走 **stderr** —— 2026-12-06 实测：
        # 拿 Yara-Rules/rules 整库去扫，stderr 有 14015 行 / 1565 个 error
        # （`include "./webshells/..." not found`），而 stdout 是 0 行。
        hits = [ln.strip() for ln in (run.stdout or "").splitlines() if ln.strip()]
        err_text = run.stderr or ""
        n_err = len(re.findall(r"^error:", err_text, re.M))
        n_missing_inc = len(re.findall(
            r"not found in any of the include directories", err_text))
        err_total += n_err
        miss_total += n_missing_inc
        entry = {"dir": d, "hits": len(hits), "errors": n_err,
                 "missing_includes": n_missing_inc,
                 "exit_code": run.exit_code,
                 "timed_out": bool(getattr(run, "timed_out", False))}
        if getattr(run, "timed_out", False):
            timed_out_dirs.append(d)
        if n_err or n_missing_inc:
            failed.append(d)
            # ## 目录里只要有一个文件编不过，整目录扫描就 0 命中
            #
            # 细节与实测数据见 _yara_recover_hits() 的 docstring。
            # 这里做的是：把能编过的文件二分切出来重扫，把被静默丢掉的命中找回来。
            # 找不到才算真的 0 命中 —— 而不是「编译失败了所以 0 命中」。
            rec_hits, bad = _yara_recover_hits(
                exe, d, args.binary, args.timeout)
            hits = rec_hits
            all_hits.extend(rec_hits)
            entry["recovered"] = True
            entry["recovered_hits"] = len(rec_hits)
            entry["isolated_bad_rules"] = [os.path.basename(b) for b in bad]
            recovered.append(d)
            isolated.extend(bad)
        else:
            all_hits.extend(hits)
        per_dir.append(entry)

    payload = {"mode": "yara", "binary": args.binary, "rules": rule_dirs,
               "exit_code": last_run.exit_code if last_run else None,
               "hit_count": len(all_hits), "hits": all_hits[:args.limit or 200],
               "argv": last_argv[1:] if last_argv else None,
               "rule_errors": err_total, "missing_includes": miss_total,
               "per_dir": per_dir}
    if recovered:
        payload["recovered_from_failed_dirs"] = recovered
        payload["isolated_bad_rules"] = [os.path.basename(b) for b in isolated]
        # 命中数现在是「二分隔离坏规则后的真值」，不是「整目录扫出来的 0」。
        payload["recovery_note"] = (
            "%d 个目录首次扫描因规则编译错误返回 0 命中，已二分隔离 %d 个坏规则文件后重扫"
            % (len(recovered), len(isolated)))
    if timed_out_dirs:
        # ## 超时的目录根本没跑完，不能进「编译失败」那一路
        #
        # gate G9b 实测（`--timeout 1` + 睡眠桩，wall=5.25 s）：旧代码只看
        # `n_err`/`n_missing_inc` 判 `failed`，超时目录的 stderr 是空的，
        # 于是落到 `else: ev.assert_eq(last_run.exit_code, 0, "yr scan 正常结束")`
        # → rc=-1 ≠ 0 → **fail**，而信封上明明 `timing.timed_out=True`。
        # 同一个信封里还因此不写 `payload.error`（''），下游只看到一个 fail。
        ev.assert_unknown(
            "yara 全部规则目录扫完",
            "%d/%d 个目录超时（%ss），未给出结论；其余目录的命中仍然有效"
            % (len(timed_out_dirs), len(rule_dirs), args.timeout))
        payload["failure_kind"] = "timeout"
        payload["timed_out"] = True
        payload["timed_out_dirs"] = timed_out_dirs
        payload["error"] = ("yr scan 在 %d/%d 个目录上超时（%ss）—— 未跑完，"
                            "不是「没有命中」也不是「规则编不过」"
                            % (len(timed_out_dirs), len(rule_dirs), args.timeout))
    elif failed:
        # 部分目录编不过：命中仍然有效（来自能编过的那些 + 已重扫找回的），但必须标注
        ev.assert_unknown(
            "yara 全部规则目录可编译",
            "%d/%d 个目录有编译错误（%d error / %d missing include），"
            "已二分隔离 %d 个坏文件后重扫"
            % (len(failed), len(rule_dirs), err_total, miss_total, len(isolated)))
        payload["failed_dirs"] = failed
        # `payload["error"]` 是**下游唯一能看出「规则集坏了」的字段**。
        #
        # 2026-12-12 实测：整库扫时 `rule_errors=1 / missing_includes=1440`、
        # `failed_dirs=['...yara-rules']` 全都报出来了，而 `error` 仍是 None。
        # 后果是 `main()` 尾部 `if payload.get("fatal") or payload.get("error")`
        # 判不出异常，退出码落回 0；消费方看到的是「扫完了，0 命中」——
        # 而真相是「规则集根本编不过，0 命中不构成结论」。
        # 这正是本栈要治的病：把「前提没建立」冒充成「阴性结论」。
        #
        # 空（可编译）的情况保持不写，避免把正常运行标成故障。
        payload["failure_kind"] = "rule_set"
        payload["error"] = (
            "%d/%d 个规则目录编译失败（%d error / %d 缺 include）——"
            "命中数只来自能编过的目录，0 命中不构成「样本没有这些能力」的结论"
            % (len(failed), len(rule_dirs), err_total, miss_total))
    else:
        ev.assert_eq(last_run.exit_code, 0, "yr scan 正常结束")
    ev.assert_note("yara 命中条数(0 是合法结论)", len(all_hits))
    if recovered and all_hits:
        ev.assert_note("yara 找回的命中数（未重扫时这些会被静默丢弃）",
                       len(all_hits))
    if last_run and last_run.exit_code != 0:
        payload["stderr_tail"] = (last_run.stderr or "")[-800:]
    ev.note_run(last_run, label="yara")
    return payload


def cmd_goresym(name, args, ev):
    exe = find_tool("goresym")
    if not exe:
        return _not_found({"mode": "goresym", "error": "找不到 GoReSym.EXE"})
    argv = [exe]
    if args.strings:
        argv.append("-strings")
    if args.types:
        argv.append("-t")
    argv.append(args.binary)
    run = run_backend(argv, timeout=args.timeout)
    # `note_run` 是 `timing.timed_out` 的**唯一来源**（`ops/recli.py:597`）。
    # 少了它，一次真超时在信封上 `timing.timed_out` 仍是 False，
    # 消费方看到的是「工具跑完了、只是没输出」。
    ev.note_run(run, label="goresym")


    payload = {"mode": "goresym", "binary": args.binary, "exit_code": run.exit_code,
               "argv": argv[1:]}
    # 同 die：被杀的 GoReSym 会先吐一份合法 JSON 再继续干活，前缀不是结论。
    if _mark_not_run(ev, payload, run, "GoReSym", args.timeout):
        return payload
    data = json_blob(run.stdout)
    if isinstance(data, dict) and data.get("error"):
        # 非 Go 二进制 —— 这是"不适用"，不是失败，也不是"没验完"。
        # 曾用 assert_unknown → envelope 判 partial → ok:false，等于把
        # "这文件不是 Go 写的"报成工具故障。
        ev.assert_not_applicable("GoReSym 适用性（非 Go 编译产物）",
                                 str(data.get("error"))[:200])
        payload.update({"applicable": False, "reason": data.get("error")})
    elif isinstance(data, dict):
        ev.record("GoReSym 输出是合法 JSON", "parsed", "parsable JSON", verdict="pass")
        # ## GoReSym 2.x 把版本/架构/OS 放在**顶层**，不是 data["Metadata"]
        #
        # 2026-12-07 实测（GoReSym.EXE 分析它自己，`tmp/probe_rest.py`）：
        # 输出顶层键是
        #   Arch / BuildId / BuildInfo / Files / Interfaces / ModuleMeta /
        #   OS / StdFunctions / Strings / TabMeta / Types / UserFunctions / Version
        # **没有 `Metadata`**。旧代码读 `data.get("Metadata") or {}` 恒为 {}，
        # 于是：
        #     go_version=None  arch=None  os=None  build_id=''  pclntab=False
        # 而 `func_count` 是 750（从 pclntab 恢复出来的真函数）。payload 自相
        # 矛盾：能恢复 750 个函数却报告「没有 pclntab」。verdict 仍是 pass，
        # 因为唯一真判据是 assert_count(func_count>=1)。
        # 这个缺陷的形态正是「失败看起来正常」：字段全 None，但没人检查它们。
        #
        # 现在两条路都读，并把 GobuildInfo 里的 GoVersion 也接上。
        meta = (data.get("Metadata") or data.get("ModuleMeta") or {})
        build = data.get("BuildInfo") or {}
        tab = data.get("TabMeta") or {}
        go_ver = (meta.get("GoVersion")
                  or build.get("GoVersion")
                  or data.get("Version")
                  or meta.get("CompilerVersion"))
        # Pclntab 的地址：ModuleMeta/TabMeta 里叫 VA；旧键叫 PclntabVA
        pclntab_va = (meta.get("PclntabVA") or tab.get("VA") or data.get("PclntabVA"))
        funcs = data.get("UserFunctions") or []
        std = data.get("StdFunctions") or []
        payload.update({
            "applicable": True,
            "go_version": go_ver,
            "arch": (meta.get("Arch") or data.get("Arch")),
            "os": (meta.get("OS") or data.get("OS")),
            "build_id": str(meta.get("BuildId") or data.get("BuildId") or "")[:64],
            "pclntab": bool(pclntab_va),
            "pclntab_va": pclntab_va,
            "func_count": len(funcs),
            "std_func_count": len(std),
            "funcs": [f.get("FullName") or f.get("Name") for f in funcs][:args.limit or 120],
            "types": [t.get("Str") for t in (data.get("Types") or [])][:args.limit or 60],
            "files": (data.get("Files") or [])[:40],
        })
        ev.assert_count(payload["func_count"], 1, "GoReSym 恢复了用户函数")
        # 元数据字段现在有值了，就必须真的判它们 —— 否则修好取值等于没修。
        ev.assert_nonempty(payload["go_version"], "GoReSym 报出 Go 版本")
        ev.assert_nonempty(payload["arch"], "GoReSym 报出目标架构")
    else:
        tail = (run.stderr or "")[-800:]
        payload["stderr_tail"] = tail
        ev.record("GoReSym 输出是合法 JSON", tail[:200] or "empty stdout",
                  "parsable JSON", verdict="fail")
        payload["error"] = "GoReSym 没有产出可解析的 JSON"
    return payload


def _pe_rva_to_off(data, opt, opt_size, nsec, rva):
    """按节表把 RVA 换成文件偏移；返回 None 表示该 RVA 在文件里没有字节。

    ## 为什么必须返回 None，而不是「算出来凑合用」

    节的 `VirtualSize` 可以大于 `SizeOfRawData`（BSS 那种未初始化尾）。
    落在 `[rawsize, vsize)` 这一段里的 RVA，文件里**没有对应字节**，硬算
    出来的偏移会读到**下一个节的内容**。那种「读到了别的东西」在判据上
    和「读到了真的」完全同形，是本项目最贵的一类错误。所以这里只认
    「虚拟区间 ∩ 文件字节」的交集。

    节表起点是 `opt + SizeOfOptionalHeader`，每项 40 字节：
        +8  VirtualSize  +12 VirtualAddress  +16 SizeOfRawData  +20 PointerToRawData
    """
    sec = opt + opt_size
    for i in range(nsec):
        base = sec + i * 40
        if base + 40 > len(data):
            return None
        vsize = int.from_bytes(data[base + 8:base + 12], "little")
        vaddr = int.from_bytes(data[base + 12:base + 16], "little")
        rawsize = int.from_bytes(data[base + 16:base + 20], "little")
        rawptr = int.from_bytes(data[base + 20:base + 24], "little")
        span = vsize or rawsize
        if vaddr <= rva < vaddr + span:
            delta = rva - vaddr
            if delta >= rawsize:
                return None
            off = rawptr + delta
            if off >= len(data):
                return None
            return off
    return None


def _bsjb_structurally_ok(data, off):
    """BSJB@off 是不是**结构上成立**的元数据根（ECMA-335 II.24.2.1）。

        +0   Signature   4 字节 = "BSJB"
        +4   MajorVersion(2) / +6 MinorVersion(2)
        +8   Reserved    4 字节，必须 0
        +12  Length      4 字节；版本串长度，4 字节对齐，含末尾 NUL
        +16  Version     UTF-8 串，以 NUL 结尾，形如 "v4.0.30319"

    ## 为什么不能只查 4 字节存在性

    `BSJB` 只有 4 字节，`data.find(b"BSJB")` 找到的东西可能是：

    1. **真的元数据根** —— 唯一能让结论成立的那种；
    2. **巧合** —— `corpus/packers/tools/dnlib.dll`（真 .NET）里有 **7 处**
       `BSJB`，只有 `@450348` 是真的元数据根，其余 6 处 `Reserved != 0`。
       所以「取第一个命中」在真样本上就已经读错了位置；
    3. **伪造** —— 往任意非 .NET PE 末尾粘 4 字节就能让旧判据翻成 .NET。
       这是 gate G22b 的夹具 `notepad_bsjb_appended.exe`。

    所以判据落在结构上，而不是字节串存在性上。
    """
    if off < 0 or off + 20 > len(data):
        return False, "距文件尾不足 20 字节"
    if data[off:off + 4] != b"BSJB":
        return False, "该处不是 BSJB"
    reserved = int.from_bytes(data[off + 8:off + 12], "little")
    if reserved != 0:
        return False, "Reserved=%d != 0" % reserved
    verlen = int.from_bytes(data[off + 12:off + 16], "little")
    if not 1 <= verlen <= 512:
        return False, "Length=%d 不在 1..512" % verlen
    if off + 16 + verlen > len(data):
        return False, "版本串越界"
    ver = data[off + 16:off + 16 + verlen]
    if not ver.endswith(b"\x00"):
        return False, "版本串没有 NUL 结尾"
    body = ver.rstrip(b"\x00")
    if body[:1].lower() != b"v":
        return False, "版本串不以 v 开头: %r" % body[:20]
    if not all(0x20 <= c < 0x7F for c in body):
        return False, "版本串含不可打印字节: %r" % body[:20]
    return True, "ver=%s" % body.decode("ascii", "replace")


def pe_clr_header(path):
    """自己读 PE 的 CLR 头 —— 判断「这份样本到底是不是 .NET」的**独立判据**。

    ## 为什么必须有这个函数

    `cmd_de4dot` 原来的逻辑是：`-d` 输出里没有 "Detected"/"not obfuscated"，
    且 `rc != 0` → `assert_not_applicable("de4dot 适用性（非 .NET 程序集）")`。
    判据是**退出码**，但 rc 只说「de4dot 抛了异常」，没说是哪一种。

    2026-12-07 造出的反例（`tmp/probe_de4dot_counter.py`）：取 de4dot 自带的
    `Test.Rename.exe`（真 .NET，`BSJB`@640、`CLR_dir=[8200,72]`），把 BSJB 后
    0x2000 字节抹零 —— 头部**还在**，元数据坏了。de4dot 的 rc 是 0xE0434352
    （CLR 未处理异常），与 WannaCry / DiskGenius / ACE-BASE.sys 三个真非 .NET
    样本的 rc **完全相同**。于是驱动会把这份「文件明确是 .NET 但元数据损坏」
    的样本说成「非 .NET 程序集」——结论方向都错了（它该报的是「.NET 但损坏，
    需要修复/脱壳后再试」）。

    ## 判据演进（2026-12-08，gate G22）

    第一版把判据换成「`BSJB` 出现在文件里 **或** DataDirectory[14] 非零」。
    两个条件都是**存在性**检查，于是在三个方向上都被证伪：

    | 缺陷 | 反例 | 旧结果 |
    |---|---|---|
    | 9 前提没建立也算「不适用」 | `tmp/gate_fixtures/dotnet_smallopt.exe`（真 .NET，`SizeOfOptionalHeader` 0xE0→0x40） | `is_pe=True` 但 `dotnet=False` → 报「非 .NET」，**方向反** |
    | 10 4 字节即可伪造 | `tmp/gate_fixtures/notepad_bsjb_appended.exe` | 非 .NET → `dotnet=True` |
    | 11 目录值不校验 | `corpus/packers/dataset-pe/WinUpack__winupack_ADExplorer.exe`（`CLR_dir=[1401808899,1438659352]`，SizeOfImage 只有 0xAC000） | `dotnet=True` |

    现在判据是**一条可以走完的链**，每一步都能独立失败、失败含义不同：

        PE 可选头 DataDirectory[14] -> 目录本身合理（RVA < SizeOfImage, size >= 0x48）
          -> 按节表映射到 COR20 头 -> COR20 +8 是 MetaData 目录且非零
          -> 按节表映射到元数据根 -> 该处 BSJB 结构成立

    `dotnet` 只在**链走通到 COR20 + MetaData 目录非零**时为真 —— 即「这个文件
    结构上就是一个托管程序集」。元数据根坏掉不再翻转 `dotnet`（否则又回到
    缺陷 9 的方向错误），而是由 `meta_intact` / `dotnet_kind` 单独暴露。

    **孤儿 `BSJB` 永不参与 `dotnet` 判定。** 它只通过 `bsjb_orphan` 报出来供人看：
    4 字节可伪造，而链上的每个 RVA 都要同时满足节表映射与结构校验。

    返回 dict（向后兼容的 `bsjb`/`clr_dir`/`dotnet`/`why` 仍在）：
      probed        PE 头读到可判定的程度（False = 前提没建立，不是「不适用」）
      is_pe         PE 签名成立
      clr_dir       DataDirectory[14] 原值
      dir_plausible 目录值本身是否合理
      cor20         COR20 头是否真的读到了
      meta_dir      COR20 里的 MetaData RVA/Size
      bsjb          元数据根的文件偏移（-1 = 没走到）
      bsjb_ok       元数据根结构是否成立
      bsjb_orphan   文件里任意位置的结构有效 BSJB 偏移（-1 = 没有）
      meta_intact   元数据根完好
      dotnet        结构上是托管程序集
      dotnet_kind   not_dotnet | dotnet_intact | dotnet_meta_damaged
                    | dotnet_meta_unreadable | dotnet_unverified | unknown
      why           一句话说明判据走到哪、断在哪
    """
    out = {"probed": False, "is_pe": False, "magic": None, "nsec": None,
           "clr_dir": [0, 0], "dir_plausible": False, "cor20": False,
           "meta_dir": [0, 0], "bsjb": -1, "bsjb_ok": False, "bsjb_orphan": -1,
           "bsjb_raw": -1,
           "meta_intact": False, "dotnet": False, "dotnet_kind": "unknown",
           "why": ""}
    try:
        with open(path, "rb") as fh:
            data = fh.read(64 * 1024 * 1024)      # CLR 头必在前部；大文件不全读
    except OSError as exc:
        out["why"] = "读取失败: %s" % exc
        return out
    if len(data) < 0x40 or data[:2] != b"MZ":
        out["why"] = "不是 MZ 可执行映像"
        return out
    try:
        pe = int.from_bytes(data[0x3C:0x40], "little")
        if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\x00\x00":
            out["why"] = "e_lfanew 处不是 PE 签名"
            return out
        out["is_pe"] = True
        # **SizeOfOptionalHeader 是 2 字节**。这是本项目已经栽过的坑
        # （见 AGENTS.md：读 4 字节会让节表飞出文件尾，nsec=13 却 sections=[]）。
        out["nsec"] = int.from_bytes(data[pe + 6:pe + 8], "little")
        opt_size = int.from_bytes(data[pe + 20:pe + 22], "little")
        opt = pe + 24
        magic = int.from_bytes(data[opt:opt + 2], "little")
        out["magic"] = "0x%03X" % magic
        if magic == 0x10B:
            dd = opt + 96
        elif magic == 0x20B:
            dd = opt + 112
        else:
            out["why"] = "未知可选头 magic=%s" % out["magic"]
            return out
        # 缺陷 9：这里原本直接 return，`dotnet=False` 于是被判「非 .NET」。
        # 真 .NET 样本把 SizeOfOptionalHeader 改小就会走到这条线上 ——
        # 「读不到」不是「不适用」，`probed` 保持 False 让调用方判 unknown。
        if dd + 14 * 8 + 8 > opt + opt_size:
            out["why"] = ("DataDirectory[14] 落在 SizeOfOptionalHeader(%d) 之外"
                          % opt_size)
            return out
        out["probed"] = True                 # 走到这里，前提已经建立
        size_of_image = int.from_bytes(data[opt + 56:opt + 60], "little")
        rva = int.from_bytes(data[dd + 14 * 8:dd + 14 * 8 + 4], "little")
        size = int.from_bytes(data[dd + 14 * 8 + 4:dd + 14 * 8 + 8], "little")
        out["clr_dir"] = [rva, size]
        # ── 缺陷 14（2026-12-08 gate G30 实测）：`dir_plausible` 从未被赋值
        #
        # 它只在第 1522 行初始化成 `False`，**全文再无写入**（`grep dir_plausible`
        # 只有 docstring 与初始化两处）。于是真 .NET 的 Test.Rename.exe
        # （`clr_dir=[8200,72]`，COR20 走通、BSJB 成立、`dotnet_intact`）仍然
        # 拿到 `dir_plausible=False` —— 一个「写得像证据、其实是常量」的字段。
        # 消费方若按它门控（`if not h["dir_plausible"]: skip`），会丢掉**所有**
        # 真 .NET 样本；反过来，它永远为 False 也让「目录值荒谬」这一类
        # （WinUpack 的 0x538DE803）无法与「正常目录」区分。
        #
        # 判据就是下面第 1592 行那条 `not (rva and size >= 0x48)` 的正向形式：
        # 目录值合理 <=> RVA 非零 **且** size 装得下一个 IMAGE_COR20_HEADER(0x48)。
        # 两处用同一个判定，避免「初判用一条、报字段用另一条」的漂移。
        out["dir_plausible"] = bool(rva and size >= 0x48)
        # ── 孤儿 BSJB 只作旁证，**不参与** dotnet 判定（见 docstring）
        #
        # 两个字段必须分开，它们的区别正是缺陷 10（4 字节可伪造）的表达：
        #   bsjb_raw     文件里**第一次**出现 BSJB 的偏移，任何质量都算。
        #                它是「看见了」的证据 —— 也是旧判据唯一种量。
        #   bsjb_orphan  **结构上成立但不是链上元数据根**的第一处。
        #                它是「看见了、验过、不能用来下结论」。
        # 只留 bsjb_orphan 会让「没看见」与「看见但结构不成立」同形：
        # `notepad_bsjb_appended.exe` 的伪造位置距文件尾只有 4 字节，
        # 结构上必然不成立 → bsjb_orphan=-1，于是看起来像「文件里没有 BSJB」，
        # 而真相是「有一处 BSJB，但它不能当证据」。gate G22b 第一版就是这样
        # 把修复当成了回归（判据分不清「没看见」和「看见但不认」）。
        out["bsjb_raw"] = data.find(b"BSJB")
        i = out["bsjb_raw"]
        while i >= 0:
            ok_o, _ = _bsjb_structurally_ok(data, i)
            if ok_o:
                out["bsjb_orphan"] = i
                break
            i = data.find(b"BSJB", i + 1)

        # ── 链上第 1 步：目录值为空/过短（**这一条是文件的事实**）
        # IMAGE_COR20_HEADER 固定 0x48 字节。rva=0 或 size<0x48 说明这个
        # 文件根本没声明 CLR 目录 —— 与节表无关，任何打包器都改不掉这个事实。
        if not (rva and size >= 0x48):
            out["dotnet_kind"] = "not_dotnet"
            out["why"] = ("CLR_dir=[%d,%d] 为空或过短（COR20 头须 >= 0x48 字节）"
                          % (rva, size))
            return out

        # ── 第 2 步：COR20 头必须真的在这个 RVA 上，且带 MetaData 目录
        #
        # ## 顺序为什么是「先映射、后 SizeOfImage」（缺陷 13，2026-12-08）
        #
        # 旧代码把 `rva < size_of_image` 放在映射**之前**，于是 SizeOfImage
        # 一旦被篡改（打包器常把它抹小；它只是**加载器**信息，不描述文件布局），
        # 一份元数据完好的真 .NET 就被判成 `not_dotnet` + `assert_not_applicable`
        # → 信封上是 **pass**，即「证据充分的错误结论」。
        #
        # 实测反例 `tmp/gate_fixtures/dotnet_smallimage.exe`：由真 .NET
        # `Test.Rename.exe` 只把 `SizeOfImage` 0x8000→0x100 得到。
        #   de4dot rc=0 且打出 `Detected Unknown Obfuscator`（= 它读通了元数据）
        #   旧驱动：clr_verdict=not_dotnet / applicable=False / **[pass]**
        #          reason「非 .NET 程序集（已验：无 CLR 头 … SizeOfImage=0x100）」
        # 同一份 payload 里「认得混淆迹象」与「已验无 CLR 头」互相矛盾。
        #
        # 能映射进**节的已初始化区**（PointerToRawData..+SizeOfRawData）就说明
        # 这个 RVA 在本文件里指向真实字节 —— 那比 SizeOfImage 强得多。
        # SizeOfImage 只在**映射失败**时才用来区分「荒谬值」与「无法验证」：
        #   rva >= SizeOfImage 且不在任何节 → 值本身不可能，判 not_dotnet
        #                                     （WinUpack 0x538DE803 属此类）
        #   rva <  SizeOfImage 但落进 BSS 尾巴/未初始化区 → dotnet_unverified
        #                                     （Exe32pack .text rsize=0 属此类）
        cor_off = _pe_rva_to_off(data, opt, opt_size, out["nsec"], rva)
        if cor_off is None or cor_off + 0x48 > len(data):
            if rva >= size_of_image:
                # 目录值比整幅映像还远，不可能是一个有效 RVA —— 打包器把
                # CLR 目录当垃圾字节写（WinUpack 就是这样）。
                out["dotnet_kind"] = "not_dotnet"
                out["why"] = ("CLR_dir RVA=%d 超出 SizeOfImage=0x%X 且不落在"
                              "任何节 —— 目录值不是本映像的偏移"
                              % (rva, size_of_image))
                return out
            # 目录值看着像真的，但 RVA 落不进任何一个节的已初始化区。
            # 打包器（Exe32pack）留下的就是这种形态：**不能**据此判「非 .NET」
            # （那是没证明的阴性），也不该判「是 .NET」（那是编的阳性）。
            out["dotnet_kind"] = "dotnet_unverified"
            out["why"] = ("CLR_dir RVA=%d 不落在任何节的已初始化区 —— "
                          "目录值存在但无法验证" % rva)
            return out
        m_rva = int.from_bytes(data[cor_off + 8:cor_off + 12], "little")
        m_size = int.from_bytes(data[cor_off + 12:cor_off + 16], "little")
        out["meta_dir"] = [m_rva, m_size]
        out["cor20"] = True
        out["dotnet"] = bool(m_rva and m_size)   # 链走通了：结构上是托管程序集
        if not out["dotnet"]:
            out["dotnet_kind"] = "not_dotnet"
            out["why"] = "COR20@0x%X 的 MetaData 目录=[%d,%d]（空）" % (
                cor_off, m_rva, m_size)
            return out

        # ── 第 3 步：元数据根必须结构成立（缺陷 10）
        meta_off = _pe_rva_to_off(data, opt, opt_size, out["nsec"], m_rva)
        if meta_off is None:
            out["dotnet_kind"] = "dotnet_meta_unreadable"
            out["why"] = ("COR20@0x%X 成立，但 MetaData RVA=%d 不可映射"
                          % (cor_off, m_rva))
            return out
        out["bsjb"] = meta_off
        ok, bwhy = _bsjb_structurally_ok(data, meta_off)
        out["bsjb_ok"] = ok
        out["meta_intact"] = ok
        if ok:
            out["dotnet_kind"] = "dotnet_intact"
            out["why"] = "COR20@0x%X MetaData@0x%X BSJB %s" % (
                cor_off, meta_off, bwhy)
        else:
            # 头部还在、元数据坏了 —— 这正是本函数存在的原因：
            # 它必须报「.NET 但损坏」，而不是「非 .NET」，方向不能反。
            out["dotnet_kind"] = "dotnet_meta_damaged"
            out["why"] = "COR20@0x%X MetaData@0x%X 但元数据根损坏：%s" % (
                cor_off, meta_off, bwhy)
    except (IndexError, ValueError) as exc:
        out["why"] = "解析异常: %s" % exc
    return out




def _rc_str(rc):
    """退出码渲染：`run_backend` 的**哨兵值**不能被格式化成真实的 Windows 状态码。

    `run_backend` 用 `-1` 表示**超时**、`-2` 表示**spawn 失败**
    （`ops/recli.py:403` / `:408`）。旧代码一律写 `rc & 0xFFFFFFFF`，于是：
      * `-1` → `0xFFFFFFFF`
      * `-2` → `0xFFFFFFFE`

    这两个数字看起来完全像 NTSTATUS，把「我们没等到结果」伪装成
    「工具返回了一个错误码」。2026-12-08 gate G11a 实测：`--timeout 1` 下
    notepad.exe 上 de4dot 报
      `非 .NET 程序集（…；rc=0xFFFFFFFF）` verdict=**pass**
    而真相是进程被我们杀掉、关于样本一无所知。判据的输入量本身就是假的。
    """
    if rc is None:
        return "None"
    if rc == -1:
        return "-1(timeout)"
    if rc == -2:
        return "-2(spawn-error)"
    return "0x%08X" % (rc & 0xFFFFFFFF)


def _not_run_reason(run, tool, timeout):
    """进程**没跑完**时的一句话解释；跑完了返回 None。

    这不是「样本的性质」，所以绝不能进 reason 里的诊断结论。
    """
    if getattr(run, "timed_out", False):
        return "%s 超时 %ss —— 进程被终止，未给出结论" % (tool, timeout)
    err = getattr(run, "spawn_error", None)
    if err:
        return "%s 无法启动：%s" % (tool, err)
    return None


def _mark_not_run(ev, payload, run, tool, timeout, claim=None):
    """进程没跑完 → 把「关于样本一无所知」这件事**结构化**写进信封。

    ## 为什么这四个动词必须共用一份实现

    `capa` 早就做对了（`:365-378`）：超时 → `assert_unknown` + 自带
    `payload["error"]` + `payload["timed_out"]=True` + `failure_kind="timeout"`。
    但 `die`/`yara`/`floss`/`goresym` 各自写了一套，而且**四套都是错的**：

    2026-12-08 gate G9b 实测（`--timeout 1` + 睡眠桩）：

    | 动词 | 信封 `timing.timed_out` | verdict | payload.error |
    |---|---|---|---|
    | die | True | **fail** | `"diec 没有产出可解析的 JSON"` |
    | yara | True | **fail** | `''`（断言「yr scan 正常结束」fail） |
    | floss | True | partial | `"floss 没有产出可解析的 JSON"` |
    | goresym | False→True | **fail** | `"GoReSym 没有产出可解析的 JSON"` |

    四条里有三条在读到 `timing.timed_out=True` 的**同一封信**上，把结论写成
    「输出不可解析」/「进程非正常结束」。这是两件不同的事：

      * 「工具跑完了，输出不是 JSON」→ 关于样本的负面结论，可以 fail
      * 「我们把它杀了，它一个字都没说」→ 关于样本**零信息**，只能 unknown

    混在一起的后果是下游无法用 exit code 门控：一次机器太慢就会让整批样本
    看起来「格式全坏」。

    返回 True 表示「已判定为未跑完」，调用方必须**立即 return payload**，
    不要再走正常的解析/断言路径。
    """
    why = _not_run_reason(run, tool, timeout)
    if not why:
        return False
    ev.assert_unknown(claim or ("%s 跑完并给出结论" % tool), why)
    payload["failure_kind"] = ("timeout" if getattr(run, "timed_out", False)
                               else "spawn_error")
    payload["timed_out"] = bool(getattr(run, "timed_out", False))
    payload["reason"] = why
    payload["error"] = why
    return True


def clr_verdict(clr):
    """把 `pe_clr_header()` 的读数归成**三态**，供 `cmd_de4dot` 的两处分支共用。

    ## 为什么必须集中成一个函数

    原来两处分支各写一遍 `if clr["dotnet"] … elif clr["is_pe"] …`。那个形状
    把两种完全不同的情形压进同一个 `elif`：

        真非 .NET（notepad / WannaCry）：CLR_dir=[0,0]，PE 解析完成
        前提没建立（.NET 但 SizeOfOptionalHeader 被改小）：
            DataDirectory[14] 读不到，`is_pe` 仍是 True

    两者都进 `elif clr["is_pe"]` → `assert_not_applicable("非 .NET 程序集")`。
    对第二种这**方向就是反的**（它是 .NET，只是没读到位置），而失败形态是
    一个干净的 not-applicable —— 正是本项目反复栽的那个坑。

    现在返回三态字符串，调用方只许按三态分支：

        "dotnet"  + `why`  → 结构上是托管程序集（链走到 COR20 + MetaData 非零）
        "not_dotnet" + `why` → **走完整条链**确认不是托管程序集
        "unverified" + `why` → 前提没建立 / 目录值无法验证，**不许下任何结论**

    判据输入量：`probed`（PE 头是否读到可判定的程度）、`dotnet`（链是否走通到
    COR20 的 MetaData 目录非零）、`dotnet_kind`（答案的精确形态）。只读 `is_pe`
    不够 —— 它在上面两种情形下都是 True。
    """
    kind = clr.get("dotnet_kind") or "unknown"
    if kind == "dotnet_intact" or kind == "dotnet_meta_damaged":
        # 两种都成立「是托管程序集」：后者只是元数据根坏了，正是本判据要
        # 报出来的形态（"需先脱壳/修复元数据"），绝不能翻转成「非 .NET」。
        return "dotnet"
    if kind == "not_dotnet":
        return "not_dotnet"
    # dotnet_unverified / dotnet_meta_unreadable / unknown：
    # 目录值存在但无法验证、或 PE 头都没读全 —— 都不足以支撑「不是 .NET」。
    return "unverified"


def _clr_detail(clr):
    """三态之外的附加说明，用来区分「确证不是」与「只是没读到」。"""
    kind = clr.get("dotnet_kind") or "unknown"
    extra = {
        "dotnet_intact": "元数据根完好",
        "dotnet_meta_damaged": "元数据根损坏",
        "dotnet_meta_unreadable": "COR20 成立但 MetaData 地址不可映射",
        "dotnet_unverified": "CLR 目录值存在但无法验证",
        "not_dotnet": "CLR 目录为空或结构上不合理",
        "unknown": "PE 头未能读到可判定的程度",
    }.get(kind, kind)
    return "%s（%s；%s）" % (kind, extra, clr.get("why") or "")


def cmd_de4dot(name, args, ev):
    """de4dot 是**变换器**：成功判据是产物变了且可解析，不是 stdout。"""
    exe = find_tool("de4dot")
    if not exe:
        return _not_found({"mode": "de4dot", "error": "找不到 de4dot-x64.exe"})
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
    # `note_run` 是 `timing.timed_out` 的**唯一来源**（`ops/recli.py:597`）。
    # 少了它，一次真超时在信封上 `timing.timed_out` 仍是 False，
    # 消费方看到的是「工具跑完了、只是没输出」。
    ev.note_run(run, label="de4dot")

    # ## CLR 头是**文件的事实**，不是 de4dot 的结论 —— 必须无条件读一次
    #
    # 旧代码只在 `rc != 0` 的三条失败分支里调 `pe_clr_header()`，于是
    # （2026-12-08 gate G19 实测，同一个真 .NET 样本 Test.Rename.exe）：
    #
    #   成功路径 `de4dot -d` rc=0（Unknown Obfuscator）：
    #       verdict=partial  applicable=None   clr_header=**MISSING**
    #   失败路径（元数据抹零）rc=0xE0434352：
    #       verdict=partial  applicable=True   clr_header={'bsjb':640,'clr_dir':[8200,72],...}
    #
    # 也就是「**越成功的分析，.NET 证据越少**」。`applicable` 只在失败时被填，
    # 消费方按 `if payload["applicable"] is not True: skip` 门控时会把**所有
    # 成功分析过的 .NET 样本全部跳过** —— 一个安静的漏做。
    #
    # CLR 头与 de4dot 跑成什么样无关：它只取决于文件字节。所以移到分支之前，
    # 让三条路径共用同一份读法（也顺带消掉了原来 3 处重复调用）。
    clr = pe_clr_header(args.binary)
    # `clr_verdict` 与 `applicable` 一起在**分支之前**填（2026-12-08 gate G22c
    # 实测的回归）：三态原来只在三条失败分支里写，于是三个**真 .NET 且
    # de4dot 成功**的样本（Test.Rename / dnlib.dll / NEG__AddInProcess）全部
    # 拿到 `clr_verdict=None` —— 又是「越成功的分析，证据越少」那个形状，
    # 与 G19a 守的是同一件事。`applicable` 后续分支仍可覆盖（失败路径要按
    # 具体 rc 区分），但 `clr_verdict` 是文件事实，不该被覆盖成 None。
    _cv0 = clr_verdict(clr)
    payload_common = {"clr_header": clr,
                      "clr_verdict": _cv0,
                      "dotnet_confirmed": {"dotnet": True,
                                           "not_dotnet": False,
                                           "unverified": None}[_cv0]}


    raw = ((run.stdout or "") + (run.stderr or ""))
    usage_shown = bool(re.search(r"^\s*(Usage|Options):", raw, re.M))

    payload = {"mode": "de4dot", "binary": args.binary, "exit_code": run.exit_code,
               "detect_only": bool(args.detect),
               "outfile": None if args.detect else outfile,
               "outdir": None if args.detect else os.path.dirname(outfile),
               "usage_shown": usage_shown,
               "argv": argv[1:], "log_tail": raw[-700:]}
    payload.update(payload_common)

    if usage_shown:
        # 参数被拒：de4dot 只打印 usage，**从未加载样本**。
        # 这是驱动/CLI 契约问题，不是样本的性质，必须显式区分，
        # 否则和"样本没被混淆"无法分辨。
        ev.assert_unknown(
            "de4dot 接受命令行参数",
            "打印 usage，rc=%s —— 参数被拒，样本未加载" % _rc_str(run.exit_code))
        payload["error"] = "de4dot 拒绝了参数（spawn 契约错误，非样本性质）"
    elif _not_run_reason(run, "de4dot", args.timeout):
        # ## 进程没跑完 ⇒ 关于样本一无所知，不能生成任何诊断
        #
        # 2026-12-08 gate G11a 实测（`--timeout 1`）：旧代码把超时当普通
        # rc≠0 走下面的分支，于是
        #   真 .NET（Test.Rename.exe）→ verdict=partial, applicable=True,
        #       reason=".NET 程序集（…）但 de4dot 失败 rc=0xFFFFFFFF：
        #               需先脱壳或修复元数据"
        #   非 .NET（notepad/wannacry）→ verdict=**pass**, applicable=False,
        #       reason="非 .NET 程序集（已验：无 CLR 头 …；rc=0xFFFFFFFF）"
        # 两条都是**证据充分的错误结论**：超时被读成「加壳」或「已验非 .NET」。
        # 这比裸 fail 危险得多 —— 它给出可执行的行动方案。
        why = _not_run_reason(run, "de4dot", args.timeout)
        ev.assert_unknown("de4dot 跑完并给出结论", why)
        payload["applicable"] = None
        payload["dotnet_confirmed"] = None
        payload["failure_kind"] = ("timeout" if getattr(run, "timed_out", False)
                                   else "spawn_error")
        payload["reason"] = why
        payload["error"] = why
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
        # ## 成功路径也必须填 `applicable` —— 否则「越成功的分析证据越少」
        #
        # 旧代码只在下面 `elif run.exit_code != 0:` 那条失败分支里写
        # `payload["applicable"]`。于是三条成功路径（`found` / `unknown` /
        # `not obfuscated`）全部留下 `applicable` 缺失，而三条失败路径都有值。
        #
        # 这个方向恰好与「证据越多越可信」相反：消费方按
        # `if payload.get("applicable") is not True: skip` 门控时，会把**所有
        # 成功分析过的 .NET 样本全部跳过**，只留下失败的 —— 静默漏做。
        #
        # `applicable` 的语义是「de4dot 对这份输入是否适用」，它由 CLR 头决定，
        # 与 de4dot 这次跑成什么样无关。所以三条成功路径都按 CLR 头填。
        payload["applicable"] = bool(clr.get("dotnet"))
        if clr.get("dotnet"):
            payload["reason"] = (".NET 程序集（已验：%s）" % clr["why"])
        elif clr.get("is_pe"):
            payload["reason"] = ("非 .NET 程序集（已验：无 CLR 头，%s）"
                                 % clr["why"])
        # de4dot 对非 .NET 输入会抛异常并返回**非 0（Windows 上是无符号的 4e9 级）**，
        # 而 --help 里没写这个语义。不把 rc 当判据，但也不能装作成功。
        if found:
            ev.assert_count(len(set(found)), 1, "de4dot 认出混淆器")
        elif unknown:
            ev.assert_note("de4dot 认出了混淆迹象但未能识别具体混淆器", "Unknown Obfuscator")
        elif re.search(r"not obfuscated|未混淆", raw, re.I):
            ev.assert_note("de4dot 判定未混淆", "not obfuscated")
        elif run.exit_code != 0:
            # ## 「非 .NET」必须由 CLR 头证明，不能由 rc≠0 推断
            #
            # 见 pe_clr_header() 的 docstring：`Test.Rename.exe` 抹掉元数据后
            # rc=0xE0434352，与三个真非 .NET 样本的 rc 一模一样。旧代码在这里
            # 无条件 assert_not_applicable("非 .NET 程序集") + 写死
            # reason="非 .NET 程序集或不是有效程序集" —— 对那份 .NET 样本是
            # 方向错误，而失败形态是「一个干净的 not-applicable」。
            #
            # 现在分三档：
            #   有 CLR 头 + rc≠0 → .NET 但分析失败（unknown，可能是加壳/损坏）
            #   无 CLR 头 + rc≠0 → 真的非 .NET（not-applicable，结论成立）
            #   头都读不出      → 文件异常（unknown，别下结论）
            #
            # `clr` 与 `payload["clr_header"]` 已在函数开头无条件填过
            # （见 L1499 上方的注释），这里**不再重读**。重复调用是下一个
            # 不同步点：改一处忘另一处，两条路径就开始报不同的 CLR 头。
            # gate G19c 用**源码静态计数**守这件事（`pe_clr_header(` 在
            # cmd_de4dot 内必须恰好 1 处调用），而不是比两个动态值 ——
            # 同一个文件字节读两遍必然相等，动态判据在坏代码上也会通过。
            cv = clr_verdict(clr)
            detail = _clr_detail(clr)
            payload["clr_verdict"] = cv
            if cv == "dotnet":
                ev.assert_unknown(
                    "de4dot 能处理这个 .NET 程序集",
                    "结构上是托管程序集（%s）但 de4dot 失败 rc=%s —— "
                    "是 .NET 但分析失败（加壳/元数据损坏），不是「非 .NET」"
                    % (detail, _rc_str(run.exit_code)))
                payload["applicable"] = True
                payload["dotnet_confirmed"] = True
                payload["reason"] = (
                    ".NET 程序集（%s）但 de4dot 失败 rc=%s："
                    "需先脱壳或修复元数据" % (detail, _rc_str(run.exit_code)))
                payload["error"] = "de4dot 在 .NET 程序集上失败（非「不适用」）"
            elif cv == "not_dotnet":
                ev.assert_not_applicable(
                    "de4dot 适用性（非 .NET 程序集）",
                    "CLR 链走完仍无托管头（%s），rc=%s"
                    % (detail, _rc_str(run.exit_code)))
                payload["applicable"] = False
                payload["dotnet_confirmed"] = False
                payload["reason"] = (
                    "非 .NET 程序集（已验：CLR 链走完无托管头，%s；rc=%s）"
                    % (detail, _rc_str(run.exit_code)))
                payload["error"] = "de4dot 无法分析（非 .NET 或不是有效程序集）"
            else:
                # 前提没建立 ⇒ **不许**说「不是 .NET」。旧代码这里是
                # `elif clr["is_pe"]` 的 not_applicable，方向反了。
                ev.assert_unknown(
                    "de4dot 适用性前提（能否确证是不是 .NET）",
                    "%s；rc=%s" % (detail, _rc_str(run.exit_code)))
                payload["applicable"] = None
                payload["dotnet_confirmed"] = None
                payload["reason"] = (
                    "无法确证是否 .NET（%s），de4dot 也给不出结论（rc=%s）"
                    % (detail, _rc_str(run.exit_code)))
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
            # 与 -d 分支同一个判据：CLR 头决定「是不是 .NET」，rc 只决定「成不成」。
            # `clr` 已在函数开头无条件读过（见那里的注释），这里不再重读。
            cv = clr_verdict(clr)
            detail = _clr_detail(clr)
            payload["clr_verdict"] = cv
            if cv == "dotnet":
                ev.assert_unknown(
                    "de4dot 能变换这个 .NET 程序集",
                    "结构上是托管程序集（%s）但变换失败 rc=%s"
                    % (detail, _rc_str(run.exit_code)))
                payload["applicable"] = True
                payload["dotnet_confirmed"] = True
                payload["reason"] = (".NET 程序集（%s）但 de4dot 无产物 rc=%s"
                                     % (detail, _rc_str(run.exit_code)))
            elif cv == "not_dotnet":
                ev.assert_not_applicable(
                    "de4dot 变换适用性（非 .NET 程序集）",
                    "CLR 链走完仍无托管头（%s），rc=%s，无产物"
                    % (detail, _rc_str(run.exit_code)))
                payload["applicable"] = False
                payload["dotnet_confirmed"] = False
                payload["reason"] = ("非 .NET 程序集（已验：CLR 链走完无托管头），"
                                     "de4dot 无产物可出（rc=%s）"
                                     % (_rc_str(run.exit_code)))
            else:
                ev.assert_unknown(
                    "de4dot 变换适用性前提（能否确证是不是 .NET）",
                    "%s；rc=%s" % (detail, _rc_str(run.exit_code)))
                payload["applicable"] = None
                payload["dotnet_confirmed"] = None
        else:
            # 变换成功路径同样要填 `applicable`（与 -d 分支同一个理由：
            # 证据不能只出现在失败路径上）。
            cv = clr_verdict(clr)
            detail = _clr_detail(clr)
            payload["clr_verdict"] = cv
            payload["applicable"] = {"dotnet": True, "not_dotnet": False,
                                     "unverified": None}[cv]
            payload["dotnet_confirmed"] = payload["applicable"]
            if cv == "dotnet":
                payload["reason"] = ".NET 程序集（已验：%s），变换成功" % detail
            elif cv == "not_dotnet":
                payload["reason"] = ("非 .NET 程序集（已验：CLR 链走完无托管头，%s），"
                                     "de4dot 仍产出了文件" % detail)
            else:
                payload["reason"] = ("无法确证是否 .NET（%s），但产出了文件"
                                     % detail)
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
        return _not_found({"mode": "apk", "error": "找不到 aapt2 / aapt"})
    argv = [exe, "dump", "badging", args.binary]
    run = run_backend(argv, timeout=args.timeout)
    # `note_run` 是 `timing.timed_out` 的**唯一来源**（`ops/recli.py:597`）。
    # 少了它，一次真超时在信封上 `timing.timed_out` 仍是 False，
    # 消费方看到的是「工具跑完了、只是没输出」。
    ev.note_run(run, label="apk")

    out = run.stdout or ""
    payload = {"mode": "apk", "apk": args.binary, "exit_code": run.exit_code,
               "tool": os.path.basename(exe)}

    # ## `apk` 是第六个必须共用 `_mark_not_run` 的动词 —— 而且它最危险
    #
    # 2026-12-08 实测：`capa`/`die`/`yara`/`floss`/`goresym` 五个都已走
    # `_mark_not_run`（那个 docstring 收了四条实测），`apk` 漏了。它同样是
    # **解析结构化输出**的动词，所以同样的病在这里更重：
    #
    # aapt2 是边扫边打的。被 `--timeout` 杀掉时 stdout 里留下一份
    # **看起来完整**的 badging 前缀。旧代码直接解析它：
    #
    #   桩先吐 5 行合法 badging 再挂 60s，--timeout 3：
    #     rc=0  verdict=**pass**  timing.timed_out=**True**
    #     package='com.fake.partial'  version='1.2.3'  abis=['arm64-v8a']
    #     permissions=[]  ->  assert_note「权限条数 0」pass
    #
    # 同一个信封里同时说「超时了」和「这个 APK 零权限」。后者是与安全直接
    # 相关的错误结论，且**错误方向固定**：被杀得越早，读到的权限越少，
    # 即危险性被系统性低估。真 termux.apk 实测 45 条权限，被截断时读到 0。
    #
    # 所以这里不只是「超时报 unknown」，是「被杀进程的 stdout 是前缀，
    # 不是结论」—— 同 `die` 的判据（`ops/triage-batch.py` 的 die 分支注释）。
    if _mark_not_run(ev, payload, run, "apk", args.timeout):
        return payload
    if payload.get("timed_out") or payload.get("failure_kind") == "timeout":
        payload["stdout_bytes"] = len(out)
        payload["stderr_tail"] = (run.stderr or "")[-600:]
        return payload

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
    # ## 「aapt2 报错」与「这个 APK 零权限」在旧代码里是同一个形状
    #
    # 2026-12-08 实测（本文件的 gate G21a/G21b/G21c）：旧代码只在 rc!=0 时写一个
    # `stderr_tail` 文本字段，然后照样 `assert_nonempty(package)`（pass）+
    # `assert_note("权限条数", 0)`（note 恒 pass）—— 于是三类完全不同的情形
    # 在信封上都长成 pass：
    #
    #   | 输入 | aapt2 说 | 旧信封 | 真值 |
    #   |---|---|---|---|
    #   | 真 APK，aapt2 正常 | `package: name='…'` rc=0 | pass, 15 条权限 | pass |
    #   | 同一 APK，aapt2 吐 1 条权限后 rc=1 | `rc=1` | **pass**, **1 条权限** | 前缀，未知 |
    #   | termux.apk（magic `JDB2`，全 233MB 无 `PK\x03\x04`） | `failed opening zip: Invalid file.` | **partial/unknown** | 结构上不是 APK |
    #   | 普通 zip（有 `PK\x03\x04`，无 AndroidManifest） | `could not identify format of APK.` | **partial/unknown** | 结构上不是 APK |
    #
    # 第二行是**最危险**的方向：rc=1 说明 aapt2 自己认为这份 dump 不完整，
    # 而权限列表是逐行打印的 —— 读到的永远是**真值的子集**，即危险性被系统性
    # 低估（真 15 条读成 1 条）。这与 `2f43474` 修的 dex 「ID 表被当成追加载荷」
    # 同型：把前缀当成了完整结论。
    #
    # 第三、四行方向相反：`unknown`（exit 2，语义是「没验完」）把一个**已建立
    # 的前提**（这文件不是 APK）记成了「我们不知道」，违反 AGENTS.md §0.4 第 5 条
    # ——`assert_unknown` 与 `assert_not_applicable` 不能混用。
    err = run.stderr or ""
    payload["stderr_tail"] = err[-600:] if err else None
    _PREFIX_NOTE = ("aapt2 的输出是**前缀**不是结论：权限/ABI 是逐行打印的，"
                    "被截断时读到的永远是真值的子集（危险性被系统性低估）")

    # ① 结构上不是 APK：aapt2 的两条原文，都是**已建立**的前提。
    not_an_apk = ("failed opening zip" in err
                  or "could not identify format of APK" in err)
    if not_an_apk:
        payload["applicable"] = False
        payload["not_an_apk"] = True
        payload["permissions_prefix"] = payload["permissions"]
        payload["abis_prefix"] = payload["abis"]
        # [] 在这里会被读成「已验证零权限」。置 None 让「没读」与「读到 0」分形。
        payload["permissions"] = None
        payload["abis"] = None
        ev.assert_not_applicable(
            "apk/aapt2 适用于该样本",
            "aapt2 报「不是 APK 容器」：%s" % err.strip().splitlines()[-1][:160]
            if err.strip() else "aapt2 rc=%s 且无 APK 结构" % run.exit_code)
        return payload

    # ② aapt2 非正常结束：拿到的是前缀，必须判 unknown（不是 fail，也不是 pass）
    if run.exit_code != 0:
        payload["partial_output"] = True
        payload["permissions_prefix"] = payload["permissions"]
        payload["abis_prefix"] = payload["abis"]
        payload["permissions"] = None
        payload["abis"] = None
        ev.assert_unknown(
            "aapt2 完整读出了 badging",
            "aapt2 rc=%s —— 它自己认为这份 dump 不完整。%s"
            % (run.exit_code, _PREFIX_NOTE))
        return payload

    ev.assert_nonempty(payload["package"], "aapt2 读出了包名")
    # rc=0 时 0 条是**合法结论**（corpus 里 atm.rocketguardian_1.apk /
    # com.alaskalinuxuser.criticalvelocity_10.apk 实测真零权限），所以这里
    # 只是记录，不是判据 —— 真正的判据是上面两条「前缀」分支。
    ev.assert_note("权限条数(rc=0 时 0 是合法结论)", len(payload["permissions"]))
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
        return _not_found({"mode": "raw", "error": "找不到工具 %s" % tool,
                           "known": sorted(TOOLS)})
    run = run_backend([exe] + extra[1:], timeout=args.timeout)
    # `note_run` 是 `timing.timed_out` 的**唯一来源**（`ops/recli.py:597`）。
    # 少了它，一次真超时在信封上 `timing.timed_out` 仍是 False，
    # 消费方看到的是「工具跑完了、只是没输出」。
    ev.note_run(run, label="raw")

    payload = {"mode": "raw", "tool": tool, "argv": extra[1:],
               "exit_code": run.exit_code, "stdout": (run.stdout or "")[:8000],
               "stderr_tail": (run.stderr or "")[-1200:]}
    ev.assert_note("退出码(仅记录)", run.exit_code)
    if (run.stdout or "").strip():
        # ## 期望值写成 ">0" 但没给 mode —— 被推成 equal，恒假
        #
        # `Evidence.record()` 在 `mode=None` 且未给 `verdict` 时按 "equal" 比较
        # （`ops/recli.py:658`）。旧代码是
        #   `ev.record("%s 产出了 stdout", len(run.stdout), ">0")`
        # 于是 `_compare(17, ">0", "equal")` → 17 == ">0" → False → **恒 fail**。
        #
        # 2026-12-08 gate G10a 实测：`raw --envelope -- capa --version`
        # （capa 明明 rc=0、stdout 17 字节）给出
        #   verdict=fail exit=1，断言 (mode='equal' observed='17'
        #   expect='>0' verdict='fail')
        # 「成功形态看起来像失败」—— 而且 exit=1 会把下游门控整片拦掉。
        #
        # 计数下界要走 assert_count（mode="ge"），它会正确处理 0 与 None。
        ev.assert_count(len(run.stdout), 1, "%s 产出了 stdout" % tool)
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
            # ## `version <tool>` 的工具名从哪来 —— 曾经取错了地方
            #
            # 旧代码：`handlers["version"](args.extra[0] if args.extra else "capa", ...)`
            #
            # 但 `args.extra = raw_argv`（见 `main` 开头），而 `raw_argv` **只在
            # `args.mode == "raw"` 时**才被填。`version` 模式下它恒为 []，于是
            # `version floss` 永远 `find_tool("capa")`，读 capa 的版本号当成 floss 的。
            #
            # 2026-12-08 实测（6 个工具全报同一个版本）：
            #     version capa   -> tool='capa' version='10.0.0' entry=...capa.EXE
            #     version floss  -> tool='capa' version='10.0.0' entry=...capa.EXE
            #     version yara   -> tool='capa' version='10.0.0'
            #
            # 失败形态是最难发现的那种：**输出合法、verdict=pass、exit=0，
            # 版本号也真实存在**，只是主语错了。下游拿它做版本门控会在错误的
            # 工具上做正确的判断。
            #
            # 修法：`version` 不在 NEEDS_BINARY 里，所以第二个位置参数
            # （`args.binary`）本来就装着工具名 —— 用真值来源，不再借 extra。
            # `extra` 那条路保留给 `raw`（它的第一个元素确实是工具名）。
            if args.extra:
                tool_name = args.extra[0]
            elif args.binary:
                tool_name = args.binary
            else:
                tool_name = "capa"
            payload = handlers[args.mode](tool_name, args, ev)
        else:
            payload = handlers[args.mode](args.mode, args, ev)
    except SystemExit:
        raise
    except Exception as exc:                                 # noqa: BLE001
        import traceback
        payload = {"mode": args.mode, "fatal": "unhandled: %s" % exc,
                   "traceback": traceback.format_exc()[-1500:]}
        ev.assert_no_crash(exc, payload)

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
    # ## 「找不到工具」必须走 5，不是 4 —— 文件头 `:45` 早就这么承诺了
    #
    # 旧代码只有下面两条出口，5 从未出现过：
    #     if payload.get("fatal") or payload.get("error"): return 4
    #     return 0
    # 于是「机器上没装 capa」与「这个样本 capa 分析失败」共用 4，下游无法分辨
    # 环境问题与样本问题（AGENTS.md §0.4 第 5 条禁止的混用）。
    #
    # 影响面已核实（2026-12-08）：全仓按 exit==4 门控 triage 的消费方 **0 处** ——
    # `cli_backends.py:986` 只把 returncode 原样塞进 `out["exit"]`，verdict 由
    # 信封里的 `verdict` 决定（`:960-979`）；且它恒带 `--envelope`（`:661-721`），
    # 走的是 `ev.emit()` 的 0/1/2/3，根本到不了这一行。
    if payload.get("tool_missing"):
        return EXIT_NO_TOOL
    if payload.get("fatal") or payload.get("error"):
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
