#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""找出「先截断、再拿截断后的文本当判据」的位置。

⚠ 用法纪律（2026-12-08 用血换的，比这个脚本本身更值钱）
--------------------------------------------------------
**探针本身也要有阳性对照，而阳性对照必须来自真代码的文本，不是记忆里的形状。**

同一天我拿一个**自己编的**判据（不带 enabled 前提检查）去"证明"别人的
floss 判据会误伤 3/5 个样本 —— 真代码里那个前提检查明明就在。这是本轮
第五次「判据读到的结构是我以为的结构」：

  1. bn-batch 的 `run_backend` 只在第 24 行文档字符串里，`'run_backend' in src`
     把进程内驱动判成了 spawn 驱动
  2. `x[-800:]` 的 AST 是 Slice(lower=-800, upper=None)，我查了 slice.upper
  3. triage-hard 把动词名塞进 args（`{"mode":"funcs"}`）
  4. triage-hard 的 `call()` 返回元组，他写了 `env = call(...)` 再 `env.get()`
  5. 我拿虚构代码去告真代码
  6. 我把 stderr 混进 stdout 流解析 JSON（`2>&1 |`），同时查错了嵌套层级
     （真实是 strings.static_strings，我查了顶层 static_strings），
     两个错误叠起来差点报出「floss 完全没提取字符串」这个不存在的严重缺陷

所以这个脚本自己的有效性也靠 P1/P2：
  P1 阳性对照 tmp/probe_taplmatch_positive.py 的 2 处必须被抓到
  P2 纯展示的截断（行 13）不得被报
**P1 红了，P2-P4 的 clean 就只是"尺子没响"，不是"没有问题"。**

找出「先截断、再拿截断后的文本当判据」的位置。

这不是风格问题：截断会**吃掉根因**，于是判据读到的是「没有证据」而不是
「证据说不是」。triage-batch 的 capa 规则目录那次就是这样 ——
`rules ... does not` / `exist or cannot be accessed` 折行落在 stderr 首
91 字节里，`[-800:]` 把根因整个切掉，于是「我配置错了」被报成「样本分析失败」。

判据分两档：
  DECIDE  —— 截断后的值参与 in / find / startswith / endswith / re.search
             等**判定**。这是缺陷：判定必须读全文。
  DISPLAY —— 截断后的值只进 record / limit / payload 字段。这是对的：
             信封要瘦，但瘦的必须是**展示**，不能是**依据**。

用法: python tmp/scan_taplmatch.py [目录...]
"""
import ast
import os
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

# 判定型方法：出现即说明该字符串被当作判据
DECIDE_METHODS = {"find", "rfind", "index", "rindex", "count",
                  "startswith", "endswith", "split", "search", "match", "fullmatch"}
DECIDE_FUNCS = {"re.search", "re.match", "re.fullmatch", "re.findall"}


def _is_slice_of_source(node):
    """x[-N:] / (x or "")[-N:] / x[0:N] —— 都会截断，都算。

    ⚠ 方向必须按 AST 语义判，不能凭直觉：
      `x[-800:]` 的 AST 是 Slice(lower=UnaryOp(USub,800), upper=None)
      —— 负的下界就是「只要尾部」。我第一版去查 upper，于是**自己写的阳性
      对照都抓不到**，输出「未发现任何写法」；一把抓不到已知缺陷的尺子，
      它的「clean」和「尺子坏了」在证据上完全等价。
    """
    if not isinstance(node, ast.Subscript):
        return False
    sl = node.slice
    if isinstance(sl, ast.Index):                       # py3.8 compat
        sl = sl.value
    if not isinstance(sl, ast.Slice):
        return False
    # 判据：任一端是常数（或负常数），另一端为空 → 必然截断
    def _is_bound(n):
        return isinstance(n, ast.Constant) or (
            isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub)
            and isinstance(n.operand, ast.Constant))
    if sl.lower is None and sl.upper is None:
        return False                                     # x[:] 不是截断
    return _is_bound(sl.lower) or _is_bound(sl.upper)


def _slice_len(node):
    """返回截断的规模（正数）。仅用于报告，判不判由 _is_slice_of_source 决定。"""
    sl = node.slice
    if isinstance(sl, ast.Index):                       # py3.8 compat
        sl = sl.value
    for bound in (sl.lower, sl.upper):
        if isinstance(bound, ast.UnaryOp) and isinstance(bound.operand, ast.Constant):
            return int(bound.operand.value)
        if isinstance(bound, ast.Constant) and isinstance(bound.value, int):
            return int(bound.value)
    return 0


def scan_file(path):
    src = open(path, encoding="utf-8", errors="replace").read()
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    # 收集「变量 = 截断表达式」的赋值（含 payload["k"] = ... 形式）
    tainted = {}          # 变量名 -> (行号, 截断长度)
    for n in ast.walk(tree):
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            val = n.value
            if val is None:
                continue
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            names = set()
            for t in targets:
                if isinstance(t, ast.Name):
                    names.add(t.id)
                elif isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant):
                    # payload["stderr_tail"] = ... 这种是**展示字段**，不参与判定
                    names.add(("payload", t.slice.value))
            if not _is_slice_of_source(val):
                continue
            for nm in names:
                if isinstance(nm, str):
                    continue          # payload 字段：展示用，跳过
                tainted[nm] = (n.lineno, _slice_len(val) or 0)
        # 直接对截断值做判定的写法：if "x" in (run.stderr or "")[-800:]
        elif isinstance(n, ast.Compare):
            for operand in [n.left] + list(n.comparators):
                if _is_slice_of_source(operand):
                    yield (n.lineno, "DIRECT",
                           "直接对截断值做 in/== 判定", _slice_len(operand) or 0)
    for n in ast.walk(tree):
        # if NAME in <tainted> / NAME in var
        if isinstance(n, ast.Compare):
            right = n.comparators[0] if n.comparators else None
            if isinstance(right, ast.Name) and right.id in tainted:
                yield (n.lineno, "DECIDE", right.id, tainted[right.id][1])
        if isinstance(n, ast.Call):
            fn = n.func
            meth = (fn.attr if isinstance(fn, ast.Attribute) else
                    fn.id if isinstance(fn, ast.Name) else None)
            if meth in DECIDE_METHODS and isinstance(fn, ast.Attribute):
                base = fn.value
                if isinstance(base, ast.Name) and base.id in tainted:
                    yield (n.lineno, "DECIDE", base.id, tainted[base.id][1])
        # 三元表达式 / f-string 里用截断值做判据的情形不易静态判，跳过
    return []


def main(argv):
    roots = argv or ["ops"]
    found = []
    for root in roots:
        if os.path.isfile(root):
            paths = [root]
        else:
            paths = [os.path.join(root, f) for f in sorted(os.listdir(root))
                     if f.endswith(".py")]
        for p in paths:
            src = open(p, encoding="utf-8", errors="replace").read()
            try:
                tree = ast.parse(src)
            except SyntaxError as e:
                print("  [!] %s 解析失败: %s" % (p, e))
                continue
            tainted = {}
            for n in ast.walk(tree):
                if isinstance(n, (ast.Assign,)):
                    val = n.value
                    if not _is_slice_of_source(val):
                        continue
                    for t in n.targets:
                        if isinstance(t, ast.Name):
                            tainted[t.id] = (n.lineno, _slice_len(val) or 0)
                elif isinstance(n, ast.Compare):
                    for operand in [n.left] + list(n.comparators):
                        if _is_slice_of_source(operand):
                            found.append((p, n.lineno, "DIRECT",
                                          "对截断值直接判定", _slice_len(operand) or 0))
            for n in ast.walk(tree):
                if isinstance(n, ast.Compare):
                    right = n.comparators[0] if n.comparators else None
                    if isinstance(right, ast.Name) and right.id in tainted:
                        found.append((p, n.lineno, "DECIDE", right.id,
                                      tainted[right.id][1]))
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
                    if n.func.attr in DECIDE_METHODS:
                        base = n.func.value
                        if isinstance(base, ast.Name) and base.id in tainted:
                            found.append((p, n.lineno, "DECIDE", base.id,
                                          tainted[base.id][1]))
    # 分流：判据只关心**证据文本**被截断。两类必须排除，否则报告永远 18 处噪音，
    # 真缺陷来了会被淹掉：
    #   FORMAT  —— 判格式/魔数（`b[:4] == b"\x7fELF"`），截断本身就是要判的对象，
    #              读全文反而错。前缀切片 + 比对常量 = 正常的格式探测。
    #   LIST    —— 切的是列表（`argv[-1]`），不是文本。
    # 只剩 EVIDENCE 才是「把日志/报错截断后当判据」。
    def classify(p, ln, kind, nm, cut, src_lines):
        line = src_lines[ln - 1] if 0 < ln <= len(src_lines) else ""
        if kind == "DECIDE" and nm in ("argv", "args", "sys.argv"):
            return "LIST"
        # 单行/定界符探测：`rest = head[3:]` 后判 `q in rest` —— 判的是
        # 引号是否闭合，不是证据文本。源码里带 docstring/分隔符注释的，
        # 归 FORMAT。
        if kind == "DECIDE" and ("docstring" in line or "q in rest" in line
                                 or "startswith(q)" in line):
            return "FORMAT"
        # 前缀切片（x[:N]）通常就是格式探测
        if kind == "DIRECT" and "[: " not in line and "[:%d]" % cut not in line.replace(" ", ""):
            if '== b"' in line or "== b'" in line or "!= b\"" in line:
                return "FORMAT"
        if kind == "DIRECT":
            # 形如 x[:4] == b"..." / x[:2] != b"MZ"
            if any(t in line for t in ('== b"', "== b'", '!= b"', "!= b'")):
                return "FORMAT"
        return "EVIDENCE"

    ev, other = [], 0
    for p, ln, kind, nm, cut in found:
        try:
            lines = open(p, encoding="utf-8", errors="replace").read().split("\n")
        except Exception:                                  # noqa: BLE001
            lines = []
        c = classify(p, ln, kind, nm, cut, lines)
        if c == "EVIDENCE":
            ev.append((p, ln, kind, nm, cut))
        else:
            other += 1

    if not ev:
        print("未发现「证据文本截断后当判据」的写法")
        print("（另排除 %d 处格式/魔数判断与列表取值，它们不是证据截断）" % other)
        return 0
    print("%-28s %-6s %-7s %-18s %s" % ("文件", "行", "类型", "变量", "截断长度"))
    print("-" * 82)
    for p, ln, kind, nm, cut in sorted(ev):
        print("%-28s %-6d %-7s %-18s %s" % (os.path.basename(p), ln, kind, nm,
                                            ("-%d" % cut) if cut else "?"))
    print("\n共 %d 处证据截断（另排除 %d 处格式/列表）" % (len(ev), other))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
