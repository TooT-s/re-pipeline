#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""找出「先截断、再拿截断后的文本当判据」的位置 —— 含**跨过程**传播。

⚠ 这个脚本的第一版是错的方向，记录在此（2026-12-08）
-----------------------------------------------------
第一版只做单函数内的 AST 数据流，于是它在 `ops/` 上报了 "clean"。
拿**真实修复前的代码**（`git show 67a5744^:ops/triage-batch.py`）一测：

    未发现「证据文本截断后当判据」的写法

可那里明明有一个真实缺陷，而且它已造成过实际误判。原因是**跨过程**：

    def capa_failure_reason(rc, tail):        # ← 形参就叫 tail
        if "properly formatted capa rules" in tail:   # ← 判定发生在这里
    ...
    tail = (run.stderr or "")[-800:]           # ← 截断发生在 30 行外的调用方
    reason = capa_failure_reason(run.exit_code, tail)

单函数扫描看见的是「一个形参被匹配」和「另一个函数里一个局部变量被截断」，
两件毫无关系的事。**所以第一版的 clean 不是结论，是缺陷。**

这就是「阳性对照必须来自真代码」的硬版本：我一开始拿手写的复刻做对照，
它通过了；换成 git 历史里的真代码，它连一个都抓不到。
一个抓不到已知缺陷的尺子，它的 clean 与尺子坏了在证据上完全等价。

判据（三档，只有 EVIDENCE 是缺陷）
----------------------------------
  EVIDENCE  截断日志/报错后，拿它（含经形参传入）做 in / find / startswith /
            endswith / re.search / split 等判定  → 缺陷
  FORMAT    截断字节判魔数（b[:4] == b"\\x7fELF"）→ 截断本身就是被判对象
  LIST      argv[-1] 取列表末元素 → 与文本无关

用法: python tmp/scan_taplmatch.py [文件或目录...]
"""
import ast
import os
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

DECIDE_METHODS = {"find", "rfind", "index", "rindex", "count",
                  "startswith", "endswith", "split",
                  "search", "match", "fullmatch", "findall"}

TEXT_NAMES = ("stderr", "stdout", "out", "err", "log", "text", "msg",
              "tail", "raw", "output", "buf")


TEXT_TOKENS = ("stderr", "stdout", "output", "err", "log", "text", "msg",
               "tail", "raw", "buf", "line", "json", "content", "body",
               "resp", "response", "data", "out")


def _text_like(node, depth=0):
    """切片基对象是不是文本来源。

    为什么需要它（2026-12-08 实测）：`top = sorted(...)[:1]` 与
    `hub = top[0][0]` 在切片形状上与 `tail = stderr[-800:]` 无法区分，
    但前者是列表取值、后者是证据截断。形状判不出来，只能判来源。
    """
    if node is None or depth > 5:
        return False
    if isinstance(node, ast.Name):
        n = node.id.lower()
        return n in TEXT_TOKENS or any(
            t in n for t in TEXT_TOKENS if len(t) >= 4)
    if isinstance(node, ast.Attribute):
        a = node.attr.lower()
        return (a in TEXT_TOKENS or any(t in a for t in TEXT_TOKENS if len(t) >= 4)
                or _text_like(node.value, depth + 1))
    if isinstance(node, ast.BoolOp):
        return any(_text_like(v, depth + 1) for v in node.values)
    if isinstance(node, ast.Call):
        return _text_like(node.func, depth + 1)
    if isinstance(node, ast.Subscript):
        return _text_like(node.value, depth + 1)
    return False


def _slice(node, base=None):
    if not isinstance(node, ast.Subscript):
        return None
    sl = node.slice
    if hasattr(ast, "Index") and isinstance(sl, ast.Index):   # py3.8
        sl = sl.value
    if not isinstance(sl, ast.Slice):
        return None

    def bound(n):
        return isinstance(n, ast.Constant) or (
            isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub)
            and isinstance(n.operand, ast.Constant))

    if sl.lower is None and sl.upper is None:
        return None
    if not (bound(sl.lower) or bound(sl.upper)):
        return None
    # 双侧都有界（s[1:-1] / s[3:7]）是剥前缀后缀或取定长片段，长度由结构
    # 决定，不是「截断日志」。真实缺陷的形态是单侧：[-800:] / [:200]。
    if bound(sl.lower) and bound(sl.upper):
        return None
    # 单侧且下界非负（top[0][0]、argv[-1]、rows[3:]）是**按位取值**，
    # 与「文本被截掉一部分」无关。只有负下界 = 保留末尾 N 个，才是截断。
    lo_neg = (isinstance(sl.lower, ast.UnaryOp)
              and isinstance(sl.lower.op, ast.USub))
    if sl.upper is None and not lo_neg:
        return None
    # 必须是文本来源；列表取值/按位取值一律排除
    real_base = base if base is not None else node.value
    if not _text_like(real_base):
        return None
    # [:N] 只有 N 小（展示型截断）才算；大 N 是主动取样（如取前 4000 字节判魔数）
    if sl.lower is None and isinstance(sl.upper, ast.Constant):
        try:
            if int(sl.upper.value) >= 512:
                return None
        except (TypeError, ValueError):
            pass
    for b in (sl.lower, sl.upper):
        if isinstance(b, ast.UnaryOp) and isinstance(b.operand, ast.Constant):
            return int(b.operand.value)
        if isinstance(b, ast.Constant) and isinstance(b.value, int):
            return int(b.value)
    return 0


PRESERVE = {"lower", "upper", "strip", "rstrip", "lstrip", "replace",
            "decode", "encode", "split", "splitlines", "join", "format",
            "lstrip", "removeprefix", "removesuffix", "casefold", "expandtabs"}


def _preserves(value):
    """赋值右侧是否**保内容**（只是换个名字/降大小写/切片）。

    不保内容的：调用用户定义的函数。真实缺陷的调用方紧接着写

        reason = capa_failure_reason(run.exit_code, tail)
        kind = "rule_set" if "规则" in reason else ...

    `reason` 只可能是 "" 或函数里写死的定值消息，判定它不是判定截断文本。
    第一版把这条也算进来，报出 2 个假阳性 —— 记录在此，避免再犯。
    """
    if value is None:
        return False
    if isinstance(value, ast.Call):
        f = value.func
        return isinstance(f, ast.Attribute) and f.attr in PRESERVE
    return True


def _taint_from(fn, seeds):
    """函数内**不动点**传播：从 seeds 出发，凡赋值右侧引用了已污染名字，
    目标名一并污染。返回最终污染集合。

    为什么必须这样做（2026-12-08 实测）：真实缺陷里被调函数不是直接匹配
    形参，而是先派生两级：

        def capa_failure_reason(rc, tail):
            t   = tail or ""            # tail  -> t
            low = t.lower()             # t     -> low
            if "invalid rule set" in low:   # 判定发生在 low 上

    只查形参名本身会漏掉这一类，而它正是唯一一个已造成实际误判的缺陷。
    """
    tainted = set(seeds)
    changed = True
    while changed:
        changed = False
        for n in ast.walk(fn):
            if not isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                continue
            val = getattr(n, "value", None)
            if val is None:
                continue
            used = {x.id for x in ast.walk(val) if isinstance(x, ast.Name)}
            if not (used & tainted):
                continue
            if not _preserves(val):
                continue
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            for t in targets:
                for x in ast.walk(t):
                    if isinstance(x, ast.Name) and x.id not in tainted:
                        tainted.add(x.id)
                        changed = True
    return tainted


def _decides_on(node, names):
    """node 子树里，有没有对这些名字做判定型操作。"""
    hit = False
    for n in ast.walk(node):
        if isinstance(n, ast.Compare):
            for operand in [n.left] + list(n.comparators):
                if isinstance(operand, ast.Name) and operand.id in names:
                    hit = True
        if isinstance(n, ast.Call):
            fn = n.func
            meth = (fn.attr if isinstance(fn, ast.Attribute) else
                    fn.id if isinstance(fn, ast.Name) else None)
            if meth in DECIDE_METHODS:
                base = fn.value if isinstance(fn, ast.Attribute) else (
                    n.args[0] if n.args else None)
                if isinstance(base, ast.Name) and base.id in names:
                    hit = True
    return hit


def scan_source(src, label):
    """返回 [(行号, 类型, 变量/参数名, 截断长度, 说明)]"""
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return [(0, "PARSE", "-", 0, "解析失败: %s" % e)]

    # ---------- 1. 建函数表：形参名 -> 是否在函数体内被当判据 ----------
    funcs = {}
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        params = [a.arg for a in list(fn.args.args)
                  + list(fn.args.kwonlyargs)]
        decide_params = set()
        for p in params:
            reach = _taint_from(fn, {p}) - {p}
            # 必须真的「派生」过才收录：直接拿形参比较是普通用法
            # （字符串处理函数检查首尾字符），不是把截断证据当判据。
            if reach and _decides_on(fn, reach):
                decide_params.add(p)
        funcs[fn.name] = (params, decide_params)

    findings = []

    # ---------- 2. 单函数内：截断后直接判定 ----------
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        tainted = {}
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign):
                cut = _slice(n.value, n.value.value if isinstance(n.value, ast.Subscript) else n.value)
                if cut is None:
                    continue
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        tainted[t.id] = (n.lineno, cut)
        if not tainted:
            continue
        # 截断值再派生的局部变量算同一族（继承代表 cut 值用于报告）
        _cut = min(v[1] for v in tainted.values())
        for _n in _taint_from(fn, set(tainted)):
            if _n not in tainted:
                tainted[_n] = (0, _cut)
        for n in ast.walk(fn):
            # a) 直接判定
            if isinstance(n, ast.Compare):
                for operand in [n.left] + list(n.comparators):
                    if isinstance(operand, ast.Name) and operand.id in tainted:
                        ln, cut = tainted[operand.id]
                        findings.append((n.lineno, "DECIDE", operand.id, cut,
                                         "局部截断值直接判定"))
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
                if n.func.attr in DECIDE_METHODS:
                    base = n.func.value
                    if isinstance(base, ast.Name) and base.id in tainted:
                        ln, cut = tainted[base.id]
                        findings.append((n.lineno, "DECIDE", base.id, cut,
                                         "局部截断值 .%s()" % n.func.attr))
            # b) 跨过程：截断值作为实参传给「会判定该形参」的函数
            if isinstance(n, ast.Call):
                fname = (n.func.id if isinstance(n.func, ast.Name) else
                         n.func.attr if isinstance(n.func, ast.Attribute) else None)
                if fname not in funcs:
                    continue
                params, decide_params = funcs[fname]
                for i, a in enumerate(n.args):
                    if not (isinstance(a, ast.Name) and a.id in tainted):
                        continue
                    if i < len(params) and params[i] in decide_params:
                        ln, cut = tainted[a.id]
                        findings.append((
                            n.lineno, "CROSS", "%s->%s(%s)" % (a.id, fname, params[i]),
                            cut,
                            "截断%d字符后传给 %s 的形参 '%s'，该形参在函数体内被当判据"
                            % (cut, fname, params[i])))
    return findings


def classify(src, findings):
    lines = src.split("\n")
    out = []
    for ln, kind, name, cut, why in findings:
        line = lines[ln - 1] if 0 < ln <= len(lines) else ""
        if kind == "DECIDE" and name in ("argv", "args", "sys.argv"):
            continue                                    # LIST
        if any(t in line for t in ('== b"', "== b'", '!= b"', "!= b'")):
            continue                                    # FORMAT
        if "docstring" in line or "q in rest" in line:
            continue                                    # FORMAT
        if kind == "PARSE":
            out.append((ln, kind, name, cut, why))
            continue
        out.append((ln, kind, name, cut, why))
    return out


def main(argv):
    roots = argv or ["ops"]
    targets = []
    for root in roots:
        if os.path.isfile(root):
            targets.append(root)
        else:
            for dirpath, _, files in os.walk(root):
                for f in files:
                    if f.endswith(".py"):
                        targets.append(os.path.join(dirpath, f))

    total = 0
    for p in sorted(targets):
        try:
            src = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        res = classify(src, scan_source(src, p))
        res = [r for r in res if r[0] > 0]
        if not res:
            continue
        print("\n%s" % p)
        for ln, kind, name, cut, why in res:
            total += 1
            print("  %-5d %-7s %-34s %-6s %s" % (
                ln, kind, name, ("-%d" % cut) if cut else "-", why))
    if total == 0:
        print("未发现「证据文本截断后当判据」的写法（含跨过程）")
        return 0
    print("\n共 %d 处" % total)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
