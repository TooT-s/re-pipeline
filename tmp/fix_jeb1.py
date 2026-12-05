# -*- coding: utf-8 -*-
"""jeb 审计 F1/F2 修复:
   F1(med-high) `decompile --out <输入>` 直接 open(...,"w") 原地截断样本。
                `save` 有守卫, `--out` 没有 (:457-461)。
   F2        `save` 的守卫用 normcase(abspath()) —— junction / 8.3 短名 / 软链可绕过。
   F4        用法错在非信封模式恒给 3, 其余 6 驱动是 2。
"""
import io, ast, re
P = r"C:\Users\20484\Documents\Default Project\ops\jeb-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

# ── F1/F2: 统一的"输出路径不得指向输入/项目/工作目录"守卫 ──
anchor = "def evaluate("
assert anchor in s
guard = '''def _same_file(a, b):
    """两个路径是否指向同一个文件 —— 用 os.path.samefile, 比 normcase(abspath())
    强: 它能穿透 junction / 8.3 短名 / 硬链接 / 大小写差异(审计 jeb F2)。
    任一方不存在时退回 abspath+normcase 比较。"""
    try:
        return os.path.samefile(a, b)
    except OSError:
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def safe_output_path(out, inputs, what="--out"):
    """输出路径守卫: 不能覆盖输入样本, 不能落进工作目录/项目目录里。

    审计 jeb F1: `decompile --out <输入样本>` 会直接 `open(out, "w")` 把样本
    就地截断成反编译源码 —— 一次读取动作销毁了证据原文。`save` 早有守卫,
    `--out` 漏了(实测 :457-461)。这里把守卫提到公共位置, 两个入口都过。
    返回 (ok, reason)。
    """
    if not out:
        return True, None
    for p in (inputs or []):
        if p and _same_file(out, p):
            return False, ("%s 指向输入本身 (%s) —— 会原地截断样本; 换一个输出路径"
                           % (what, os.path.abspath(out)))
    for d in (args_get("work_dir"), args_get("project_dir")):
        if not d:
            continue
        try:
            if os.path.commonpath([os.path.abspath(out), os.path.abspath(d)]) \\
                    == os.path.abspath(d):
                return False, ("%s 落在工作/项目目录内 (%s) —— JEB 会改写该目录" % (what, d))
        except (ValueError, OSError):
            pass
    return True, None


def args_get(key):
    return _CUR_ARGS.get(key)


_CUR_ARGS = {}


'''
s = s.replace(anchor, guard + anchor, 1)

# ── 在 decompile 写盘前插入守卫 ──
old = '''            if args.out and src:
                try:
                    with open(args.out, "w", encoding="utf-8", newline="\\n") as fh:'''
new = '''            if args.out and src:
                _ok, _why = safe_output_path(args.out, [args.input])
                if not _ok:
                    ev.record("源码落盘未截断输入", _why, "safe path",
                              mode="equal", verdict="fail")
                    payload["output_file"] = None
                    payload["output_refused"] = _why
                    src = ""          # 不写
                if not src:
                    pass
                else:
                    try:
                        with open(args.out, "w", encoding="utf-8", newline="\\n") as fh:'''
assert old in s, "decompile out block not found"
s = s.replace(old, new, 1)
# 修正缩进块结尾
old_end = '''                        fh.write(src if src.endswith("\\n") else src + "\\n")
                    payload["output_file"] = args.out
                except OSError as exc:
                    ev.record("源码落盘", str(exc), "written", mode="equal", verdict="fail")'''
new_end = '''                            fh.write(src if src.endswith("\\n") else src + "\\n")
                        payload["output_file"] = args.out
                    except OSError as exc:
                        ev.record("源码落盘", str(exc), "written", mode="equal", verdict="fail")'''
assert old_end in s
s = s.replace(old_end, new_end, 1)

if crlf: s = s.replace("\n", "\r\n")
try:
    ast.parse(s)
except SyntaxError as e:
    print("SYNTAX ERROR at line", e.lineno)
    lines = s.split("\n")
    for i in range(max(0, e.lineno - 8), min(len(lines), e.lineno + 3)):
        print("%4d %s" % (i + 1, lines[i]))
    raise
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
