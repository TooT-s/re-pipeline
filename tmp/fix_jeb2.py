# -*- coding: utf-8 -*-
"""jeb F1 修复: --out 指向输入时拒绝写(含 samefile 穿透 junction/短名)。"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\jeb-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

# 1) 在 main 之前插入两个 helper
anchor = "def build_parser("
assert anchor in s
helper = '''def _same_file(a, b):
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
            if os.path.commonpath([os.path.abspath(out), os.path.abspath(d)]) == \\
                    os.path.abspath(d):
                return "--out 落在 JEB 工作/项目目录内 (%s) —— 会与该目录争用" % d
        except (ValueError, OSError):
            pass
    return None


'''
s = s.replace(anchor, helper + anchor, 1)

# 2) 在 decompile 写盘处加守卫(注意此处缩进是 12 空格 / 16 空格)
old = '''            if args.out and src:
                try:
                    with open(args.out, "w", encoding="utf-8", newline="\\n") as fh:
                        fh.write(src if src.endswith("\\n") else src + "\\n")
                    payload["output_file"] = args.out
                except OSError as exc:
                    ev.record("源码落盘", str(exc), "written", mode="equal", verdict="fail")'''
new = '''            if args.out and src:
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
                        with open(args.out, "w", encoding="utf-8", newline="\\n") as fh:
                            fh.write(src if src.endswith("\\n") else src + "\\n")
                        payload["output_file"] = args.out
                    except OSError as exc:
                        ev.record("源码落盘", str(exc), "written",
                                  mode="equal", verdict="fail")'''
assert old in s, "decompile out block not found"
s = s.replace(old, new, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK crlf=%s" % crlf)
