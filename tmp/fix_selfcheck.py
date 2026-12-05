# -*- coding: utf-8 -*-
"""审计 F-02(cli_backends): VERBS 正则 `^VERBS\\s*=\\s*\\(([^)]*)\\)` 会被
   **注释里的英文右括号**截断 —— jeb-batch.py 的
   `# ── 代码面(需下钻 ICodeUnit) ──` 正好在元组中段, 于是只解析出 9 个动词
   (实际 30 个), 制造 21 条假阳性 missing/extra, 而 consistent 又不含
   extra_in_driver, 整张表看着"绿"。

   改用 ast 解析: 只认模块顶层的 `VERBS = (...)` 赋值, 取其中的字符串常量。
   注释与字符串里的括号从此不可能干扰。
"""
import io, ast as _ast
P = r"C:\Users\20484\Documents\Default Project\ops\cli_backends.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

old = '''        declared = sorted(spec["verbs"])
        m = re.search(r"^VERBS\\s*=\\s*\\(([^)]*)\\)", src, re.MULTILINE)
        if m:
            actual = re.findall(r'"([^"]+)"', m.group(1))
            entry["missing_in_driver"] = sorted(set(declared) - set(actual))
            entry["extra_in_driver"] = sorted(set(actual) - set(declared))
        else:
            entry["missing_in_driver"] = None
            entry["extra_in_driver"] = None
            entry["verbs_note"] = "VERBS tuple not found in driver source"'''
new = '''        declared = sorted(spec["verbs"])
        actual = _driver_verbs(src)
        if actual is not None:
            entry["missing_in_driver"] = sorted(set(declared) - set(actual))
            entry["extra_in_driver"] = sorted(set(actual) - set(declared))
        else:
            entry["missing_in_driver"] = None
            entry["extra_in_driver"] = None
            entry["verbs_note"] = "VERBS tuple not found in driver source"'''
assert old in s, "selfcheck verbs block not found"
s = s.replace(old, new, 1)

# extra_in_driver 必须参与 consistent 判定
old2 = '''        entry["consistent"] = (not entry.get("missing_in_driver")
                               and not entry["flags_missing_in_driver"])'''
new2 = '''        # 双向都要一致: 注册表少声明(missing) 与 驱动多出未声明(extra) 都是漂移。
        # 旧实现漏了 extra_in_driver, 于是"驱动有 30 个动词但注册表只记 9 个"
        # 这样的严重不同步仍然报 consistent=True。
        entry["consistent"] = (not entry.get("missing_in_driver")
                               and not entry.get("extra_in_driver")
                               and not entry["flags_missing_in_driver"])'''
assert old2 in s
s = s.replace(old2, new2, 1)

# 插入 _driver_verbs helper (放在 selfcheck 之前)
anchor = "def selfcheck():"
helper = '''def _driver_verbs(src):
    """从驱动源码里取出模块顶层 `VERBS = (...)` 的字符串常量列表。

    为什么不用正则: 审计 F-02 指出 `^VERBS\\s*=\\s*\\(([^)]*)\\)` 会被
    **注释里的英文右括号**截断 —— jeb-batch.py 的 VERBS 元组中段有一行
    `# ── 代码面(需下钻 ICodeUnit) ──`, 于是只解析出 9 个动词(实际 30 个),
    制造 21 条假阳性, 让 selfcheck 这张"体检表"本身不可信。
    ast 只认真正的语法结构, 注释不参与。
    """
    try:
        tree = _ast.parse(src)
    except SyntaxError:
        return None
    for node in tree.body:
        if not isinstance(node, _ast.Assign):
            continue
        names = [t.id for t in node.targets if isinstance(t, _ast.Name)]
        if "VERBS" not in names:
            continue
        if isinstance(node.value, (_ast.Tuple, _ast.List)):
            out = []
            for el in node.value.elts:
                if isinstance(el, _ast.Constant) and isinstance(el.value, str):
                    out.append(el.value)
            return out
    return None


'''
assert anchor in s
s = s.replace(anchor, helper + anchor, 1)

# cli_backends 顶部需要一个 `import ast as _ast` (若没有)
if "_ast" not in s.split("def ")[0]:
    # 在 import re 后加
    if "import re\n" in s:
        s = s.replace("import re\n", "import re\nimport ast as _ast\n", 1)
    else:
        raise SystemExit("no `import re` anchor for adding ast")

if crlf: s = s.replace("\n", "\r\n")
_ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
