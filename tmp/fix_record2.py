# -*- coding: utf-8 -*-
"""把"显式 verdict"与"纯 note"分成两个 mode。

上一版把 mode 默认值改成 "note", 结果 only_notes() 把**真实的显式 pass**
(如 `record("落盘数","3/3","全部落盘",verdict="pass")`) 也当成 note,
整条 envelope 降级成 partial(exit 2) —— 正向误判。

现在:
  · assert_note()                -> mode="note"    纯记录, 计入 only_notes
  · 显式 verdict 且未指定 mode    -> mode="recorded" 不可比较但**是**真断言
  · 缺省 verdict                 -> mode="equal"    按比较推导
only_notes() 只认 mode == "note"。
"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\recli.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

old = '''        if mode is None:
            mode = "note" if verdict is not None else "equal"'''
new = '''        if mode is None:
            # 显式 verdict: 这条是**真断言**, 只是期望值不可比较(常是中文说明),
            # 用 "recorded"; 不能写 "note", 否则 only_notes() 会把整条
            # envelope 降级成 partial, 把真实的 pass 误报成"没验完"。
            mode = "recorded" if verdict is not None else "equal"'''
assert old in s
s = s.replace(old, new, 1)

old2 = '''        # (mode="note"/"not-applicable" 是纯记录, 没有真值可比, 不适用此规则)
        if verdict == "pass" and mode not in ("note", "not-applicable"):'''
new2 = '''        # (note/recorded/not-applicable 没有可比较的真值对, 不适用此规则)
        if verdict == "pass" and mode not in ("note", "recorded", "not-applicable"):'''
assert old2 in s
s = s.replace(old2, new2, 1)

old3 = '''        """整条 envelope 是否只有 note 型断言(= 什么都没真验)。"""
        return bool(self._assertions) and all(
            a.get("mode") == "note" for a in self._assertions)'''
new3 = '''        """整条 envelope 是否只有 assert_note 型断言(= 什么都没真验)。

        只认 mode == "note" —— "recorded"(显式 verdict) 与 "not-applicable"
        都是真断言, 不能算进"没验"。
        """
        return bool(self._assertions) and all(
            a.get("mode") == "note" for a in self._assertions)'''
assert old3 in s
s = s.replace(old3, new3, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
