# -*- coding: utf-8 -*-
"""expect 是字符串 "[]"、observed 是 list -> equal 永不成立。改用 len(missing)==0。"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\ida-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")
old = '''                    missing = sorted(want - got)
                    ev.record("改名后读回缺失项", missing, "[]", mode="equal",
                              verdict="pass" if want and not missing else "fail")'''
new = '''                    missing = sorted(want - got)
                    # 不要拿 list 去和字符串 "[]" 比 equal(永不成立)。
                    # 判据是"缺失项个数 == 0 且至少请求过一项"。
                    ev.assert_eq(len(missing), 0,
                                 "改名后读回无缺失项 (缺 %s)" % (missing or "-"))
                    ev.assert_nonempty(want, "至少有一项改名被请求")'''
assert old in s
s = s.replace(old, new, 1)
if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
