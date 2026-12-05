# -*- coding: utf-8 -*-
"""_compare("ge") 对 expect=">=N" 调 float() 抛 ValueError -> 恒 False。
   这是 assert_count 的潜伏 bug: 之前靠 record() 显式 verdict 掩盖,
   加上"显式 pass 与比较矛盾即 fail"的守卫后暴露。"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\recli.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

old = '''def _compare(observed, expect, mode):
    try:
        if mode == "equal":
            return observed == expect
        if mode == "notequal":
            return observed != expect
        if mode == "contains":
            return expect in (observed if not isinstance(observed, str) else observed)
        if mode == "ge":
            return float(observed) >= float(expect)'''
new = '''def _compare(observed, expect, mode):
    try:
        if mode == "equal":
            return observed == expect
        if mode == "notequal":
            return observed != expect
        if mode == "contains":
            return expect in (observed if not isinstance(observed, str) else observed)
        if mode == "ge":
            # assert_count 把 expect 写成 ">=N"(给人看的形式), 而 float(">=1")
            # 抛 ValueError -> 恒 False。这个 bug 之前被 record() 的显式 verdict
            # 掩盖, 一旦加上"显式 pass 与比较矛盾即 fail"的守卫就会让所有
            # assert_count 都判 fail。这里剥掉前缀再比。
            e = str(expect).strip()
            if e.startswith(">="):
                e = e[2:].strip()
            elif e.startswith(">"):
                return float(observed) > float(e[1:].strip())
            return float(observed) >= float(e)'''
assert old in s
s = s.replace(old, new, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
