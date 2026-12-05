# -*- coding: utf-8 -*-
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\ida-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

old = '''                ok_n = sum(1 for r in renames if r.get("ok"))
                ev.record("改名命中率", "%d/%d" % (ok_n, len(renames)),
                          "全部命中", verdict="pass" if ok_n == len(renames) else "fail")'''
new = '''                ok_n = sum(1 for r in renames if r.get("ok"))
                # 用 ge 表达"命中数 >= 请求数", 不要拿 "3/3" 去和 "全部命中" 比 equal——
                # 那等于给 record 一个自相矛盾的 (observed, expect) 组合,
                # 会被"显式 pass 与比较矛盾"的守卫正确地判成 fail。
                ev.record("改名命中数", ok_n, ">=%d" % len(renames), mode="ge",
                          verdict="pass" if ok_n == len(renames) else "fail")'''
assert old in s
s = s.replace(old, new, 1)

old2 = '''                    ev.record("改名后读回一致", sorted(want & got),
                              sorted(want),
                              verdict="pass" if want and want <= got else "fail")'''
new2 = '''                    missing = sorted(want - got)
                    ev.record("改名后读回缺失项", missing, "[]", mode="equal",
                              verdict="pass" if want and not missing else "fail")'''
assert old2 in s
s = s.replace(old2, new2, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
