# -*- coding: utf-8 -*-
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\recli.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

# A) 显式 pass 但比较不成立 -> 判 fail(判据自相矛盾不能当通过)
old = '''            else:
                # 不认识 -> 不能当通过
                verdict = "unknown"
                claim = "%s [未识别判定 %r 已降级为 unknown]" % (claim, v)'''
new = '''            else:
                # 不认识 -> 不能当通过
                verdict = "unknown"
                claim = "%s [未识别判定 %r 已降级为 unknown]" % (claim, v)
        # 显式 pass 与 mode 比较结果矛盾 -> 判据自相矛盾, 不能当通过。
        # (mode="note"/"not-applicable" 是纯记录, 没有真值可比, 不适用此规则)
        if verdict == "pass" and mode not in ("note", "not-applicable"):
            if not _compare(observed, expect, mode):
                verdict = "fail"
                claim = "%s [显式 pass 与 %s 比较结果矛盾]" % (claim, mode)'''
assert old in s
s = s.replace(old, new, 1)

# B) assert_not_applicable 用独立 mode, 不参与 only_notes 的 partial 降级
old2 = '''        return self.record(claim, why, "not applicable", mode="note", verdict="pass")'''
new2 = '''        return self.record(claim, why, "not applicable",
                           mode="not-applicable", verdict="pass")'''
assert old2 in s
s = s.replace(old2, new2, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
