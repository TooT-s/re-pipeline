# -*- coding: utf-8 -*-
"""修 recli.record: 显式 verdict= 时不应再拿默认 mode="equal" 去比。

我在上一步给 record() 加了"显式 pass 与比较结果矛盾 -> fail"的守卫,
但它对**114 处既有调用**造成假红: 那些调用长这样

    ev.record("落盘数", "%d/%d" % (n, m), "全部落盘", verdict="pass" if ...)

第三个参数是给人读的中文说明, 不是可比较的期望值。mode 走默认 "equal"
时 `"1/1" == "全部落盘"` 恒假, 于是守卫把正确结论翻成 fail。

正确语义: verdict 由调用方**直接给定**时, mode 只描述"这条断言的性质",
不存在可比较的真值对; 只有当 verdict 缺省(由 mode 推导)时 mode 才有意义。
所以把 mode 默认改成 None:
    · verdict 给了  -> mode 默认 "note"      (纯记录, 不参与比较)
    · verdict 没给  -> mode 默认 "equal"     (按比较结果推导, 保持原行为)
"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\recli.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

old = '''    def record(self, claim, observed, expect, mode="equal", verdict=None):
        """记一条断言。verdict 不给就按 mode 推。"""
        if verdict is None:'''
new = '''    def record(self, claim, observed, expect, mode=None, verdict=None):
        """记一条断言。verdict 不给就按 mode 推。

        `mode` 默认值必须是 None(自适应), 不能写死 "equal" —— 全仓 146 处
        record() 调用里 114 处直接给 verdict=, 第三个参数是给人读的中文说明
        (如 "全部落盘"), 拿它跟 "3/3" 做 equal 比较恒假。显式 verdict 时
        mode 取 "note"(纯记录), 缺省 verdict 时才按 "equal" 比较推导。
        """
        if mode is None:
            mode = "note" if verdict is not None else "equal"
        if verdict is None:'''
assert old in s, "record signature not found"
s = s.replace(old, new, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
