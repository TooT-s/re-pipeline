# -*- coding: utf-8 -*-
"""审计 F-03(recli) + F-01(空断言) 修复。"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\recli.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

# 1) record(): 未知 verdict 字符串 fail-open -> 归一化, 不认识就 fail-closed
old = '''    def record(self, claim, observed, expect, mode="equal", verdict=None):
        """记一条断言。verdict 不给就按 mode 推。"""
        if verdict is None:
            verdict = "pass" if _compare(observed, expect, mode) else "fail"'''
new = '''    # 合法的 verdict 三态。审计 F-03(agent-20/agent-21 独立命中):
    # 旧实现把调用方传进来的任意字符串原样存下, 而 `verdict` 属性只查
    # `"fail" in vs` / `"unknown" in vs` —— 于是 "FAIL"(大写)/"Failed"/
    # "error" 这类值既不算 fail 也不算 unknown, 直接落进最后的 `return "pass"`,
    # 把失败报成通过。revidence.ps1:194 是同源的同一个病。
    # 修法: 入口处归一化; 不认识的判定**不能**被当成通过, 一律降级为 unknown
    # (partial/exit 2), 让"看不懂"和"验过了"在数据上分开。
    _LEGAL_VERDICT = ("pass", "fail", "partial", "unknown", "error")

    def record(self, claim, observed, expect, mode="equal", verdict=None):
        """记一条断言。verdict 不给就按 mode 推。"""
        if verdict is None:
            verdict = "pass" if _compare(observed, expect, mode) else "fail"
        else:
            v = str(verdict).strip()
            low = v.lower()
            if low.startswith("pass") or low in ("ok", "true", "yes"):
                verdict = "pass"
            elif low.startswith("fail") or low in ("error", "no", "false"):
                verdict = "fail"
            elif low.startswith(("unknown", "unk", "partial", "partial")):
                verdict = "unknown"
            else:
                # 不认识 -> 不能当通过
                verdict = "unknown"
                claim = "%s [未识别判定 %r 已降级为 unknown]" % (claim, v)'''
assert old in s, "record not found"
s = s.replace(old, new, 1)

# 2) verdict 属性: 显式 error 也算 fail
old2 = '''    def verdict(self):
        vs = [a["verdict"] for a in self._assertions]
        if "fail" in vs:
            return "fail"'''
new2 = '''    def verdict(self):
        vs = [a["verdict"] for a in self._assertions]
        if "fail" in vs or "error" in vs:
            return "fail"'''
assert old2 in s
s = s.replace(old2, new2, 1)

# 3) assert_note 加用途守卫: 默认不参与判定, 但**必须显式标明是纯记录**
old3 = '''    def assert_note(self, claim, observed):
        """纯记录，恒 pass —— 用于记录耗时/版本这类不需要判定的观测。"""
        return self.record(claim, observed, observed, mode="equal", verdict="pass")'''
new3 = '''    def assert_note(self, claim, observed):
        """纯记录，恒 pass —— **只**用于记录耗时/版本这类"没有真值可判"的观测。

        审计 F-02(agent-19/agent-20/agent-21 三份报告独立命中): 这个恒 pass 的
        便捷函数被当成"验证"用了 —— ghidra 的 xrefs/script、ida 的五个动词、
        jadx 的 plugins 都只调 assert_note, 于是空 payload `{}` 也判 pass/exit 0。
        判据不是判据, 结论就是假的。

        修法不是删掉它(耗时确实没法判真假), 而是把"这只是记录"写进 mode 与
        claim, 并在 verdict 聚合时**不计入证据强度**: 一条 envelope 里若
        **只有** note 型断言, 等价于没验 —— 落 partial 而不是 pass。
        """
        return self.record(claim, observed, observed, mode="note", verdict="pass")

    def only_notes(self):
        """整条 envelope 是否只有 note 型断言(= 什么都没真验)。"""
        return bool(self._assertions) and all(
            a.get("mode") == "note" for a in self._assertions)'''
assert old3 in s
s = s.replace(old3, new3, 1)

# 4) verdict 属性: 只有 note 时 => partial
old4 = '''        if "unknown" in vs:
            return "partial"
        return "pass"'''
new4 = '''        if "unknown" in vs:
            return "partial"
        # 只有 note 型断言(纯记录)= 什么都没判定, 不能算 pass
        if self.only_notes():
            return "partial"
        return "pass"'''
assert old4 in s
s = s.replace(old4, new4, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK crlf=%s" % crlf)
