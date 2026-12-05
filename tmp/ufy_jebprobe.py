# -*- coding: utf-8 -*-
"""Jython2 中 byte-str 与 Java unicode 拼接会按 ascii 解码而炸：
   "未找到: " + t   ->  UnicodeDecodeError: 'ascii'
修法：所有**含非 ASCII 字符**的字符串字面量统一加 u 前缀（Python 2 unicode 字面量）。
同时保证文件仍有 coding 声明、且 json.dumps 已 ensure_ascii=True。
"""
import io
import re

P = "ops/jebdriver/JebProbe.py"
raw = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in raw
s = raw.replace("\r\n", "\n") if crlf else raw

# 只处理普通双引号字面量（不动三引号/注释）。用简单状态机逐字符扫描。
out = []
i = 0
n = len(s)
converted = 0
while i < n:
    c = s[i]
    # 三引号
    if s.startswith('"""', i) or s.startswith("'''", i):
        q = s[i:i + 3]
        j = s.find(q, i + 3)
        j = n if j < 0 else j + 3
        out.append(s[i:j])
        i = j
        continue
    # 注释到行尾
    if c == "#":
        j = s.find("\n", i)
        j = n if j < 0 else j
        out.append(s[i:j])
        i = j
        continue
    # 字符串
    if c in "\"'":
        q = c
        j = i + 1
        buf = []
        while j < n:
            if s[j] == "\\":
                buf.append(s[j:j + 2])
                j += 2
                continue
            if s[j] == q:
                break
            buf.append(s[j])
            j += 1
        body = "".join(buf)
        lit = s[i:j + 1]
        # 前缀检测：前面紧邻的是 r/b/u/U 就跳过
        prev = out[-1][-1] if out else ""
        prefixed = prev in "rRbBuU" and (len(out) > 1 and not (len(out[-1]) > 1 and out[-1][-2].isalnum()))
        has_nonascii = any(ord(ch) > 127 for ch in body)
        if has_nonascii and not prefixed:
            out.append("u" + lit)
            converted += 1
        else:
            out.append(lit)
        i = j + 1
        continue
    out.append(c)
    i += 1

s2 = "".join(out)
print("converted literals:", converted)
print("still byte-str concat risk:", len(re.findall(r'"\s*\+\s*\w|\w\s*\+\s*"[^"]*[^\x00-\x7f]', s2)))

out_txt = s2.replace("\n", "\r\n") if crlf else s2
io.open(P, "w", encoding="utf-8", newline="").write(out_txt)
print("ok crlf=%s" % crlf)
