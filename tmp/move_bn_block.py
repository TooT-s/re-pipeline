import io, re

P = "ops/bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()

start_mark = "    # \u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\n    # \u5199\u4fa7\u516d\u539f\u8bed"
end_mark = '    if mode == "report":\n'

i = s.find(start_mark)
assert i > 0, "start not found"
j = s.find(end_mark, i)
assert j > i, "end not found"
block = s[i:j]

# 从原位置摘掉
s2 = s[:i] + s[j:]

# 插到 func = _resolve 之前
anchor = "    func = _resolve(bv, target)\n    payload[\"ea\"] = func.start if func else None"
assert anchor in s2, "anchor not found"
k = s2.find(anchor)
assert k > 0
s2 = s2[:k] + block + s2[k:]

io.open(P, "w", encoding="utf-8", newline="").write(s2)
print("moved block of", block.count("\n"), "lines; total:", s2.count("\n") + 1)
