import io

P = "ops/bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
lines = s.split("\n")

# 用行内容定位，不用字符画定位（字符画长度容易数错）
start_idx = None
for i, ln in enumerate(lines):
    if "写侧六原语" in ln:
        start_idx = i - 1          # 上一行是那条 ═ 分隔线
        break
assert start_idx is not None, "写侧六原语 not found"
assert "═" in lines[start_idx], "start line is not a divider"

end_idx = None
for j in range(start_idx, len(lines)):
    if lines[j].strip() == 'if mode == "report":':
        end_idx = j
        break
assert end_idx is not None, "report anchor not found"

block = lines[start_idx:end_idx]
rest = lines[:start_idx] + lines[end_idx:]

# 找插入点：第一个 func = _resolve(bv, target)（原文那个，在新块之前）
ins_at = None
for j in range(0, len(rest)):
    if rest[j].startswith('    func = _resolve(bv, target)'):
        ins_at = j
        break
assert ins_at is not None, "func = _resolve anchor not found"

out = rest[:ins_at] + block + rest[ins_at:]
io.open(P, "w", encoding="utf-8", newline="").write("\n".join(out))
print("moved", len(block), "lines; total:", len(out))
