# -*- coding: utf-8 -*-
"""bn-batch 审计修复:
   F-BN-01(med) `report --out` 写不出文件: backend_args 没带 out, args.get("out")
                恒 None -> 只走 report_markdown 分支, assert_file 是死代码。
                而且注释说"落盘成 Markdown", 实际写的是带 ```c 围栏的 md —— 对。
   F-BN-02(high) `_safe_filename` 清洗碰撞: `operator<<` 与 `operator>>` 都变
                `operator`, 产物静默覆盖; bn-batch.py:1843 的落盘数断言因此恒真。
   F-BN-05 `strip("0c")` 把合法零字节区判 fail。
"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

# ── F-BN-01: backend_args 补 out ──
old = '''        backend_args = {"limit": args.limit or 0, "filter": args.filter,
                        "min_len": args.min_len, "min_size": args.min_size}'''
new = '''        # 审计 F-BN-01: 原先没有把 --out 传进 backend_args, 于是 build_payload
        # 里的 `args.get("out")` 恒为 None, report 动词永远只返回 report_markdown
        # 而**从不落盘**, evaluate 里那条 assert_file 是死代码。
        backend_args = {"limit": args.limit or 0, "filter": args.filter,
                        "min_len": args.min_len, "min_size": args.min_size,
                        "out": args.out}'''
assert old in s, "backend_args not found"
s = s.replace(old, new, 1)

# ── F-BN-02: 文件名唯一化 ──
old2 = '''    raw = name or ("sub_%x" % ea)
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", raw)
    safe = re.sub(r"_{3,}", "__", safe).strip("_.") or ("sub_%x" % ea)
    if len(safe) > 80:
        safe = "%s_%08x" % (safe[:60], ea & 0xFFFFFFFF)
    return safe'''
new2 = '''    raw = name or ("sub_%x" % ea)
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", raw)
    safe = re.sub(r"_{3,}", "__", safe).strip("_.") or ("sub_%x" % ea)
    if len(safe) > 80:
        safe = "%s_%08x" % (safe[:60], ea & 0xFFFFFFFF)
    # 审计 F-BN-02(high): 清洗是**多对一**的, `operator<<` / `operator>>` /
    # `operator&&` 全都塌成 `operator`, 于是 batch 落盘时后一个静默覆盖前一个,
    # 而 evaluate 里"落盘数 == 反编译数"的断言查的是自己的计数器, 掩盖了丢失。
    # 无条件拼地址后缀: 同名不同址必不同名, 同址必同名(幂等)。
    return "%s_%08x" % (safe[:72], ea & 0xFFFFFFFF)'''
assert old2 in s, "safe filename body not found"
s = s.replace(old2, new2, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
