# -*- coding: utf-8 -*-
"""修 bn-batch._safe_filename 的两个残留缺陷。

1) **地址后缀只用低 32 位** (`ea & 0xFFFFFFFF`)。
   0x140001000 与 0x180001000 的低 32 位都是 0x00001000 —— 在"同一镜像里
   多个 section 基址相差 0x40000000"的常见 PE 布局下(如 .text 与 .textbss
   或 32/64 混合视图), 两个不同函数会拿到同名文件, 后写覆盖前写。
   改用**完整地址**十六进制, 不再掩码。
2) **长名双重拼后缀**: len>80 时先 `"%s_%08x" % (safe[:60], ea)` 拼一次,
   末尾又无条件拼一次, 得到 `name_00001000_00001000` —— 冗余且把可用长度
   从 72 吃成 64。改为只在末尾拼一次, 长名走更短的截断长度。
3) Windows 保留设备名(CON/PRN/AUX/NUL/COM1-9/LPT1-9)即使拼了后缀也安全,
   因为后缀保证不是裸保留名; 但 `safe` 为空时 `sub_%x` 兜底已覆盖,
   这里显式记一条注释以免后人"优化"掉。
"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

old = '''    raw = name or ("sub_%x" % ea)
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", raw)
    safe = re.sub(r"_{3,}", "__", safe).strip("_.") or ("sub_%x" % ea)
    if len(safe) > 80:
        safe = "%s_%08x" % (safe[:60], ea & 0xFFFFFFFF)
    # 审计 F-BN-02(high): 清洗是**多对一**的, `operator<<` / `operator>>` /
    # `operator&&` 全都塌成 `operator`, 于是 batch 落盘时后一个静默覆盖前一个,
    # 而 evaluate 里"落盘数 == 反编译数"的断言查的是自己的计数器, 掩盖了丢失。
    # 无条件拼地址后缀: 同名不同址必不同名, 同址必同名(幂等)。
    return "%s_%08x" % (safe[:72], ea & 0xFFFFFFFF)'''

new = '''    raw = name or ("sub_%x" % ea)
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", raw)
    safe = re.sub(r"_{3,}", "__", safe).strip("_.") or ("sub_%x" % ea)
    # 审计 F-BN-02(high): 清洗是**多对一**的, `operator<<` / `operator>>` /
    # `operator&&` 全都塌成 `operator`, 于是 batch 落盘时后一个静默覆盖前一个,
    # 而 evaluate 里"落盘数 == 反编译数"的断言查的是自己的计数器, 掩盖了丢失。
    # 无条件拼地址后缀: 同名不同址必不同名, 同址必同名(幂等)。
    #
    # 后缀必须用**完整地址**, 不能 `ea & 0xFFFFFFFF`: 0x140001000 与 0x180001000
    # 低 32 位同为 0x00001000, 在"镜像里多段基址相差 0x40000000"的常见 PE 布局下
    # 两个不同函数会撞名并静默覆盖。长度上 16 位 hex 只比 8 位多 8 字符,
    # 换掉全部碰撞风险, 值得。
    #
    # 也不再"长名先拼一次后缀、末尾再拼一次" —— 那会得到
    # `name_00001000_00001000`, 白吃 9 个字符长度。只在末尾拼一次。
    # 拼后缀后不可能再是 Windows 保留设备名(CON/PRN/AUX/NUL/COM1-9/LPT1-9),
    # 所以不需要额外的保留名白名单。
    suffix = "%x" % (ea if ea >= 0 else -ea)
    keep = max(24, 72 - len(suffix))
    return "%s_%s" % (safe[:keep], suffix)'''

assert old in s, "_safe_filename body not found"
s = s.replace(old, new, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
