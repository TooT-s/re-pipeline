# -*- coding: utf-8 -*-
"""修 autopage 在野地址上乱映射导致的间歇性硬崩。

现象：同一命令连续三次，exit 分别是 -1073741819 / 0 / -1073741819 ——
非确定性崩溃 = 内存被踩，而不是某个固定函数。

根因在 `autopage`：只要发生未映射读写就 `mem_map(align_down(address), PAGE)`，
没有对地址做任何合理性检查。函数拿到垃圾指针（栈上未初始化值、被桩函数
返回 0 之后算出来的偏移）时，会请求映射 0x0、0xFFFFFFFFFFFFF000 之类的
地址：
  - `align_down(0)` = 0，映射 0 页会覆盖 unicorn 自己的低位结构；
  - 近 2^64 的地址 `lo + PAGE` 回绕，unicorn 内部算术溢出 -> 段错误。
Python 层 try/except 接不住这类崩溃。

修法：只允许在 [AUTOPAGE_LO, AUTOPAGE_HI) 内补页，且要求 lo+PAGE 不回绕。
"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
LIB = os.path.join(ROOT, "ops", "uc_batch_lib.py")
src = io.open(LIB, encoding="utf-8").read()

old = """    def autopage(uc_, access, address, size, value, _):
        if stop["autopages"] >= max_autopages:"""
new = """    def autopage(uc_, access, address, size, value, _):
        # 地址合理性：野指针（0 / 近 2^64）一律不补页，让 unicorn 正常报错。
        # 不设这道闸时 align_down(0)=0 会映射 0 页，align_down 近 2^64 会回绕，
        # 两者都能把 unicorn 内部结构踩掉 —— 表现为间歇性 0xC0000005，Python 接不住。
        if address < 0x10000 or address >= 0xF0000000:
            stop["wild_pages"] = stop.get("wild_pages", 0) + 1
            return False
        if stop["autopages"] >= max_autopages:"""
assert src.count(old) == 1, "autopage anchor=%d" % src.count(old)
src = src.replace(old, new)

# 暴露 wild_pages 计数
old2 = '    res["autopages"] = stop["autopages"]'
new2 = ('    res["autopages"] = stop["autopages"]\n'
        '    if stop.get("wild_pages"):\n'
        '        res["wild_pages"] = stop["wild_pages"]')
assert src.count(old2) == 1, "autopages res=%d" % src.count(old2)
src = src.replace(old2, new2)

io.open(LIB, "w", encoding="utf-8", newline="\n").write(src)
compile(src, LIB, "exec")
print("ok")
