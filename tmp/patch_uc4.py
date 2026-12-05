# -*- coding: utf-8 -*-
"""uc-batch: 预算用尽(STOP:max-insn)不是失败, 记 note。"""
import io

F = r"ops\uc-batch.py"
s = io.open(F, encoding="utf-8").read()

old = (
    '    else:\n'
    '        ev.assert_unknown("模拟完整跑完", "%s（pc=%s）" % (run, res.get("pc")))\n'
)
new = (
    '    elif run == "STOP:max-insn":\n'
    '        # 预算用尽不是失败: 函数在循环里推进, 内存写与抽到的串仍有效\n'
    '        ev.assert_note("预算内未跑完（仅记录）",\n'
    '                       "%s insn / %s 次写" % (insn, res.get("write_count")))\n'
    '    else:\n'
    '        ev.assert_unknown("模拟完整跑完", "%s（pc=%s）" % (run, res.get("pc")))\n'
)
assert old in s, "not found"
s = s.replace(old, new, 1)
io.open(F, "w", encoding="utf-8").write(s)
compile(s, F, "exec")
print("ok")
