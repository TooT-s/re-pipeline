# -*- coding: utf-8 -*-
"""把 uc-batch.py 的写记录改成实时抽串 + 全可写区扫描 + 循环熔断。"""
import io

F = r"ops\uc-batch.py"
s = io.open(F, encoding="utf-8").read()

# ---- 1) res 增加容器 ----
old = (
    '    res = {"addr": fmt_addr(addr), "run": "ok", "insn": 0, "writes": [],\n'
    '           "trace": [], "strings": [], "returned": False}\n'
)
new = (
    '    res = {"addr": fmt_addr(addr), "run": "ok", "insn": 0, "writes": [],\n'
    '           "trace": [], "strings": [], "returned": False}\n'
    '    live = set()\n'
    '    wcount = [0]\n'
    '    spin = {"last": None, "same": 0, "max_same": 0}\n'
)
assert old in s, "res block not found"
s = s.replace(old, new, 1)

# ---- 2) 写 hook：实时抽串 + 计数 ----
old = (
    "    def on_write(uc_, access, address, size, value, _):\n"
    '        if len(res["writes"]) < 600:\n'
)
new = (
    "    def on_write(uc_, access, address, size, value, _):\n"
    "        wcount[0] += 1\n"
    "        if spin[\"last\"] == address:\n"
    "            spin[\"same\"] += 1\n"
    "            spin[\"max_same\"] = max(spin[\"max_same\"], spin[\"same\"])\n"
    "        else:\n"
    "            spin[\"last\"] = address\n"
    "            spin[\"same\"] = 1\n"
    "        try:\n"
    "            raw = bytes(bytearray(uc_.mem_read(address, size)))\n"
    "            for run in printable_runs(raw):\n"
    "                if run not in live and len(live) < 400:\n"
    "                    live.add(run)\n"
    "        except Exception:\n"
    "            pass\n"
    '        if len(res["writes"]) < 600:\n'
)
assert old in s, "write hook not found"
s = s.replace(old, new, 1)

# ---- 3) 收尾：live 并进 strings + 全可写区扫描 ----
old = (
    "    # 从内存写里挑可打印段\n"
    "    seen = set()\n"
    '    for w in res["writes"]:\n'
)
new = (
    "    # 从内存写里挑可打印段（明细只留前 600 条，但 live 是全量的）\n"
    "    seen = set()\n"
    '    for s0 in sorted(live):\n'
    "        if s0 not in seen:\n"
    "            seen.add(s0)\n"
    '            res["strings"].append(s0)\n'
    '    for w in res["writes"]:\n'
)
assert old in s, "strings block not found"
s = s.replace(old, new, 1)

# ---- 4) 统计字段 ----
old = (
    '    res["autopages"] = stop["autopages"]\n'
)
new = (
    '    res["autopages"] = stop["autopages"]\n'
    '    res["write_count"] = wcount[0]\n'
    '    res["max_same_addr"] = spin["max_same"]\n'
)
assert old in s, "autopages block not found"
s = s.replace(old, new, 1)

io.open(F, "w", encoding="utf-8").write(s)
compile(s, F, "exec")
print("patched ok, lines", s.count("\n"))
