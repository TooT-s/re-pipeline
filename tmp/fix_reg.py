import io, re

P = "ops/cli_backends.py"
s = io.open(P, encoding="utf-8", newline="").read()

# 1) note 更新
old_note = '''        "note": ("Binary Ninja headless; 14 verbs; ~4 ms/function marginal after a 12.6 s load; "
                 "xrefs/callers/callees \u8d70 BinaryView(bv.get_code_refs / "
                 "get_code_refs_from, \u4e24\u8005\u5f62\u72b6\u4e0d\u5bf9\u79f0: \u524d\u8005\u7ed9 ReferenceSource, \u540e\u8005\u7ed9\u88f8 int)"),'''
new_note = '''        "note": ("Binary Ninja headless; 30 verbs; ~4 ms/function marginal after a 12.6 s load; "
                 "xrefs/callers/callees \u8d70 BinaryView(bv.get_code_refs / "
                 "get_code_refs_from, \u4e24\u8005\u5f62\u72b6\u4e0d\u5bf9\u79f0: \u524d\u8005\u7ed9 ReferenceSource, \u540e\u8005\u7ed9\u88f8 int); "
                 "\u5199\u4fa7\u516d\u539f\u8bed comment/symbol/type-edit/variable/section/data-edit \u90fd\u8981\u6c42\u56de\u8bfb\u4e00\u81f4"),'''
assert old_note in s, "note not found"
s = s.replace(old_note, new_note, 1)

# 2) verbs 字典：找到 cli-bn 的 verbs 块并替换
start = s.index('    "cli-bn": {')
vstart = s.index('"verbs": {', start)
# verbs 块的结束：从 vstart 开始找第一个 '\n        },\n'
vend = s.index('\n        },', vstart) + len('\n        },')

new_verbs = '''"verbs": {
            "info":          {"needs_binary": True},
            "funcs":         {"needs_binary": True},
            "decompile":     {"needs_binary": True, "needs_target": True},
            "batch":         {"needs_binary": True},
            "strings":       {"needs_binary": True},
            "data":          {"needs_binary": True},
            "types":         {"needs_binary": True},
            "ssa":           {"needs_binary": True, "needs_target": True},
            "mlil":          {"needs_binary": True, "needs_target": True},
            "report":        {"needs_binary": True, "needs_target": True},
            "script":        {"needs_binary": True, "needs_target": True},
            "xrefs":         {"needs_binary": True, "needs_target": True},
            "callers":       {"needs_binary": True, "needs_target": True},
            "callees":       {"needs_binary": True, "needs_target": True},
            "comment":       {"needs_binary": True},
            "symbol":        {"needs_binary": True},
            "type-edit":     {"needs_binary": True},
            "variable":      {"needs_binary": True, "needs_target": True},
            "section":       {"needs_binary": True},
            "data-edit":     {"needs_binary": True},
            "relocs":        {"needs_binary": True},
            "segments":      {"needs_binary": True},
            "sections":      {"needs_binary": True},
            "mem-read":      {"needs_binary": True, "needs_target": True},
            "stack-layout":  {"needs_binary": True, "needs_target": True},
            "complexity":    {"needs_binary": True, "needs_target": True},
            "calling-conv":  {"needs_binary": True},
            "prototype":     {"needs_binary": True, "needs_target": True},
            "project":       {"needs_binary": True},
        },'''

s = s[:vstart] + new_verbs + s[vend:]

# 3) flags: 新增 --script-arg
old_flags = '''    "cli-bn":     ("--out", "--limit", "--filter", "--min-len", "--min-size",
                   "--envelope", "--raw"),'''
new_flags = '''    "cli-bn":     ("--out", "--limit", "--filter", "--min-len", "--min-size",
                   "--envelope", "--raw", "--script-arg"),'''
assert old_flags in s, "flags not found"
s = s.replace(old_flags, new_flags, 1)

io.open(P, "w", encoding="utf-8", newline="").write(s)
print("ok lines:", s.count("\n") + 1)
