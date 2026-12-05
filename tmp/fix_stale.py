# -*- coding: utf-8 -*-
"""修 STALE 误判：JEB 的 get_ui_fragment_information 是**条件注册**
（JebMcpServer.java:278-280）：
    if (DUMP_TOOLSPECS || (this.clientctx instanceof IGraphicalClientContext)) {
        arrayList.add(TOOL_get_ui_fragment_information);
    }
headless 下不注册 -> 官方 tools/list 只有 32 个。表里保留它是正确的
（它是真实存在的 tool，只是 GUI 专用），不该报 STALE。

做法：加 CONDITIONAL_TOOLS 白名单，命中时不进 stale，改标 ui_state。"""
import io

P = "ops/gui-gap-audit.py"
raw = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in raw
s = raw.replace("\r\n", "\n") if crlf else raw

# 1) 在 SOURCES 之前插入 CONDITIONAL_TOOLS
anchor = "SOURCES = {\n"
assert anchor in s
cond = '''# 条件注册的工具：源码里存在，但只在特定客户端下 add 进 tools/list。
# 官方 headless 的 tools/list 里没有它们 —— 这不是"表过期"，是注册条件。
# 依据 com/pnfsoftware/jeb/client/mcp/JebMcpServer.java:278-280。
CONDITIONAL_TOOLS = {
    "jeb": {
        "get_ui_fragment_information":
            "if (DUMP_TOOLSPECS || clientctx instanceof IGraphicalClientContext) "
            "才注册；headless 无 GUI 上下文",
    },
}


'''
s = s.replace(anchor, cond + anchor, 1)

# 2) stale 循环跳过条件工具，并把它标成 ui_state
old = """        for name in table:
            if name not in names:
                stale.append({"backend": key, "tool": name})
"""
assert old in s, "stale loop not found"
new = """        for name in table:
            if name in names:
                continue
            if name in CONDITIONAL_TOOLS.get(key, {}):
                # 条件注册：官方 headless 没有，但工具真实存在且是 GUI 专用
                rows.append({"tool": name, "state": "ui_state",
                             "verb": "", "note": CONDITIONAL_TOOLS[key][name]})
                continue
            stale.append({"backend": key, "tool": name})
"""
s = s.replace(old, new, 1)

out = s.replace("\n", "\r\n") if crlf else s
io.open(P, "w", encoding="utf-8", newline="").write(out)
import ast
ast.parse(s)
print("ok crlf=%s" % crlf)
