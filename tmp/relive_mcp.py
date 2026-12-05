# -*- coding: utf-8 -*-
import socket, json, io, os, subprocess

PORTS = [(8737,"ida 官方"),(9425,"jeb headless"),(8425,"jeb gui"),(18651,"jadx-mcp"),
         (24642,"bn"),(24643,"bnbridge"),(9876,"burp"),(19936,"re-mcp/retools"),
         (29564,"re-audit-mcp"),(9940,"ILSpy.Mcp"),(12416,"jd-mcp-duo"),(40852,"r2mcp"),
         (23532,"emulation-mcp"),(652,"wireshark-mcp"),(22844,"semble"),(9200,"xerj")]

def up(p):
    s=socket.socket(); s.settimeout(0.8)
    try: s.connect(("127.0.0.1",p)); return True
    except Exception: return False
    finally: s.close()

print("=== L3 直连 MCP 实测端口 ===")
for p,n in PORTS:
    print("  %-6d %-16s %s" % (p, n, "UP" if up(p) else "down"))

print()
print("=== ~/.claude.json mcpServers ===")
cfg = os.path.expanduser(r"~\.claude.json")
d = json.loads(io.open(cfg, encoding="utf-8").read())
ms = d.get("mcpServers", {})
print("总条数 =", len(ms))
RE = ("ida","bn","bnbridge","jeb","jadx","r2","radare2","x64dbg","binja","binaryninja",
      "retools","reaudit","decx","ghidra","ilspy","jd-mcp","emulation","wireshark","burp")
re_ = [k for k in ms if any(t in k.lower() for t in RE)]
other = [k for k in ms if k not in re_]
print("逆向相关 %d: %s" % (len(re_), ", ".join(sorted(re_))))
print("其他     %d: %s" % (len(other), ", ".join(sorted(other))))
