import json, sys
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import bn_mcp_proxy as P
tools = [{"name": t.name, "description": t.description, "inputSchema": t.inputSchema} for t in P.TOOLS]
blob = json.dumps(tools, ensure_ascii=False)
print("proxy tools:", len(tools), "schema KB:", round(len(blob.encode())/1024, 1))
print("names:", ", ".join(t["name"] for t in tools))
