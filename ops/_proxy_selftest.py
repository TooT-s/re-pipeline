import asyncio, sys, os
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import bn_mcp_proxy as P

async def main():
    names = await P._native_names()
    print("native tools:", len(names))
    t = await P.proxy.call("bn_open_item_open", {"path": r"C:\Windows\System32\where.exe", "kind": "auto", "setActive": True})
    print("open:", t[:120].replace("\n"," "))
    tri = await P.proxy.call("bn_binary_view_triage", {})
    print("triage chars:", len(tri))
    fn = await P.proxy.call("bn_function_list", {"limit": 5})
    print("functions:", fn[:200].replace("\n"," | "))
    dc = await P.proxy.call("bn_function_decompile", {"function": "0x140001300", "limit": 40}, 600)
    print("decompile(trunc 600):", len(dc), "chars")
    print(dc[:200].replace("\n"," | "))
    await P.proxy._reset()

asyncio.run(main())
