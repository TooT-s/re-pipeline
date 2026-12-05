import asyncio, sys, time
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import bn_mcp_proxy as P

async def main():
    t0 = time.time()
    try:
        out = await asyncio.wait_for(P._call_tool("bn_status", {}), timeout=40)
        print("elapsed", round(time.time()-t0,1))
        print(out[0].text[:400])
    except Exception as e:
        print("FAIL after", round(time.time()-t0,1), type(e).__name__, e)
    finally:
        await P.proxy._reset()

asyncio.run(main())
