import json, subprocess, sys, time

proc = subprocess.Popen([r"D:\python.exe", r"C:\Users\20484\Documents\Default Project\ops\bn_mcp_proxy.py"],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        text=True, encoding="utf-8", bufsize=1)

def send(obj):
    proc.stdin.write(json.dumps(obj) + "\n"); proc.stdin.flush()

send({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",
      "capabilities":{},"clientInfo":{"name":"drv","version":"1"}}})
send({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})
send({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
send({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"bn_status","arguments":{}}})

t0=time.time()
import threading
def reader():
    for line in proc.stdout:
        line=line.strip()
        if line:
            print(f"[{round(time.time()-t0,1):>5}s] {line[:220]}")
threading.Thread(target=reader, daemon=True).start()
time.sleep(45)
proc.kill()
err = proc.stderr.read()[:1500]
print("--- stderr ---"); print(err)
