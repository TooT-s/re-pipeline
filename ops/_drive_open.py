import json, subprocess, sys, time, threading

proc = subprocess.Popen([r"D:\python.exe", r"C:\Users\20484\Documents\Default Project\ops\bn_mcp_proxy.py"],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        text=True, encoding="utf-8", bufsize=1)

def send(o):
    proc.stdin.write(json.dumps(o) + "\n"); proc.stdin.flush()

send({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"drv","version":"1"}}})
send({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})
send({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"bn_open","arguments":{"path":r"C:\Windows\System32\where.exe"}}})
send({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"bn_triage","arguments":{}}})

t0=time.time()
def reader():
    for line in proc.stdout:
        line=line.strip()
        if line: print(f"[{round(time.time()-t0,1)}s] {line[:200]}")
threading.Thread(target=reader, daemon=True).start()
time.sleep(35)
proc.kill()
print("--- stderr ---")
print(proc.stderr.read()[:2000])
