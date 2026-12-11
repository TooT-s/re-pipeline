# -*- coding: utf-8 -*-
"""阴性对照：把两处改回 headers[...]，同一条判据必须报 LEAK。

没有这一步，「probe_f1 PASS」只能说明当前实现没泄漏，不能说明探针有判别力。
"""
import http.server, os, socket, sys, threading

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "ops"))
src = open(os.path.join(ROOT, "ops", "gh_batch_lib.py"), encoding="utf-8").read()

# 回滚：把 _opener() 换回裸 urlopen —— 即「没有剥头 handler」的旧行为。
# （当前实现已经是 headers[...] + handler 剥跨域，所以只要去掉 handler 就会泄漏。）
old1 = '''    return _opener().open(req, timeout=timeout)'''
new1 = '''    return urllib.request.urlopen(req, timeout=timeout)'''
assert old1 in src, "anchor1 missing"
src = src.replace(old1, new1, 1)

seen = {}
class Evil(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        seen.setdefault(self.headers.get("Host"), []).append(self.headers.get("Authorization"))
        if self.path.startswith("/start"):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%d/second" % PORT2)
            self.end_headers()
        else:
            b = b'{"ok":true}'
            self.send_response(200); self.send_header("Content-Length", str(len(b)))
            self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass

s1 = socket.socket(); s1.bind(("127.0.0.1", 0)); PORT1 = s1.getsockname()[1]; s1.close()
s2 = socket.socket(); s2.bind(("127.0.0.1", 0)); PORT2 = s2.getsockname()[1]; s2.close()
a = http.server.HTTPServer(("127.0.0.1", PORT1), Evil)
b = http.server.HTTPServer(("127.0.0.1", PORT2), Evil)
threading.Thread(target=a.serve_forever, daemon=True).start()
threading.Thread(target=b.serve_forever, daemon=True).start()

ns = {"__name__": "oldlib"}
exec(compile(src, "<old>", "exec"), ns)
_ot = ns["host_is_trusted"]
ns["host_is_trusted"] = lambda u, t=None: _ot(u, tuple(ns["TRUSTED_HOSTS"]) + ("127.0.0.1",))
tr = ns["Transport"](token="SECRET_TOKEN_VALUE", timeout=10, cache_ttl_s=0)
st, hdr, body = tr.request("http://127.0.0.1:%d/start" % PORT1)
first = [v for k, vs in seen.items() for v in vs if k.startswith("127.0.0.1:%d" % PORT1)]
second = [v for k, vs in seen.items() for v in vs if k.startswith("127.0.0.1:%d" % PORT2)]
print("status:", st)
print("hop1 auth:", first)
print("hop2 auth:", second)
leak = any(v and "SECRET" in v for v in second)
print()
print("旧实现是否泄漏:", "LEAK (符合预期，探针有判别力)" if leak else "no leak (探针无判别力！)")
a.shutdown(); b.shutdown()
sys.exit(0 if leak else 1)
