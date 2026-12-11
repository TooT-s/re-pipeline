# -*- coding: utf-8 -*-
"""F1 回归探针：token 是否会在 redirect 后到达非可信主机。

这是**真**端到端验证：起一个本地 HTTP 服务，第一跳 302 到「恶意」第二跳，
两跳都记录收到的 Authorization，然后让 Transport 真去请求。
判据：first_hop 有 Authorization（可信域内），second_hop 没有。
"""
import http.server, json, socket, sys, threading, os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "ops"))
import gh_batch_lib as L

seen = {}


class Evil(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host = self.headers.get("Host", "")
        seen.setdefault(host, []).append(self.headers.get("Authorization"))
        if self.path.startswith("/start"):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%d/second" % PORT2)
            self.end_headers()
        else:
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def log_message(self, *a):
        pass


s1 = socket.socket(); s1.bind(("127.0.0.1", 0)); PORT1 = s1.getsockname()[1]; s1.close()
s2 = socket.socket(); s2.bind(("127.0.0.1", 0)); PORT2 = s2.getsockname()[1]; s2.close()

srv1 = http.server.HTTPServer(("127.0.0.1", PORT1), Evil)
srv2 = http.server.HTTPServer(("127.0.0.1", PORT2), Evil)
threading.Thread(target=srv1.serve_forever, daemon=True).start()
threading.Thread(target=srv2.serve_forever, daemon=True).start()

# 让两个 localhost host 都被当成「可信」，才能触发原本的泄漏路径。
# 注意：不能只改 L.TRUSTED_HOSTS —— host_is_trusted 的默认参数在 def 时就绑定了，
# 改模块属性对它无效（这是探针第一版判据 1 FAIL 的原因）。必须换掉函数本身。
_orig_trusted = L.host_is_trusted
L.host_is_trusted = lambda url, trusted=None: _orig_trusted(
    url, tuple(L.TRUSTED_HOSTS) + ("127.0.0.1",))

tr = L.Transport(token="SECRET_TOKEN_VALUE", timeout=10, cache_ttl_s=0)
status, hdr, body = tr.request("http://127.0.0.1:%d/start" % PORT1)
print("status:", status, "body:", body[:40])
print()
first = [v for k, vs in seen.items() for v in vs if k.startswith("127.0.0.1:%d" % PORT1)]
second = [v for k, vs in seen.items() for v in vs if k.startswith("127.0.0.1:%d" % PORT2)]
print("hop1 (%d) 收到的 Authorization: %r" % (PORT1, first))
print("hop2 (%d) 收到的 Authorization: %r" % (PORT2, second))
print()
ok1 = any(v and "SECRET" in v for v in first)
leak = any(v and "SECRET" in v for v in second)
print("判据 1：首跳**必须**带 token  →", "PASS" if ok1 else "FAIL")
print("判据 2：跨端口跳转**不得**带 token →", "PASS" if not leak else "FAIL (LEAK!)")
srv1.shutdown(); srv2.shutdown()
sys.exit(0 if (ok1 and not leak) else 1)
