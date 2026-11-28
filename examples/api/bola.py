"""Two users; anyone can read anyone's order (the planted bug). Stops itself after 15 minutes."""
import json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
USERS = {"Bearer alice-made-up-token": "alice", "Bearer bob-made-up-token": "bob"}
ORDERS = {1: {"id": 1, "owner": "alice", "total": 41}, 2: {"id": 2, "owner": "bob", "total": 7}}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        who = USERS.get(self.headers.get("Authorization", ""))
        if not who: return self.send(401, {"error": "sign in"})
        p = self.path.split("?")[0]
        if p == "/api/orders": return self.send(200, [o for o in ORDERS.values() if o["owner"] == who])
        if p.startswith("/api/orders/"):
            tail = p.rsplit("/", 1)[1]
            o = ORDERS.get(int(tail)) if tail.isdigit() else None
            return self.send(200, o) if o else self.send(404, {"error": "not found"})   # no owner check
        self.send(404, {})
srv = ThreadingHTTPServer(("127.0.0.1", 8774), H)
threading.Timer(900, srv.shutdown).start(); srv.serve_forever()
