"""REST server with planted bugs, recording every method. Stops itself after 15 minutes."""
import json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
LOG = open(sys.argv[1], "a", buffering=1)
ORDERS = {1: {"id": 1, "owner": "a"}, 2: {"id": 2, "owner": "b"}}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def any(self):
        LOG.write(f"{self.command} {self.path.split('?')[0]}\n")
        n = int(self.headers.get("Content-Length") or 0); self.rfile.read(n)
        p = self.path.split("?")[0]
        if p == "/api/orders" and self.command == "GET": return self.send(200, list(ORDERS.values()))
        if p == "/api/orders" and self.command == "POST": return self.send(201, {"id": 3})
        if p.startswith("/api/orders/"):
            tail = p.rsplit("/", 1)[1]
            if self.command == "DELETE": return self.send(204 if tail.isdigit() else 500, {})
            if self.command == "GET":
                if not tail.isdigit(): return self.send(500, {"error": "boom"})
                return self.send(200, ORDERS.get(int(tail), {}))
        self.send(405 if p.startswith("/api/orders") else 404, {})
    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = do_TRACE = do_QUERY = any
srv = ThreadingHTTPServer(("127.0.0.1", 8771), H)
threading.Timer(900, srv.shutdown).start(); srv.serve_forever()
