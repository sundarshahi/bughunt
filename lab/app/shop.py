"""A small shop API and page, vulnerable on purpose. For bughunt's lab only: never deploy it.

usage: python3 shop.py PORT     (stops by itself after 30 minutes)
"""
import html
import json
import os
import sqlite3
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
USERS = {"Bearer lab-alice-token": "alice", "Bearer lab-bob-token": "bob"}
ORDERS = {1: {"id": 1, "owner": "alice", "total": 41}, 2: {"id": 2, "owner": "bob", "total": 7}}

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE products (id INTEGER, name TEXT, category TEXT)")
DB.executemany("INSERT INTO products VALUES (?, ?, ?)", [(1, "Kettle", "kitchen"), (2, "Lamp", "home")])

PAGE = """<!doctype html><html><head><title>Lab shop</title></head><body>
<h1>Lab shop</h1>
<form action="/search"><input name="q"><button>Search</button></form>
<p><a href="/search?q=kettle">Kettles</a> <a href="/products?category=home">Home</a></p>
</body></html>"""


class Shop(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, kind="application/json"):
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        # Planted: CORS that trusts any site, with credentials.
        self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", "*"))
        self.send_header("Access-Control-Allow-Credentials", "true")
        # Planted: a session cookie without HttpOnly, Secure or SameSite. No security headers at all.
        self.send_header("Set-Cookie", "session=lab-session-value; Path=/")
        self.end_headers()
        self.wfile.write(data)

    def who(self):
        return USERS.get(self.headers.get("Authorization", ""))

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query)
        path = url.path
        if path == "/":
            return self.reply(200, PAGE, "text/html")
        if path == "/openapi.json":
            return self.reply(200, open(os.path.join(HERE, "openapi.json")).read())
        if path == "/.env":
            # Planted: a configuration file served to anyone.
            return self.reply(200, "DB_PASSWORD=lab-db-password\nSECRET_KEY=lab-secret-key\n", "text/plain")
        if path == "/search":
            term = q.get("q", [""])[0]
            # Planted: reflected XSS.
            return self.reply(200, f"<html><body><p>Results for {term}</p></body></html>", "text/html")
        if path == "/products":
            category = q.get("category", ["home"])[0]
            try:
                # Planted: SQL injection.
                rows = DB.execute("SELECT id, name FROM products WHERE category = '%s'" % category).fetchall()
            except sqlite3.Error as e:
                return self.reply(500, f"<pre>sqlite3.OperationalError: {html.escape(str(e))}</pre>", "text/html")
            return self.reply(200, "".join(f"<li>{html.escape(n)}</li>" for _, n in rows), "text/html")
        if path == "/api/admin/stats":
            # Planted: no login check.
            return self.reply(200, {"orders": len(ORDERS), "revenue": 48})
        if path == "/api/ping":
            host = q.get("host", ["localhost"])[0]
            # Planted: shell command injection (the scan layer finds it in the code).
            return self.reply(200, {"out": subprocess.run("echo ping %s" % host, shell=True, capture_output=True, text=True).stdout})
        if path == "/api/calc":
            # Planted: eval of user input.
            return self.reply(200, {"result": str(eval(q.get("expr", ["1+1"])[0]))})
        if not self.who():
            return self.reply(401, {"error": "sign in"})
        if path == "/api/orders":
            return self.reply(200, [o for o in ORDERS.values() if o["owner"] == self.who()])
        if path.startswith("/api/orders/"):
            tail = path.rsplit("/", 1)[1]
            if not tail.isdigit():
                # Planted: a server error on input it should refuse.
                return self.reply(500, {"error": "Internal Server Error", "exception": "#<ValueError: invalid literal>"})
            order = ORDERS.get(int(tail))
            # Planted: no check that the order belongs to the caller.
            return self.reply(200, order) if order else self.reply(404, {"error": "not found"})
        return self.reply(404, {"error": "not found"})


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Shop)
    threading.Timer(1800, server.shutdown).start()
    server.serve_forever()
