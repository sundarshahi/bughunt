"""GraphQL server with a planted bug, recording each operation it runs. Stops itself after 15 minutes."""
import json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from graphql import build_schema, graphql_sync
LOG = open(sys.argv[1], "a", buffering=1)
SCHEMA = build_schema("""
type Order { id: Int!, owner: String! }
type Query { order(id: Int!): Order, orders: [Order!]! }
type Mutation { deleteOrder(id: Int!): Boolean!, renameOrder(id: Int!, owner: String!): Order }
""")
def order(_, info, id):
    if id < 0: raise RuntimeError("negative id")       # planted: an unhandled error
    return {"id": id, "owner": "a"}
ROOT = {"order": order, "orders": lambda *_: [{"id": 1, "owner": "a"}],
        "deleteOrder": lambda *_ , **__: True, "renameOrder": lambda _, info, id, owner: {"id": id, "owner": owner}}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        q = body.get("query", "")
        LOG.write(("MUTATION " if q.lstrip().startswith("mutation") else "QUERY ") + " ".join(q.split())[:80] + "\n")
        r = graphql_sync(SCHEMA, q, root_value=ROOT, variable_values=body.get("variables"))
        out = {"data": r.data}
        code = 200
        if r.errors:
            out["errors"] = [{"message": e.message} for e in r.errors]
            if any("negative id" in e.message for e in r.errors): code = 500
        data = json.dumps(out).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
srv = ThreadingHTTPServer(("127.0.0.1", 8772), H)
threading.Timer(900, srv.shutdown).start(); srv.serve_forever()
