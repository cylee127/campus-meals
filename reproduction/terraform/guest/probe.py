"""Loopback-only deployment probe with one synthetic menu and no external DB."""

import json
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer

store = sqlite3.connect(":memory:")
store.executescript(
    "CREATE TABLE menu(stock INTEGER NOT NULL CHECK(stock >= 0));"
    "INSERT INTO menu VALUES(1);"
    "CREATE TABLE orders(request TEXT PRIMARY KEY);"
)


class Probe(BaseHTTPRequestHandler):
    def reply(self, code: int, payload: dict[str, object]) -> None:
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self.reply(200, {"status": "ok"})
        elif self.path == "/menu":
            stock, orders = store.execute(
                "SELECT stock,(SELECT COUNT(*) FROM orders) FROM menu"
            ).fetchone()
            self.reply(200, {"item": "sample", "stock": stock, "orders": orders})
        else:
            self.reply(404, {})

    def do_POST(self) -> None:
        if self.path != "/orders":
            self.reply(404, {})
            return
        item = self.headers.get("Idempotency-Key")
        if item not in ("trial", "sold-out"):
            self.reply(400, {})
            return
        with store:
            if store.execute(
                "SELECT 1 FROM orders WHERE request = ?", (item,)
            ).fetchone():
                status = 200
            elif store.execute("UPDATE menu SET stock=stock-1 WHERE stock>0").rowcount:
                store.execute("INSERT INTO orders VALUES(?)", (item,))
                status = 201
            else:
                status = 409
        self.reply(status, {"request": item})


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 15050), Probe).serve_forever()
