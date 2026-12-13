"""Real production Nginx log classification in an isolated local namespace."""

import http.client
import json
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from deploy.p6.edge_metrics import observe

CASES = [
    ("GET", "/", 200, "menu_page"),
    ("GET", "/api/menus?user=private-query-marker", 200, "menu_api"),
    ("POST", "/api/orders", 201, "order_create"),
    ("POST", "/api/orders", 200, "order_create"),
    ("POST", "/api/orders", 401, "order_create"),
    ("POST", "/api/orders", 503, "order_create"),
    ("GET", "/api/orders", 200, "order_history"),
    ("GET", "/api/orders/42", 200, "order_detail"),
    ("POST", "/api/orders/42/cancel", 200, "order_cancel"),
    ("POST", "/orders", 303, "order_create_html"),
    ("GET", "/orders", 200, "orders_page"),
    ("POST", "/orders/42/cancel", 303, "order_cancel_html"),
    ("GET", "/healthz", 200, "health"),
    ("GET", "/api/staff/orders", 200, "staff"),
    ("POST", "/api/session", 200, "authentication"),
    ("GET", "/unmapped", 404, "other"),
    ("GET", "/static/missing.css", 404, "assets"),
    ("HEAD", "/api/menus", 200, "other"),
]


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def respond(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        body = b'{"fixture":true}'
        self.send_response(int(self.headers.get("X-Fixture-Status", "200")))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-App-Node", "edge-app-01")
        self.send_header(
            "X-Menu-Cache", "HIT" if self.path.startswith("/api/menus") else "-"
        )
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = respond
    do_POST = respond
    do_HEAD = respond

    def log_message(self, format: str, *args: object) -> None:
        pass


def request(method: str, path: str, status: int) -> int:
    context = ssl.create_default_context(cafile="/run/tls/edge.crt")
    raw = socket.create_connection(("127.0.0.1", 443), timeout=3)
    secured = context.wrap_socket(raw, server_hostname="campus-meals.test")
    connection = http.client.HTTPSConnection(
        "campus-meals.test", context=context, timeout=3
    )
    connection.sock = secured
    try:
        connection.request(method, path, headers={"X-Fixture-Status": str(status)})
        with connection.getresponse() as response:
            response.read()
            return response.status
    finally:
        connection.close()


def main() -> None:
    if not Path("/.dockerenv").exists():
        raise RuntimeError("Use the isolated local fixture runner.")
    with ThreadingHTTPServer(("0.0.0.0", 15050), Upstream) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Probe loopback liveness without writing an access-log event.
            for _ in range(50):
                try:
                    probe = http.client.HTTPConnection("127.0.0.1", 18081, timeout=1)
                    probe.request("GET", "/ingress-healthz")
                    probe.getresponse().read()
                    probe.close()
                    break
                except OSError:
                    time.sleep(0.1)
            for method, path, status, _ in CASES:
                assert request(method, path, status) == status
            log_path = Path("/output/access.log")
            for _ in range(50):
                records = log_path.read_text(encoding="utf-8").splitlines()
                if len(records) == len(CASES):
                    break
                time.sleep(0.1)
            assert len(records) == len(CASES)
            values: dict[str, float] = {}
            for raw, (method, _, status, operation) in zip(records, CASES, strict=True):
                event = json.loads(raw)
                assert event["schema"] == 2 and event["operation"] == operation
                assert event["method"] == method and event["status"] == status
                assert "private-query-marker" not in raw
                assert observe(values, raw, "edge-app-01") == "accepted"
            counts = {
                key: value
                for key, value in values.items()
                if key.startswith("campus_ingress_requests_total{")
            }
            assert sum(counts.values()) == len(CASES)
            for outcome in ("success", "replay", "client_error", "server_error"):
                assert (
                    sum(
                        value
                        for key, value in counts.items()
                        if 'operation="order_create"' in key
                        and f'outcome="{outcome}"' in key
                    )
                    == 1
                )
            Path("/output/journal.jsonl").write_text(
                "".join(
                    json.dumps({"__CURSOR": f"fixture:{i}", "MESSAGE": raw}) + "\n"
                    for i, raw in enumerate(records)
                ),
                encoding="utf-8",
            )
            result = {
                "nginx_cases": len(CASES),
                "collector_accepted": len(CASES),
                "new_order_201": 1,
                "idempotent_replay_200": 1,
                "new_order_401": 1,
                "new_order_503": 1,
                "query_value_leak": False,
            }
            Path("/output/result.json").write_text(
                json.dumps(result, indent=2) + "\n", encoding="utf-8"
            )
            print(json.dumps(result))
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
