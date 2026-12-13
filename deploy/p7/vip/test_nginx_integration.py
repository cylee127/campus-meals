"""Use the production Nginx template inside an isolated local network namespace."""

import http.client
import json
import socket
import ssl
import subprocess
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

from deploy.p7.vip.ingress_patch import LOCAL_NEW, LOCAL_OLD, PUBLIC_DENIAL, candidate

EXPECTED_BODY = {"status": "ok", "component": "nginx"}


def prepare(template: Path, destination: Path) -> None:
    """Replace only deployment placeholders with local synthetic fixture values."""
    text = template.read_text(encoding="utf-8")
    # Exercise upgrading the earlier production layout, not only the new template.
    legacy = text.replace(LOCAL_NEW, LOCAL_OLD).replace(PUBLIC_DENIAL, "")
    text = candidate(legacy)
    for token, value in {
        "@NODE@": "local-fixture",
        "@EDGE1@": "127.0.0.1",
        "@EDGE2@": "127.0.0.2",
        "@EXTRA_SERVER@": "",
        "@ASSET@": "fixture",
    }.items():
        text = text.replace(token, value)
    destination.write_text(text, encoding="utf-8", newline="\n")


class Upstream(BaseHTTPRequestHandler):
    response_status: ClassVar[int] = 200
    requests: ClassVar[int] = 0

    def do_GET(self) -> None:
        type(self).requests += 1
        body = b'{"status":"ready"}'
        self.send_response(self.response_status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        pass


def request(path: str, *, public: bool = False) -> tuple[int, bytes]:
    connection: http.client.HTTPConnection
    if public:
        context = ssl.create_default_context(cafile="/run/tls/edge.crt")
        raw = socket.create_connection(("127.0.0.1", 443), timeout=2)
        secured = context.wrap_socket(raw, server_hostname="campus-meals.test")
        connection = http.client.HTTPSConnection(
            "campus-meals.test", context=context, timeout=2
        )
        connection.sock = secured
    else:
        connection = http.client.HTTPConnection("127.0.0.1", 18081, timeout=2)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, response.read(1024)
    finally:
        connection.close()


class NginxIsolation(unittest.TestCase):
    server: ClassVar[ThreadingHTTPServer]
    thread: ClassVar[threading.Thread]

    @classmethod
    def setUpClass(cls) -> None:
        if not Path("/.dockerenv").exists():
            raise RuntimeError("Run this fixture only in its isolated local container")
        cls.server = ThreadingHTTPServer(("0.0.0.0", 15050), Upstream)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        deadline = time.monotonic() + 5
        while True:
            try:
                request("/ingress-healthz")
                break
            except OSError:
                if time.monotonic() >= deadline:
                    cls.server.shutdown()
                    cls.server.server_close()
                    cls.thread.join()
                    raise
                time.sleep(0.05)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def test_ingress_stays_healthy_when_business_readiness_fails(self) -> None:
        for upstream_status in (200, 503):
            with self.subTest(upstream_status=upstream_status):
                Upstream.response_status = upstream_status
                self.assertEqual(request("/readyz")[0], upstream_status)
                self.assertEqual(request("/readyz", public=True)[0], upstream_status)
                before = Upstream.requests
                status, body = request("/ingress-healthz")
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body), EXPECTED_BODY)
                checked = subprocess.run(
                    ["/usr/local/lib/campus-meals/check-ingress"],
                    capture_output=True,
                    timeout=2,
                )
                self.assertEqual(checked.returncode, 0, checked.stderr)
                self.assertEqual(Upstream.requests, before)
                print(
                    f"upstream={upstream_status} readiness={upstream_status} "
                    "local_ingress=200 vip_check=0 upstream_calls_by_check=0"
                )

    def test_local_health_path_is_unavailable_on_public_https(self) -> None:
        before = Upstream.requests
        for path in ("/ingress-healthz", "/ingress-healthz/", "/ingress-healthz/child"):
            with self.subTest(path=path):
                self.assertEqual(request(path, public=True)[0], 404)
        self.assertEqual(Upstream.requests, before)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "prepare":
        prepare(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        unittest.main(verbosity=2)
