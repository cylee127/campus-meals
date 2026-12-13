"""Place two synthetic orders through the real TLS listeners and collect both."""

import http.client
import json
import socket
import ssl
import subprocess
import sys
import time
import uuid
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any

DNS_NAME = "campus-meals.test"


class TLSConnection(http.client.HTTPConnection):
    default_port = 443

    def __init__(self, address: str, port: int, context: ssl.SSLContext) -> None:
        super().__init__(DNS_NAME, port, timeout=6)
        self.address = address
        self.context = context

    def connect(self) -> None:
        tcp = socket.create_connection((self.address, self.port), timeout=self.timeout)
        self.sock = self.context.wrap_socket(tcp, server_hostname=DNS_NAME)


class Client:
    def __init__(self, port: int) -> None:
        self.port = port
        lines = subprocess.check_output(
            ["ssh", "-G", "-F", ".local/p3-p10-ssh.conf", "ops-01"], text=True
        ).splitlines()
        self.address = next(line.split()[1] for line in lines if line.startswith("hostname "))
        self.context = ssl.create_default_context(cafile=".local/p5-tls/ca.crt")
        self.cookie = ""
        self.csrf = ""
        self.node = ""

    def request(
        self, method: str, path: str, expected: int, data: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        conn = TLSConnection(self.address, self.port, self.context)
        origin = "https://" + DNS_NAME + (f":{self.port}" if self.port != 443 else "")
        headers = {"Origin": origin, "Content-Type": "application/json"}
        if self.cookie:
            headers |= {"Cookie": self.cookie, "X-CSRF-Token": self.csrf}
        try:
            conn.request(method, path, json.dumps(data) if data is not None else None, headers)
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status != expected:
                raise ValueError(f"{method} {path} returned {resp.status}, expected {expected}")
            target = "edge-app-01" if self.port == 443 else "edge-app-02"
            assert resp.getheader("X-Meals-Ingress") == target
            self.node = resp.getheader("X-App-Node") or ""
            assert self.node in {"edge-app-01", "edge-app-02"}
            for key, val in resp.getheaders():
                if key.lower() == "set-cookie" and val.startswith("meal_session="):
                    jar = SimpleCookie()
                    jar.load(val)
                    morsel = jar["meal_session"]
                    assert morsel["secure"] and morsel["httponly"] and morsel["samesite"] == "Lax"
                    self.cookie = morsel.OutputString(attrs=[])
            result: dict[str, Any] = json.loads(raw)
            return result
        finally:
            conn.close()

    def login(self, role: str) -> None:
        password = Path(".local/p4", role).read_text().strip()
        response = self.request("POST", "/api/session", 200, {"username": role, "password": password})
        assert response["user"]["role"].lower() == role and self.cookie
        self.csrf = response["csrf_token"]


def main() -> None:
    for port in (443, 8443):
        student = Client(port)
        staff = Client(8443 if port == 443 else 443)
        student.login("student")
        staff.login("staff")
        student.request("GET", "/api/staff/orders", 403)
        inventory = student.request("GET", "/api/inventory", 200)["inventory"]
        item = next(i for i in inventory if i["is_available"] and i["remaining"] > 0)
        data = {"inventory_id": item["id"], "quantity": 1, "request_key": "p5-" + uuid.uuid4().hex}
        order = student.request("POST", "/api/orders", 201, data)["order"]
        oid = order["id"]
        assert order["status"] == "PLACED"
        retry = student.request("POST", "/api/orders", 200, data)["order"]
        assert retry["id"] == oid
        for status in ("PREPARING", "READY", "PICKED_UP"):
            result = staff.request("POST", f"/api/staff/orders/{oid}/status", 200, {"status": status})
            assert result["order"]["status"] == status
        assert student.request("GET", f"/api/orders/{oid}", 200)["order"]["status"] == "PICKED_UP"
        student.request("DELETE", "/api/session", 200)
        staff.request("DELETE", "/api/session", 200)
        print(f"student TCP {port}: placed, retry same order, picked up via staff TCP {staff.port}; role denial 403")


def freshness() -> None:
    """Update one synthetic menu price through the staff API and restore it immediately."""
    staff = Client(443)
    staff.login("staff")
    probes = (Client(443), Client(8443))
    catalog = staff.request("GET", "/api/menus", 200)["menus"]
    item = catalog[-1]
    path = f"/api/staff/menus/{item['id']}"
    original = {
        "description": item["description"], "price_won": item["price_won"],
        "is_available": bool(item["is_available"]),
    }
    recovery = Path(".local/p6-restore-menu.json")
    if recovery.exists():
        raise RuntimeError("unresolved prior menu test; inspect private recovery record")
    recovery.write_text(json.dumps({"id": item["id"], "original": original}))

    def observe_price(price: int, started: float) -> float:
        # Count all four (entry port, app instance) paths.
        pairs: set[tuple[int, str]] = set()
        while time.monotonic() - started <= 5.0:
            for client in probes:
                rows = client.request("GET", "/api/menus", 200)["menus"]
                entry = next(r for r in rows if r["id"] == item["id"])
                if entry["price_won"] == price:
                    pairs.add((client.port, client.node))
            if len(pairs) == 4:
                break
        elapsed = time.monotonic() - started
        if len(pairs) != 4 or elapsed > 5:
            raise RuntimeError(f"freshness deadline missed: paths={len(pairs)}/4, seconds={elapsed:.3f}")
        return elapsed

    try:
        price = int(item["price_won"]) + 1
        started = time.monotonic()
        staff.request("PATCH", path, 200, {**original, "price_won": price})
        elapsed = observe_price(price, started)
        print(f"price revision seen on 4/4 direct port/app paths in {elapsed:.3f}s")
    finally:
        started = time.monotonic()
        restored = staff.request("PATCH", path, 200, original)["menu"]
        assert all(restored[key] == val for key, val in original.items())
        elapsed = observe_price(item["price_won"], started)
        recovery.unlink()
        print(f"original price restored and observed on 4/4 paths in {elapsed:.3f}s")
        staff.request("DELETE", "/api/session", 200)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--freshness"]:
            freshness()
        elif not sys.argv[1:]:
            main()
        else:
            raise SystemExit("usage: verify_orders.py [--freshness]")
    except (OSError, IndexError, KeyError, ValueError, StopIteration) as error:
        print("TLS order verification failed:", type(error).__name__, file=sys.stderr)
        raise SystemExit(1) from None
