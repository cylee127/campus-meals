"""Place one synthetic order on each edge and complete it on its peer."""

import http.client
import json
import secrets
import sys
from collections.abc import Mapping
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any

config = dict(
    row.split("=", 1)
    for row in Path("/etc/campus-meals/p4/network.env").read_text().splitlines()
)
nodes = {
    "edge-app-01": config["EDGE1_IP"],
    "edge-app-02": config["EDGE2_IP"],
}
accounts = json.load(sys.stdin)
expected = {"51장국밥", "경성카츠", "포포 420", "광뚝", "비비고고"}


def request(
    node: str,
    method: str,
    path: str,
    *,
    body: Mapping[str, object] | None = None,
    session: tuple[str, str] | None = None,
    key: str | None = None,
    expected_code: int = 200,
) -> tuple[dict[str, Any], SimpleCookie]:
    headers = {}
    if session:
        headers.update({"Cookie": session[0], "X-CSRF-Token": session[1]})
    if body is not None:
        headers["Content-Type"] = "application/json"
    if key:
        headers["Idempotency-Key"] = key
    conn = http.client.HTTPConnection(nodes[node], 15050, timeout=10)
    try:
        conn.request(
            method, path, json.dumps(body) if body is not None else None, headers
        )
        response = conn.getresponse()
        status = response.status
        content = response.read()
        assert status == expected_code, (method, path, status)
        assert response.getheader("X-App-Node") == node
        assert response.getheader("X-App-Version") == config["APP_VERSION"]
        cookies = SimpleCookie()
        for field, value in response.getheaders():
            if field.lower() == "set-cookie":
                cookies.load(value)
        return json.loads(content) if content else {}, cookies
    finally:
        conn.close()


def login(node: str, role: str) -> tuple[str, str]:
    result, cookies = request(
        node,
        "POST",
        "/api/session",
        body={"username": role, "password": accounts[role]},
    )
    cookie = cookies["meal_session"]
    assert cookie["secure"] and cookie["httponly"] and cookie["samesite"] == "Lax"
    return f"meal_session={cookie.value}", result["csrf_token"]


for first, second in (tuple(nodes), tuple(reversed(nodes))):
    for endpoint in ("healthz", "readyz"):
        request(first, "GET", f"/{endpoint}")
    catalog = request(first, "GET", "/api/menus")[0]["menus"]
    assert {row["restaurant_name"] for row in catalog} == expected and len(
        catalog
    ) == 66
    stock = request(first, "GET", "/api/inventory")[0]["inventory"]
    choice = next(row for row in stock if row["remaining"] > 0 and row["is_available"])
    student, staff = login(first, "student"), login(second, "staff")
    key = secrets.token_hex(24)
    item = {"inventory_id": choice["id"], "quantity": 1}
    placed = request(
        first,
        "POST",
        "/api/orders",
        body=item,
        session=student,
        key=key,
        expected_code=201,
    )[0]["order"]
    order_id = placed["id"]
    assert placed["status"] == "PLACED"
    replay = request(second, "POST", "/api/orders", body=item, session=student, key=key)
    assert replay[0]["order"]["id"] == order_id
    for state in ("PREPARING", "READY", "PICKED_UP"):
        changed = request(
            second,
            "POST",
            f"/api/staff/orders/{order_id}/status",
            body={"status": state},
            session=staff,
        )[0]["order"]
        assert changed["status"] == state
    assert (
        request(second, "GET", f"/api/orders/{order_id}", session=student)[0]["order"][
            "status"
        ]
        == "PICKED_UP"
    )
    request(second, "DELETE", "/api/session", session=student)
    request(first, "DELETE", "/api/session", session=staff)
    print(
        f"{first} -> {second} release={config['APP_VERSION']} catalog=5/66 order={order_id} "
        "placed=201 replay=200 pickup=PICKED_UP secure_session=true"
    )
