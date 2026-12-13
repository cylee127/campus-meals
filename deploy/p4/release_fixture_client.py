"""Synthetic local-only release evidence, executed inside the fixture client."""

import argparse
import hashlib
import http.client
import json
import os
import re
import secrets
import socket
import ssl
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any

from app.db import now_kst, transaction
from app.seed import seed

TABLES = (
    "users",
    "sessions",
    "restaurants",
    "menus",
    "daily_inventory",
    "orders",
    "idempotency_requests",
    "order_events",
)
STATE = Path("/state/session.json")


def guard() -> None:
    if (
        not Path("/.dockerenv").exists()
        or os.environ.get("DB_NAME") != "campus_meals_release_test"
    ):
        raise RuntimeError("Only the isolated local release fixture is supported.")
    with transaction() as cursor:
        cursor.execute("SELECT DATABASE() AS name")
        row = cursor.fetchone()
        if row is None or row["name"] != "campus_meals_release_test":
            raise RuntimeError("Unexpected fixture database.")


def digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            default=str,
        ).encode()
    ).hexdigest()


def snapshot() -> dict[str, Any]:
    tables: dict[str, Any] = {}
    schema: dict[str, str] = {}
    with transaction() as cursor:
        cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        cursor.execute("START TRANSACTION WITH CONSISTENT SNAPSHOT")
        cursor.execute(
            "SELECT table_name AS name FROM information_schema.tables WHERE table_schema=DATABASE()"
        )
        if {row["name"] for row in cursor.fetchall()} != set(TABLES):
            raise RuntimeError("Unexpected fixture schema tables.")
        for table in TABLES:
            cursor.execute(f"SELECT * FROM `{table}`")
            rows = cursor.fetchall()
            encoded = sorted(
                json.dumps(row, sort_keys=True, ensure_ascii=False, default=str)
                for row in rows
            )
            tables[table] = {"rows": len(rows), "sha256": digest(encoded)}
            cursor.execute(f"SHOW CREATE TABLE `{table}`")
            definition_row = cursor.fetchone()
            assert definition_row is not None
            definition = str(definition_row["Create Table"])
            schema[table] = re.sub(r" AUTO_INCREMENT=\d+", "", definition)
        cursor.execute(
            "SELECT COUNT(*) AS violations FROM daily_inventory i LEFT JOIN "
            "(SELECT inventory_id,SUM(quantity) AS sold FROM orders WHERE status<>'CANCELLED' "
            "GROUP BY inventory_id) o ON o.inventory_id=i.id "
            "WHERE i.remaining<0 OR i.supply<>i.remaining+COALESCE(o.sold,0)"
        )
        mismatch_row = cursor.fetchone()
        assert mismatch_row is not None
        mismatches = int(mismatch_row["violations"])
        if mismatches:
            raise RuntimeError("Inventory conservation failed.")
    return {
        "schema_sha256": hashlib.sha256(
            Path("/srv/app/schema.sql").read_bytes()
        ).hexdigest(),
        "schema_live_sha256": digest(schema),
        "data_sha256": digest(tables),
        "tables": tables,
        "inventory_mismatches": mismatches,
    }


def request(
    ip: str,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    session: dict[str, Any] | None = None,
    expected: int = 200,
) -> tuple[dict[str, Any], str, dict[str, str]]:
    context = ssl.create_default_context(cafile="/fixture/tls/edge.crt")
    connection = http.client.HTTPSConnection(
        "campus-meals.test", 443, context=context, timeout=10
    )
    raw = socket.create_connection((ip, 443), timeout=10)
    connection.sock = context.wrap_socket(raw, server_hostname="campus-meals.test")
    headers = {"Content-Type": "application/json"}
    if session:
        headers.update(
            {
                "Cookie": session["cookie"],
                "X-CSRF-Token": session["csrf"],
                "Idempotency-Key": session["key"],
            }
        )
    try:
        connection.request(
            method, path, json.dumps(body) if body is not None else None, headers
        )
        response = connection.getresponse()
        if path == "/_fixture/slow":
            # Publish the complete marker before the drain test can observe it.
            marker = Path("/state/slow-headers.json")
            pending = marker.with_suffix(".pending")
            pending.write_text(
                json.dumps(
                    {
                        "node": response.getheader("X-App-Node", ""),
                        "version": response.getheader("X-App-Version", ""),
                    }
                ),
                encoding="utf-8",
            )
            pending.replace(marker)
        payload = response.read()
        if response.status != expected:
            raise RuntimeError(
                f"Fixture HTTP status {response.status}, expected {expected}."
            )
        cookies: SimpleCookie = SimpleCookie()
        for name, value in response.getheaders():
            if name.lower() == "set-cookie":
                cookies.load(value)
        cookie = (
            "meal_session=" + cookies["meal_session"].value
            if "meal_session" in cookies
            else ""
        )
        return (
            json.loads(payload),
            cookie,
            {
                "node": response.getheader("X-App-Node", ""),
                "version": response.getheader("X-App-Version", ""),
            },
        )
    finally:
        connection.close()


def initialize() -> dict[str, Any]:
    if STATE.exists():
        raise RuntimeError("Fixture initialization is one-time only.")
    seed(
        now_kst().date(),
        os.environ["DEMO_STUDENT_PASSWORD"],
        os.environ["DEMO_STAFF_PASSWORD"],
    )
    return {"seeded": True, "snapshot": snapshot()}


def create_order() -> dict[str, Any]:
    ip = os.environ["FIXTURE_INGRESS1_IP"]
    logged, cookie, _ = request(
        ip,
        "POST",
        "/api/session",
        body={"username": "student", "password": os.environ["DEMO_STUDENT_PASSWORD"]},
    )
    stock, _, _ = request(ip, "GET", "/api/inventory")
    selected = next(
        row
        for row in stock["inventory"]
        if row["is_available"] and row["remaining"] > 0 and row["price_won"] > 0
    )
    state = {
        "cookie": cookie,
        "csrf": logged["csrf_token"],
        "key": secrets.token_hex(24),
        "inventory_id": selected["id"],
        "quantity": 1,
    }
    order, _, _ = request(
        ip,
        "POST",
        "/api/orders",
        session=state,
        body={"inventory_id": state["inventory_id"], "quantity": 1},
        expected=201,
    )
    state["order_id"] = order["order"]["id"]
    with STATE.open("x", encoding="utf-8") as output:
        output.write(json.dumps(state))
    STATE.chmod(0o600)
    return {"created_orders": 1, "order_id": state["order_id"], "snapshot": snapshot()}


def verify() -> dict[str, Any]:
    state = json.loads(STATE.read_text(encoding="utf-8"))
    observed = []
    for name in ("FIXTURE_INGRESS1_IP", "FIXTURE_INGRESS2_IP"):
        ip = os.environ[name]
        detail, _, identity = request(
            ip, "GET", f"/api/orders/{state['order_id']}", session=state
        )
        if detail["order"]["id"] != state["order_id"]:
            raise RuntimeError("Existing order was not preserved.")
        replay, _, _ = request(
            ip,
            "POST",
            "/api/orders",
            session=state,
            body={"inventory_id": state["inventory_id"], "quantity": 1},
        )
        if replay["order"]["id"] != state["order_id"]:
            raise RuntimeError("Idempotent retry duplicated the order.")
        observed.append(identity)
    result = snapshot()
    if result["tables"]["orders"]["rows"] != 1:
        raise RuntimeError("Unexpected order count after release.")
    return {
        "order_id": state["order_id"],
        "session_reused": True,
        "retries": 2,
        "observed": observed,
        "snapshot": result,
    }


def live_snapshot() -> dict[str, Any]:
    """Synthetic anchor evidence without passwords, tokens or raw request keys."""
    columns = {
        "users": "id,username,role",
        "restaurants": "id,name",
        "menus": "id,restaurant_id,name",
        "daily_inventory": "id,menu_id,service_date",
        "orders": "id,user_id,inventory_id,quantity,unit_price_won,created_at",
        "idempotency_requests": "user_id,SHA2(request_key,256) AS key_hash,inventory_id,quantity,order_id",
        "order_events": "order_id,status,created_at",
    }
    anchors: dict[str, dict[str, str]] = {}
    with transaction() as cursor:
        cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        cursor.execute("START TRANSACTION WITH CONSISTENT SNAPSHOT")
        for table, fields in columns.items():
            where = (
                " WHERE order_id IS NOT NULL" if table == "idempotency_requests" else ""
            )
            cursor.execute(f"SELECT {fields} FROM `{table}`{where}")
            anchors[table] = {}
            for row in cursor.fetchall():
                key = (
                    str(row["id"])
                    if "id" in row
                    else digest(
                        [row["user_id"], row["key_hash"]]
                        if table == "idempotency_requests"
                        else [row["order_id"], row["status"]]
                    )
                )
                anchors[table][key] = digest(row)
        cursor.execute("SELECT id,status FROM orders")
        statuses = {str(row["id"]): row["status"] for row in cursor.fetchall()}
    current = snapshot()
    return {
        "anchors": anchors,
        "statuses": statuses,
        "schema_sha256": current["schema_sha256"],
        "schema_live_sha256": current["schema_live_sha256"],
        "inventory_mismatches": current["inventory_mismatches"],
        "volume_identity": "local-fixture-volume-checked-by-transport",
    }


def place_live_order() -> dict[str, Any]:
    state = json.loads(STATE.read_text(encoding="utf-8"))
    existing = state["order_id"]
    state["key"] = secrets.token_hex(24)
    ip = os.environ["FIXTURE_INGRESS1_IP"]
    placed, _, identity = request(
        ip,
        "POST",
        "/api/orders",
        session=state,
        body={"inventory_id": state["inventory_id"], "quantity": 1},
        expected=201,
    )
    original, _, _ = request(ip, "GET", f"/api/orders/{existing}", session=state)
    if original["order"]["id"] != existing or placed["order"]["id"] == existing:
        raise RuntimeError("Live order or existing session preservation failed.")
    return {
        "new_order_id": placed["order"]["id"],
        "existing_order_id": existing,
        "existing_session_reused": True,
        "response_node": identity["node"],
    }


def business_scope() -> dict[str, Any]:
    """Select the already seeded fixture user/inventory without business writes."""
    state = json.loads(STATE.read_text(encoding="utf-8"))
    with transaction() as cursor:
        cursor.execute(
            "SELECT id,username FROM users WHERE username='student' AND role='STUDENT'"
        )
        student = cursor.fetchone()
        cursor.execute(
            "SELECT id,menu_id,service_date FROM daily_inventory WHERE id=%s",
            (state["inventory_id"],),
        )
        inventory = cursor.fetchone()
    if student is None or inventory is None:
        raise RuntimeError("Missing seeded synthetic business scope.")
    return {
        "student": {
            "id": student["id"],
            "username": student["username"],
            "synthetic": True,
        },
        "inventory": {
            "inventory_id": inventory["id"],
            "menu_id": inventory["menu_id"],
            "service_date": inventory["service_date"].isoformat(),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=(
            "initialize",
            "create-order",
            "snapshot",
            "verify",
            "slow",
            "live-snapshot",
            "place-live-order",
            "business-scope",
        ),
    )
    args = parser.parse_args()
    guard()
    if args.action == "slow":
        data, _, identity = request(
            os.environ["FIXTURE_INGRESS1_IP"], "GET", "/_fixture/slow"
        )
        result: dict[str, Any] = {"response": data, **identity}
    else:
        result = {
            "initialize": initialize,
            "create-order": create_order,
            "snapshot": snapshot,
            "verify": verify,
            "live-snapshot": live_snapshot,
            "place-live-order": place_live_order,
            "business-scope": business_scope,
        }[args.action]()
    print(json.dumps(result, sort_keys=True, ensure_ascii=False))


if __name__ == "__main__":
    main()
