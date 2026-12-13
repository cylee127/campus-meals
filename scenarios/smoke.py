"""One bounded five-corner benchmark smoke; no automatic retry or recovery."""

import hashlib
import json
import os
import re
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Protocol

from .load import CORNERS

KST = timezone(timedelta(hours=9))
REQUEST_LIMIT = 60


class Client(Protocol):
    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, Any, str]: ...


def workflow(
    client: Client,
    *,
    password: str,
    service_date: str,
    run_id: str,
    expires_epoch: float,
    journal: Path,
    guard: Callable[[], None],
) -> dict[str, Any]:
    """The caller verifies loadgen identity/endpoint and holds the E operation lock."""
    if not re.fullmatch(r"loadgen-[0-9]{8}t[0-9]{6}z-smoke", run_id):
        raise ValueError("Use one unique reviewed smoke identity.")
    if not password or len(password) > 1024:
        raise ValueError("Existing synthetic authentication is required.")
    if not 0 < expires_epoch - time.time() <= 600:
        raise ValueError("Use a fresh bounded smoke window.")
    if service_date != datetime.now(KST).date().isoformat():
        raise ValueError("Benchmark day changed.")
    if any(p.is_symlink() or p.is_junction() for p in (journal, *journal.parents)):
        raise ValueError("Redirected journal path.")
    journal.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    record: dict[str, Any] = {
        "run_id": run_id,
        "status": "started",
        "profile": "benchmark",
        "request_limit": REQUEST_LIMIT,
        "automatic_retries": 0,
        "events": [],
        "orders": [],
    }

    def write(path: Path) -> None:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(record, stream, ensure_ascii=False, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())

    write(journal)

    def save() -> None:
        pending = journal.with_suffix(".pending")
        write(pending)
        os.replace(pending, journal)

    def request(
        label: str,
        method: str,
        path: str,
        expected: int = 200,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[dict[str, Any], str]:
        if len(record["events"]) >= REQUEST_LIMIT:
            raise ValueError("Smoke request budget exhausted.")
        if (
            time.time() >= expires_epoch
            or service_date != datetime.now(KST).date().isoformat()
        ):
            raise ValueError("Smoke window ended.")
        guard()
        event: dict[str, Any] = {"step": label, "state": "sent_or_not_sent"}
        record["events"].append(event)
        save()
        status, data, cookie = client.request(method, path, body, headers)
        if status != expected or not isinstance(data, dict):
            raise ValueError("Unexpected benchmark response.")
        event.update(state="confirmed", http_status=status)
        save()
        return data, cookie

    request("menus", "GET", "/api/menus")
    initial, _ = request("inventory-before", "GET", "/api/inventory")
    rows = initial.get("inventory")
    if not isinstance(rows, list):
        raise ValueError("Missing inventory.")
    now = datetime.now(KST).strftime("%H:%M:%S")
    selected = sorted(
        (
            row
            for row in rows
            if isinstance(row, dict)
            and row.get("restaurant_name") in CORNERS
            and row.get("service_date") == service_date
            and row.get("is_available") in (True, 1)
            and type(row.get("remaining")) is int
            and row["remaining"] >= 100000
            and row.get("opens_at", "99") <= now < row.get("closes_at", "00")
        ),
        key=lambda row: row["id"],
    )
    if len(selected) != 5 or {r["restaurant_name"] for r in selected} != CORNERS:
        raise ValueError("Require one reviewed high-stock item per corner.")
    sessions = []
    for index in range(2):
        username = f"load-{index:04d}"
        data, cookie = request(
            f"login-{index}",
            "POST",
            "/api/session",
            body={"username": username, "password": password},
        )
        jar: SimpleCookie = SimpleCookie()
        jar.load(cookie.split(", meal_login_csrf=")[0])
        if (
            data.get("user", {}).get("username") != username
            or data["user"].get("role") != "STUDENT"
            or "meal_session" not in jar
            or not isinstance(data.get("csrf_token"), str)
        ):
            raise ValueError("Unexpected synthetic identity.")
        sessions.append(
            {
                "Cookie": "meal_session=" + jar["meal_session"].value,
                "X-CSRF-Token": data["csrf_token"],
            }
        )
    for index, row in enumerate(selected):
        key = "loadgen-" + hashlib.sha256((run_id + str(index)).encode()).hexdigest()
        headers = {**sessions[index % 2], "Idempotency-Key": key}
        body = {"inventory_id": row["id"], "quantity": 1}
        created, _ = request(
            f"create-{index}", "POST", "/api/orders", 201, body, headers
        )
        order = created["order"]
        if (
            type(order.get("id")) is not int
            or order.get("inventory_id") != row["id"]
            or order.get("quantity") != 1
            or order.get("status") != "PLACED"
        ):
            raise ValueError("Unexpected created order.")
        record["orders"].append(
            {
                "id": order["id"],
                "inventory_id": row["id"],
                "restaurant": row["restaurant_name"],
                "username": f"load-{index % 2:04d}",
                "idempotency_key": key,
            }
        )
        save()
        repeated, _ = request(
            f"repeat-{index}", "POST", "/api/orders", 200, body, headers
        )
        if repeated.get("order") != order:
            raise ValueError("Same-key repeat changed the order.")
        cancelled, _ = request(
            f"cancel-{index}",
            "POST",
            f"/api/orders/{order['id']}/cancel",
            body={},
            headers=headers,
        )
        if (
            cancelled.get("order", {}).get("id") != order["id"]
            or cancelled["order"].get("status") != "CANCELLED"
        ):
            raise ValueError("Cancellation was not confirmed.")
    final, _ = request("inventory-after", "GET", "/api/inventory")
    if final != initial:
        raise ValueError("Stock did not return to the initial quantities.")
    for index, headers in enumerate(sessions):
        request(f"logout-{index}", "DELETE", "/api/session", headers=headers)
    record.update(
        status="PASS",
        actual_requests=len(record["events"]),
        created_orders=5,
        repeated_requests=5,
        cancelled_orders=5,
        stock_net_change=0,
        synthetic_students=2,
        logged_out_students=2,
    )
    save()
    return record
