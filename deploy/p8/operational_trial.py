"""Bounded benchmark HTTP checks under an externally verified E operation lock.

A fresh journal permits two creates, two explicit idempotent repeats and two
cancellations. No automatic retry, redirect, credential logging or work login.
"""

import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Protocol

KST = timezone(timedelta(hours=9))
EDGES = ("edge-app-01", "edge-app-02")
NODES = frozenset(EDGES)


class Client(Protocol):
    def request(
        self,
        target: int,
        method: str,
        path: str,
        body: dict[str, Any] | None,
        headers: dict[str, str],
    ) -> tuple[int, dict[str, Any], dict[str, str]]: ...


class HTTPS:
    def __init__(self, addresses: list[str], ca_pem: str) -> None:
        if len(addresses) != 2 or len(set(addresses)) != 2:
            raise ValueError("Two pinned ingress addresses required")
        if not all(ipaddress.IPv4Address(a).is_private for a in addresses):
            raise ValueError("Project private ingress addresses required")
        self.addresses = addresses
        self.context = ssl.create_default_context(cadata=ca_pem)

    def request(
        self,
        target: int,
        method: str,
        path: str,
        body: dict[str, Any] | None,
        headers: dict[str, str],
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        if target not in (0, 1) or not self.context.check_hostname:
            raise ValueError("Pinned TLS target required")
        if self.context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("Certificate verification required")
        connection = http.client.HTTPSConnection(
            "campus-meals.test", context=self.context, timeout=8
        )
        try:
            raw = socket.create_connection((self.addresses[target], 443), timeout=8)
            try:
                connection.sock = self.context.wrap_socket(
                    raw, server_hostname="campus-meals.test"
                )
            except BaseException:
                raw.close()
                raise
            connection.request(
                method,
                path,
                json.dumps(body) if body is not None else None,
                {
                    "Host": "campus-meals.test",
                    "Content-Type": "application/json",
                    **headers,
                },
            )
            response = connection.getresponse()
            payload = response.read(2_000_001)
            if len(payload) > 2_000_000 or response.status not in (200, 201):
                raise ValueError("Expected bounded benchmark response absent")
            data = json.loads(payload)
            if not isinstance(data, dict):
                raise ValueError("Object response required")
            cookies: SimpleCookie = SimpleCookie()
            for name, value in response.getheaders():
                if name.lower() == "set-cookie":
                    cookies.load(value)
            return (
                response.status,
                data,
                {
                    "ingress": response.getheader("X-Meals-Ingress", ""),
                    "node": response.getheader("X-App-Node", ""),
                    "version": response.getheader("X-App-Version", ""),
                    "cache": response.getheader("X-Menu-Cache", ""),
                    "cookie": "meal_session=" + cookies["meal_session"].value
                    if "meal_session" in cookies
                    else "",
                },
            )
        finally:
            connection.close()


def workflow(
    client: Client,
    *,
    password: str,
    service_date: str,
    version: str,
    run_id: str,
    expires_epoch: float,
    journal: Path,
    guard: Callable[[], None],
    app_count: int = 2,
) -> dict[str, Any]:
    """Guard verifies this operation's server lock before every HTTP request."""
    if type(app_count) is not int or app_count not in (2, 3):
        raise ValueError("Review exactly two or three benchmark applications")
    nodes = NODES | {"app-03"} if app_count == 3 else NODES
    observed: list[set[str]] = [set(), set()]
    if not re.fullmatch(r"e-live-[0-9]{8}t[0-9]{6}z-trial-[12]", run_id):
        raise ValueError("Use a unique bounded trial identity")
    if (
        not re.fullmatch(r"p4-[a-f0-9]{16}", version)
        or not password
        or len(password) > 1024
    ):
        raise ValueError("Pinned release and existing synthetic credential required")
    if not 0 < expires_epoch - time.time() <= 3600:
        raise ValueError("Fresh bounded review required")
    if service_date != datetime.now(KST).date().isoformat():
        raise ValueError("Benchmark business day changed")
    if any(p.is_symlink() or p.is_junction() for p in (journal, *journal.parents)):
        raise ValueError("Redirected journal path")
    journal.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    record: dict[str, Any] = {"run_id": run_id, "status": "started", "events": []}

    def write(path: Path) -> None:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(record, stream)
            stream.flush()
            os.fsync(stream.fileno())

    write(journal)

    def save() -> None:
        pending = journal.with_suffix(".pending")
        write(pending)
        os.replace(pending, journal)

    def request(
        label: str,
        target: int,
        method: str,
        path: str,
        expected: int = 200,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        if (
            time.time() >= expires_epoch
            or service_date != datetime.now(KST).date().isoformat()
        ):
            raise ValueError("Trial review expired or day changed")
        guard()
        event: dict[str, Any] = {"step": label, "state": "sent_or_not_sent"}
        record["events"].append(event)
        save()
        status, data, meta = client.request(target, method, path, body, headers or {})
        if (
            status != expected
            or meta["node"] not in nodes
            or meta["version"] != version
            or (app_count == 3 and meta.get("ingress") != EDGES[target])
        ):
            raise ValueError("Unexpected benchmark response identity")
        observed[target].add(meta["node"])
        event.update(state="confirmed", http_status=status, node=meta["node"])
        if app_count == 3:
            event["ingress"] = EDGES[target]
        save()
        return data, meta

    for target in (0, 1):
        request("menu-" + str(target), target, "GET", "/api/menus")
    # Three GETs cover the second edge without extra requests or writes there.
    inventory, _ = request(
        "inventory-before", 1 if app_count == 3 else 0, "GET", "/api/inventory"
    )
    eligible = sorted(
        (
            row
            for row in inventory["inventory"]
            if row["is_available"]
            and row["price_won"] > 0
            and row["remaining"] >= 100000
            and row["service_date"] == service_date
        ),
        key=lambda row: row["id"],
    )
    if len(eligible) != 5:
        raise ValueError("Require five reviewed high-stock benchmark menus")
    sessions = []
    for index in (0, 1):
        username = "load-000" + str(index)
        data, meta = request(
            "login-" + str(index),
            0,
            "POST",
            "/api/session",
            body={"username": username, "password": password},
        )
        if (
            data["user"]["username"] != username
            or data["user"]["role"] != "STUDENT"
            or not meta["cookie"]
        ):
            raise ValueError("Expected synthetic student session absent")
        sessions.append(
            {
                "Cookie": meta["cookie"],
                "X-CSRF-Token": data["csrf_token"],
                "Idempotency-Key": hashlib.sha256(
                    (run_id + str(index)).encode()
                ).hexdigest(),
            }
        )
    if app_count == 3 and observed[0] != nodes:
        raise ValueError("Incomplete three-app coverage before order creation")
    orders = []
    created_nodes = []
    # One round-robin pool, adjacent creates; record actual app identity.
    for index in (0, 1):
        data, meta = request(
            "create-" + str(index),
            0,
            "POST",
            "/api/orders",
            expected=201,
            body={"inventory_id": eligible[index]["id"], "quantity": 1},
            headers=sessions[index],
        )
        order = data["order"]
        if (
            order["inventory_id"] != eligible[index]["id"]
            or order["quantity"] != 1
            or order["status"] != "PLACED"
        ):
            raise ValueError("Unexpected synthetic order")
        orders.append(order)
        created_nodes.append(meta["node"])
    for index in (0, 1):
        repeated, _ = request(
            "repeat-" + str(index),
            0,
            "POST",
            "/api/orders",
            body={"inventory_id": eligible[index]["id"], "quantity": 1},
            headers=sessions[index],
        )
        if repeated["order"] != orders[index]:
            raise ValueError("Idempotent repeat changed the order")
        cancelled, _ = request(
            "cancel-" + str(index),
            0,
            "POST",
            f"/api/orders/{orders[index]['id']}/cancel",
            body={},
            headers=sessions[index],
        )
        if (
            cancelled["order"]["id"] != orders[index]["id"]
            or cancelled["order"]["status"] != "CANCELLED"
        ):
            raise ValueError("Cancellation was not verified")
    final, _ = request("inventory-after", 1, "GET", "/api/inventory")
    if final != inventory:
        raise ValueError("Cancellation did not preserve the inventory")
    if app_count == 3 and observed[1] != nodes:
        raise ValueError("Incomplete three-app coverage at the second ingress")
    record.update(
        status="PASS",
        app_count=app_count,
        observed_nodes={
            edge: sorted(seen) for edge, seen in zip(EDGES, observed, strict=True)
        },
        created_orders=2,
        repeated_requests=2,
        cancelled_orders=2,
        order_ids=[row["id"] for row in orders],
        created_nodes=created_nodes,
        stock_net_change=0,
        automatic_retries=0,
        profile="benchmark",
    )
    save()
    return record
