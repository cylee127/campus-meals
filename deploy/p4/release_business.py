"""One explicitly authorized synthetic order per edge; secrets stay on that guest.

This is a future mutation handler, not a readiness probe. Merely importing the
module neither reads credentials nor contacts an application.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import stat
import time
from datetime import UTC, datetime, timedelta, timezone
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Protocol
from uuid import uuid4

from deploy.p4.release import ReleaseError
from deploy.remote.core import RUN, RemoteUncertain

if TYPE_CHECKING:
    from deploy.remote.guest import GuestContext

CREDENTIAL_PATH = "/etc/campus-meals/remote/release-business.json"
EDGE_ROLES = {"edge-app-01", "edge-app-02"}
VERSION = re.compile(r"p4-[a-f0-9]{16}")


class Transport(Protocol):
    def __call__(
        self, method: str, path: str, body: bytes | None, headers: dict[str, str]
    ) -> tuple[int, list[tuple[str, str]], bytes]: ...


class DirectHTTP:
    """Use only the already verified edge's existing private application listener."""

    def __init__(self, address: str) -> None:
        ip = ipaddress.IPv4Address(address)
        if not ip.is_private or ip.is_loopback or ip.is_unspecified:
            raise ReleaseError("Business requests require the verified private edge.")
        self.address = str(ip)

    def __call__(
        self, method: str, path: str, body: bytes | None, headers: dict[str, str]
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        connection = http.client.HTTPConnection(self.address, 15050, timeout=8)
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            content = response.read(2_000_001)
            if len(content) > 2_000_000:
                raise ValueError("Oversized response")
            return response.status, response.getheaders(), content
        finally:
            connection.close()


class Client:
    def __init__(self, role: str, version: str, transport: Transport) -> None:
        self.role, self.version, self.transport = role, version, transport
        self.cookie = ""
        self.csrf = ""

    def request(
        self,
        method: str,
        path: str,
        data: dict[str, Any] | None = None,
        *,
        expected: int = 200,
        key: str | None = None,
    ) -> dict[str, Any]:
        mutation = method != "GET"
        headers = {
            "Host": "campus-meals.test",
            "X-Forwarded-Proto": "https",
            "Origin": "https://campus-meals.test",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self.cookie:
            headers["Cookie"] = "meal_session=" + self.cookie
        if self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        if key:
            headers["Idempotency-Key"] = key
        try:
            status, received_headers, content = self.transport(
                method,
                path,
                json.dumps(data).encode() if data is not None else None,
                headers,
            )
            response_headers = {k.lower(): v for k, v in received_headers}
            if (
                response_headers.get("x-app-node") != self.role
                or response_headers.get("x-app-version") != self.version
            ):
                raise ValueError("Wrong application identity")
            if status != expected:
                if path == "/api/session" and status in (401, 403):
                    raise ReleaseError("Synthetic login was rejected.")
                raise ValueError("Unexpected business response status")
            value = json.loads(content)
            if not isinstance(value, dict):
                raise ValueError("Unexpected business response shape")
            for name, header in received_headers:
                if name.lower() == "set-cookie":
                    cookie: SimpleCookie = SimpleCookie()
                    cookie.load(header)
                    if "meal_session" in cookie:
                        self.cookie = cookie["meal_session"].value
            return value
        except ReleaseError:
            raise
        except (OSError, ValueError, CookieError, http.client.HTTPException):
            if mutation:
                raise RemoteUncertain(
                    "Business write result needs guest-side reconciliation."
                ) from None
            raise ReleaseError("Direct business observation failed.") from None


def _private_path(root: Path, absolute: str, *, file: bool = False) -> Path:
    path = root / absolute.lstrip("/")
    for parent in (path, *path.parents):
        if parent.is_symlink() or parent.is_junction():
            raise ReleaseError("Business verifier paths cannot traverse links.")
        if parent.exists():
            metadata = parent.stat()
            if metadata.st_uid != 0 or metadata.st_mode & 0o022:
                raise ReleaseError("Business verifier paths must be root controlled.")
    if file:
        metadata = path.stat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise ReleaseError("Business credentials require a private regular file.")
    return path


def authorization(
    document: dict[str, Any],
    role: str,
    run_id: str,
    vm_id: str,
    version: str,
    now: float,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if (
        role not in EDGE_ROLES
        or not RUN.fullmatch(run_id)
        or not VERSION.fullmatch(version)
        or set(document) != {"format", "synthetic_student", "authorizations"}
        or document.get("format") != 1
        or type(document.get("format")) is not int
    ):
        raise ReleaseError("Missing explicit synthetic business authorization.")
    student = document["synthetic_student"]
    scopes = document["authorizations"]
    if (
        not isinstance(student, dict)
        or set(student) != {"id", "username", "password", "synthetic"}
        or student.get("synthetic") is not True
        or type(student.get("id")) is not int
        or student["id"] <= 0
        or not isinstance(student.get("username"), str)
        or not 1 <= len(student["username"]) <= 128
        or not isinstance(student.get("password"), str)
        or not 1 <= len(student["password"]) <= 1024
        or not isinstance(scopes, dict)
        or run_id not in scopes
    ):
        raise ReleaseError("Use the explicitly reviewed synthetic student.")
    scope = scopes[run_id]
    required = {
        "operation",
        "role",
        "vm_id",
        "version",
        "inventory_id",
        "menu_id",
        "service_date",
        "quantity",
        "max_orders",
        "expires_epoch",
    }
    if not isinstance(scope, dict) or set(scope) != required:
        raise ReleaseError("Malformed business authorization scope.")
    if (
        scope["operation"] not in ("release", "rollback")
        or scope["role"] != role
        or scope["vm_id"] != vm_id
        or scope["version"] != version
        or any(
            type(scope[k]) is not int or scope[k] <= 0
            for k in ("inventory_id", "menu_id")
        )
        or type(scope["quantity"]) is not int
        or scope["quantity"] != 1
        or type(scope["max_orders"]) is not int
        or scope["max_orders"] != 1
        or type(scope["expires_epoch"]) not in (int, float)
        or not 0 < scope["expires_epoch"] - now <= 3600
        or scope["service_date"]
        != datetime.fromtimestamp(now, UTC)
        .astimezone(timezone(timedelta(hours=9)))
        .date()
        .isoformat()
    ):
        raise ReleaseError("Business authorization is stale or exceeds its scope.")
    return student, scope


def _save(path: Path, value: dict[str, Any]) -> None:
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def _inventory(client: Client, scope: dict[str, Any]) -> dict[str, Any]:
    rows = client.request("GET", "/api/inventory").get("inventory")
    if not isinstance(rows, list):
        raise ReleaseError("Expected the current business inventory.")
    found = [
        r for r in rows if isinstance(r, dict) and r.get("id") == scope["inventory_id"]
    ]
    if len(found) != 1:
        raise ReleaseError("The reviewed inventory is not currently available.")
    row = found[0]
    if (
        row.get("menu_id") != scope["menu_id"]
        or row.get("service_date") != scope["service_date"]
        or type(row.get("remaining")) is not int
        or type(row.get("supply")) is not int
        or not 0 <= row["remaining"] <= row["supply"]
        or row.get("is_available") not in (True, 1)
    ):
        raise ReleaseError("Inventory identity or ledger is not valid.")
    return row


def _open_inventory(row: dict[str, Any], now: float) -> None:
    bounds = []
    for key in ("opens_at", "closes_at"):
        value = row.get(key)
        if not isinstance(value, str) or not re.fullmatch(r"\d{2}:\d{2}:\d{2}", value):
            raise ReleaseError("The business window is not available.")
        hours, minutes, seconds = (int(part) for part in value.split(":"))
        if (
            hours > 24
            or minutes > 59
            or seconds > 59
            or (hours == 24 and (minutes or seconds))
        ):
            raise ReleaseError("The business window is not valid.")
        bounds.append(hours * 3600 + minutes * 60 + seconds)
    current = datetime.fromtimestamp(now, timezone(timedelta(hours=9)))
    daytime = current.hour * 3600 + current.minute * 60 + current.second
    if (
        row["service_date"] != current.date().isoformat()
        or not bounds[0] <= daytime < bounds[1]
    ):
        raise ReleaseError("The reviewed inventory is outside its business window.")


def workflow(
    client: Client,
    student: dict[str, Any],
    scope: dict[str, Any],
    journal: Path,
    run_id: str,
    *,
    now: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Bounded writes with durable intent; a failed run is never silently repeated."""
    if journal.exists():
        raise ReleaseError("Preserve the existing business verification journal.")
    if client.request("GET", "/readyz").get("status") != "ready":
        raise ReleaseError("The reviewed application is not ready.")
    before = _inventory(client, scope)
    if before["remaining"] < 1:
        raise ReleaseError("The reviewed inventory is sold out.")
    _open_inventory(before, now())
    journal.mkdir(mode=0o700, parents=True, exist_ok=False)
    key = "release-check-" + uuid4().hex
    _save(
        journal / "intent.json",
        {
            "run_id": run_id,
            "role": client.role,
            "version": client.version,
            "inventory_id": scope["inventory_id"],
            "quantity": 1,
            "request_key": key,
            "maximum_orders": 1,
        },
    )
    order_id: int | None = None
    cancel_attempted = False
    cancelled = False
    uncertain = False
    try:
        if now() >= scope["expires_epoch"]:
            raise ReleaseError("Business authorization expired before mutation.")
        login = client.request(
            "POST",
            "/api/session",
            {"username": student["username"], "password": student["password"]},
        )
        user = login.get("user", {})
        if (
            not isinstance(user, dict)
            or user.get("id") != student["id"]
            or user.get("username") != student["username"]
            or user.get("role") != "STUDENT"
            or not client.cookie
            or not isinstance(login.get("csrf_token"), str)
            or not login["csrf_token"]
        ):
            raise RemoteUncertain(
                "Unexpected authenticated identity; inspect privately."
            )
        client.csrf = login["csrf_token"]
        if now() >= scope["expires_epoch"]:
            raise ReleaseError("Business authorization expired before ordering.")
        body = {"inventory_id": scope["inventory_id"], "quantity": 1}
        order = client.request("POST", "/api/orders", body, expected=201, key=key).get(
            "order", {}
        )
        if not isinstance(order, dict) or type(order.get("id")) is not int:
            raise RemoteUncertain("Order receipt is malformed; inspect privately.")
        order_id = order["id"]
        _save(journal / "order-received.json", {"order_id": order_id})
        for field, expected in (
            ("inventory_id", scope["inventory_id"]),
            ("quantity", 1),
            ("status", "PLACED"),
            ("user_id", student["id"]),
        ):
            if order.get(field) != expected:
                raise RemoteUncertain("Order scope differs from the reviewed request.")
        retried = client.request("POST", "/api/orders", body, key=key).get("order", {})
        if retried != order:
            raise RemoteUncertain("The idempotency retry changed its order receipt.")
        cancel_attempted = True
        result = client.request("POST", f"/api/orders/{order_id}/cancel", {}).get(
            "order", {}
        )
        expected_cancelled = {**order, "status": "CANCELLED"}
        if result != expected_cancelled:
            raise RemoteUncertain("Cancellation is not confirmed; inspect privately.")
        cancelled = True
        fetched = client.request("GET", f"/api/orders/{order_id}").get("order", {})
        if fetched != expected_cancelled:
            raise ReleaseError("The cancelled order cannot be read back.")
        # A concurrent real order may legitimately change the remaining stock.
        # The controller must separately reconcile the primary DB ledger before
        # it calls inventory restoration proven or commits this node.
        _inventory(client, scope)
    except RemoteUncertain:
        uncertain = True
        raise
    except OSError:
        uncertain = True
        raise RemoteUncertain(
            "Business evidence could not be stored; reconcile privately."
        ) from None
    finally:
        if not uncertain:
            if order_id is not None and not cancel_attempted:
                # Only the known single order is eligible for one cleanup attempt.
                value = client.request(
                    "POST", f"/api/orders/{order_id}/cancel", {}
                ).get("order", {})
                if (
                    not isinstance(value, dict)
                    or value.get("id") != order_id
                    or value.get("status") != "CANCELLED"
                ):
                    raise RemoteUncertain("Known order cleanup needs reconciliation.")
                cancelled = True
            if client.cookie and client.csrf:
                if (
                    client.request("DELETE", "/api/session").get("logged_out")
                    is not True
                ):
                    raise RemoteUncertain(
                        "Synthetic session cleanup needs reconciliation."
                    )
    if not cancelled:
        raise ReleaseError("A successful business check requires cancellation.")
    receipt = {
        "status": "PASS",
        "role": client.role,
        "version": client.version,
        "created_orders": 1,
        "idempotent_retries": 1,
        "cancelled_orders": 1,
        "cancellation_confirmed": True,
        "inventory_consistent": True,
    }
    try:
        _save(journal / "result.json", receipt)
    except OSError:
        raise RemoteUncertain("Business result was not durably recorded.") from None
    return receipt


def _prepare(
    context: GuestContext, version: str
) -> tuple[dict[str, Any], dict[str, Any], Path]:
    try:
        path = _private_path(context.root, CREDENTIAL_PATH, file=True)
        document = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ReleaseError("Expected a synthetic authorization object.")
        student, scope = authorization(
            document,
            context.role,
            context.run_id,
            context.inventory_identity["vm_id"],
            version,
            time.time(),
        )
        journal = _private_path(
            context.root,
            f"/var/lib/campus-meals/remote/releases/{context.run_id}/business",
        )
        if journal.exists():
            raise ReleaseError("Preserve the existing business verification journal.")
        DirectHTTP(context.inventory_identity["ip"])
        return student, scope, journal
    except (OSError, ValueError, KeyError):
        raise ReleaseError(
            "Synthetic business preflight is not ready; inspect on the guest."
        ) from None


def preflight_business(context: GuestContext, version: str) -> dict[str, Any]:
    """Read the fixed private scope; do not log in, order, or install anything."""
    _prepare(context, version)
    return {
        "status": "PASS",
        "role": context.role,
        "version": version,
        "scope_validated": True,
    }


def run_business(context: GuestContext, version: str) -> dict[str, Any]:
    student, scope, journal = _prepare(context, version)
    client = Client(context.role, version, DirectHTTP(context.inventory_identity["ip"]))
    return workflow(client, student, scope, journal, context.run_id)
