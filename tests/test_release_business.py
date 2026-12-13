"""Synthetic release checks: bounded writes, identity, redaction, and real API."""

import copy
import json
from datetime import datetime, timezone

import pytest

from deploy.p4 import release_business as business
from deploy.p4.release import ReleaseError
from deploy.remote.core import RemoteUncertain

ROLE = "edge-app-01"
VERSION = "p4-" + "a" * 16
RUN = "release-business-test-20261209"
NOW = datetime(2026, 12, 9, 3, tzinfo=timezone.utc).timestamp()
STUDENT = {
    "id": 77,
    "username": "fixture-synthetic",
    "password": "local-only",
    "synthetic": True,
}
SCOPE = {
    "operation": "release",
    "role": ROLE,
    "vm_id": "fixture-reviewed-vm",
    "version": VERSION,
    "inventory_id": 91,
    "menu_id": 33,
    "service_date": "2026-12-09",
    "quantity": 1,
    "max_orders": 1,
    "expires_epoch": NOW + 300,
}


def document():
    return {
        "format": 1,
        "synthetic_student": copy.deepcopy(STUDENT),
        "authorizations": {RUN: copy.deepcopy(SCOPE)},
    }


class FakeHTTP:
    def __init__(self):
        self.calls = []
        self.order = None
        self.key = None
        self.created = 0
        self.cancelled = 0
        self.inventory = {
            "id": 91,
            "menu_id": 33,
            "supply": 5,
            "remaining": 5,
            "is_available": 1,
            "service_date": "2026-12-09",
            "opens_at": "00:00:00",
            "closes_at": "24:00:00",
        }
        self.fault_call = None
        self.wrong_identity_call = None
        self.concurrent_order = False
        self.login_user = {"id": 77, "username": "fixture-synthetic", "role": "STUDENT"}
        self.corrupt_inventory = False
        self.corrupt_receipt = False

    def __call__(self, method, path, body, headers):
        data = json.loads(body) if body else None
        self.calls.append((method, path, data, dict(headers)))
        call = len(self.calls)
        assert headers["Host"] == "campus-meals.test"
        assert headers["X-Forwarded-Proto"] == "https"
        assert headers["Origin"] == "https://campus-meals.test"
        response_headers = [("X-App-Node", ROLE), ("X-App-Version", VERSION)]
        status = 200
        if path == "/readyz":
            response = {"status": "ready"}
        elif path == "/api/inventory":
            response = {"inventory": [dict(self.inventory)]}
        elif path == "/api/session" and method == "POST":
            assert data == {
                "username": STUDENT["username"],
                "password": STUDENT["password"],
            }
            response = {"user": self.login_user, "csrf_token": "fixture-csrf"}
            response_headers.append(
                ("Set-Cookie", "meal_session=fixture-session; Secure; HttpOnly")
            )
        elif path == "/api/session" and method == "DELETE":
            response = {"logged_out": True}
        elif path == "/api/orders":
            assert headers["Cookie"] == "meal_session=fixture-session"
            assert headers["X-CSRF-Token"] == "fixture-csrf"
            assert data == {"inventory_id": 91, "quantity": 1}
            if self.order is None:
                status = 201
                self.created += 1
                self.key = headers["Idempotency-Key"]
                self.inventory["remaining"] -= 1
                self.order = {
                    "id": 102,
                    "user_id": 77,
                    "inventory_id": 91,
                    "quantity": 1,
                    "status": "PLACED",
                }
            else:
                assert headers["Idempotency-Key"] == self.key
            response = {"order": dict(self.order)}
            if self.corrupt_receipt:
                response = {"order": {"malformed": True}}
        elif path == "/api/orders/102/cancel":
            self.cancelled += 1
            self.order["status"] = "CANCELLED"
            self.inventory["remaining"] += 1
            if self.concurrent_order:
                self.inventory["remaining"] -= 1
            if self.corrupt_inventory:
                self.inventory["remaining"] = -1
            response = {"order": dict(self.order)}
        elif path == "/api/orders/102" and method == "GET":
            response = {"order": dict(self.order)}
        else:
            raise AssertionError("Unexpected fixture request")
        if call == self.fault_call:
            raise OSError("secret must not leave this transport")
        if call == self.wrong_identity_call:
            response_headers[0] = ("X-App-Node", "wrong-node")
        return status, response_headers, json.dumps(response).encode()


def run(fake, tmp_path, *, now=lambda: NOW):
    return business.workflow(
        business.Client(ROLE, VERSION, fake),
        STUDENT,
        SCOPE,
        tmp_path / "journal",
        RUN,
        now=now,
    )


def test_authorization_binds_every_reviewed_identity():
    student, scope = business.authorization(
        document(), ROLE, RUN, SCOPE["vm_id"], VERSION, NOW
    )
    assert student == STUDENT and scope == SCOPE


@pytest.mark.parametrize(
    "field,value",
    [
        ("operation", "recovery"),
        ("role", "edge-app-02"),
        ("vm_id", "different-vm"),
        ("version", "p4-" + "b" * 16),
        ("inventory_id", 0),
        ("menu_id", True),
        ("service_date", "2026-12-08"),
        ("quantity", 2),
        ("quantity", True),
        ("max_orders", 2),
        ("expires_epoch", NOW),
        ("expires_epoch", NOW + 3601),
    ],
)
def test_scope_mismatch_prevents_mutation(field, value):
    config = document()
    config["authorizations"][RUN][field] = value
    with pytest.raises(ReleaseError):
        business.authorization(config, ROLE, RUN, SCOPE["vm_id"], VERSION, NOW)


@pytest.mark.parametrize(
    "change",
    [
        "missing_run",
        "not_synthetic",
        "boolean_id",
        "empty_password",
        "unknown_key",
        "wrong_role",
        "invalid_run",
        "invalid_version",
    ],
)
def test_missing_or_unreviewed_scope_fails_closed(change):
    config = document()
    role, run_id, version = ROLE, RUN, VERSION
    if change == "missing_run":
        config["authorizations"] = {}
    elif change == "not_synthetic":
        config["synthetic_student"]["synthetic"] = False
    elif change == "boolean_id":
        config["synthetic_student"]["id"] = True
    elif change == "empty_password":
        config["synthetic_student"]["password"] = ""
    elif change == "unknown_key":
        config["arbitrary_path"] = "/tmp/unsafe"
    elif change == "wrong_role":
        role = "db-primary"
    elif change == "invalid_run":
        run_id = "../../escape"
    else:
        version = "unreviewed"
    with pytest.raises(ReleaseError):
        business.authorization(config, role, run_id, SCOPE["vm_id"], version, NOW)


def test_one_order_one_same_key_retry_cancel_and_private_result(tmp_path):
    fake = FakeHTTP()
    receipt = run(fake, tmp_path)
    assert receipt == {
        "status": "PASS",
        "role": ROLE,
        "version": VERSION,
        "created_orders": 1,
        "idempotent_retries": 1,
        "cancelled_orders": 1,
        "cancellation_confirmed": True,
        "inventory_consistent": True,
    }
    assert fake.created == fake.cancelled == 1
    assert fake.inventory["remaining"] == 5
    assert fake.calls[-1][:2] == ("DELETE", "/api/session")
    assert json.loads((tmp_path / "journal/result.json").read_text()) == receipt
    assert "local-only" not in json.dumps(receipt)
    assert "fixture-session" not in json.dumps(receipt)
    assert "fixture-csrf" not in json.dumps(receipt)
    assert not {"user_id", "inventory_id", "order_id", "request_key"} & receipt.keys()
    assert json.loads((tmp_path / "journal/order-received.json").read_text()) == {
        "order_id": 102
    }
    prior = len(fake.calls)
    with pytest.raises(ReleaseError, match="existing"):
        run(fake, tmp_path)
    assert len(fake.calls) == prior and fake.created == 1


@pytest.mark.parametrize("fault", [3, 4, 5, 6, 9])
def test_uncertain_writes_stop_without_followup_or_duplicate_orders(tmp_path, fault):
    fake = FakeHTTP()
    fake.fault_call = fault
    with pytest.raises(RemoteUncertain) as caught:
        run(fake, tmp_path)
    assert "secret" not in str(caught.value)
    assert len(fake.calls) == fault
    assert fake.created <= 1 and fake.cancelled <= 1
    assert (tmp_path / "journal/intent.json").exists()
    assert not (tmp_path / "journal/result.json").exists()
    with pytest.raises(ReleaseError):
        run(fake, tmp_path)
    assert len(fake.calls) == fault


@pytest.mark.parametrize("fault", [1, 2])
def test_wrong_node_is_rejected_before_login(tmp_path, fault):
    fake = FakeHTTP()
    fake.wrong_identity_call = fault
    with pytest.raises(ReleaseError):
        run(fake, tmp_path)
    assert all(method == "GET" for method, *_ in fake.calls)
    assert not (tmp_path / "journal").exists()


def test_wrong_identity_after_order_is_uncertain(tmp_path):
    fake = FakeHTTP()
    fake.wrong_identity_call = 4
    with pytest.raises(RemoteUncertain):
        run(fake, tmp_path)
    assert fake.created == 1 and fake.cancelled == 0 and len(fake.calls) == 4


def test_wrong_authenticated_identity_never_places_order(tmp_path):
    fake = FakeHTTP()
    fake.login_user["id"] = 88
    with pytest.raises(RemoteUncertain):
        run(fake, tmp_path)
    assert fake.created == 0 and len(fake.calls) == 3


@pytest.mark.parametrize(
    "field,value",
    [
        ("remaining", 0),
        ("is_available", 0),
        ("opens_at", "13:00:00"),
        ("closes_at", "11:59:59"),
        ("closes_at", "25:00:00"),
        ("closes_at", "invalid"),
    ],
)
def test_sold_out_or_closed_inventory_never_logs_in(tmp_path, field, value):
    fake = FakeHTTP()
    fake.inventory[field] = value
    with pytest.raises(ReleaseError):
        run(fake, tmp_path)
    assert len(fake.calls) == 2 and fake.created == 0


def test_competing_real_order_does_not_falsely_claim_global_restoration(tmp_path):
    fake = FakeHTTP()
    fake.concurrent_order = True
    receipt = run(fake, tmp_path)
    assert receipt["cancellation_confirmed"] and receipt["inventory_consistent"]
    assert "inventory_restored" not in receipt
    assert fake.inventory["remaining"] == 4


def test_corrupt_inventory_rejects_and_logs_out(tmp_path):
    fake = FakeHTTP()
    fake.corrupt_inventory = True
    with pytest.raises(ReleaseError):
        run(fake, tmp_path)
    assert fake.created == fake.cancelled == 1
    assert fake.calls[-1][:2] == ("DELETE", "/api/session")
    assert not (tmp_path / "journal/result.json").exists()


def test_malformed_order_receipt_stops_for_reconciliation(tmp_path):
    fake = FakeHTTP()
    fake.corrupt_receipt = True
    with pytest.raises(RemoteUncertain):
        run(fake, tmp_path)
    assert fake.created == 1 and len(fake.calls) == 4


@pytest.mark.parametrize(
    "call,expected_error", [(6, RemoteUncertain), (7, ReleaseError)]
)
def test_cancellation_and_readback_preserve_original_order_fields(
    tmp_path, call, expected_error
):
    fake = FakeHTTP()

    def transport(method, path, body, headers):
        status, response_headers, content = fake(method, path, body, headers)
        if len(fake.calls) == call:
            value = json.loads(content)
            value["order"]["quantity"] = 2
            content = json.dumps(value).encode()
        return status, response_headers, content

    with pytest.raises(expected_error):
        business.workflow(
            business.Client(ROLE, VERSION, transport),
            STUDENT,
            SCOPE,
            tmp_path / "journal",
            RUN,
            now=lambda: NOW,
        )
    assert fake.created == fake.cancelled == 1
    assert not (tmp_path / "journal/result.json").exists()
    if expected_error is RemoteUncertain:
        assert len(fake.calls) == call
    else:
        assert fake.calls[-1][:2] == ("DELETE", "/api/session")


@pytest.mark.parametrize(
    "filename,call_count", [("order-received.json", 4), ("result.json", 9)]
)
def test_failed_evidence_write_is_uncertain(
    tmp_path, monkeypatch, filename, call_count
):
    fake = FakeHTTP()
    original = business._save

    def save(path, value):
        if path.name == filename:
            raise OSError("guest disk full")
        return original(path, value)

    monkeypatch.setattr(business, "_save", save)
    with pytest.raises(RemoteUncertain):
        run(fake, tmp_path)
    assert len(fake.calls) == call_count


def test_scope_expires_before_order_then_only_session_cleanup(tmp_path):
    fake = FakeHTTP()
    moments = iter([NOW, NOW, NOW + 301])
    with pytest.raises(ReleaseError, match="expired"):
        run(fake, tmp_path, now=lambda: next(moments))
    assert fake.created == 0
    assert fake.calls[-1][:2] == ("DELETE", "/api/session")


@pytest.mark.parametrize("address", ["127.0.0.1", "0.0.0.0", "8.8.8.8", "::1"])
def test_direct_transport_rejects_non_guest_addresses(address):
    with pytest.raises((ReleaseError, ValueError)):
        business.DirectHTTP(address)


def test_preflight_is_local_read_only_and_has_only_safe_fields(tmp_path, monkeypatch):
    from deploy.remote.guest import GuestContext

    context = GuestContext(
        ROLE, tmp_path, {"vm_id": SCOPE["vm_id"], "ip": "172.23.97.11"}, RUN
    )
    path = tmp_path / "credentials.json"
    path.write_text(json.dumps(document()))
    calls = []

    def private(root, absolute, *, file=False):
        calls.append(absolute)
        return path if file else tmp_path / "journal"

    monkeypatch.setattr(business, "_private_path", private)
    monkeypatch.setattr(business.time, "time", lambda: NOW)
    result = business.preflight_business(context, VERSION)
    assert result == {
        "status": "PASS",
        "role": ROLE,
        "version": VERSION,
        "scope_validated": True,
    }
    assert calls[0] == business.CREDENTIAL_PATH
    assert not (tmp_path / "journal").exists()


def test_live_api_creates_only_one_order_and_restores_stock(
    app, accounts, inventory, tmp_path, monkeypatch
):
    """Use the actual Flask handlers/CSRF/cookie path and isolated MariaDB."""
    from conftest import ledger

    from app.db import now_kst

    monkeypatch.setenv("APP_NODE", ROLE)
    monkeypatch.setenv("APP_VERSION", VERSION)
    stock = inventory(3)
    http = app.test_client(use_cookies=False)

    def transport(method, path, body, headers):
        response = http.open(
            path,
            method=method,
            data=body,
            headers=headers,
            base_url="https://campus-meals.test",
        )
        return response.status_code, list(response.headers.items()), response.data

    client = business.Client(ROLE, VERSION, transport)
    with app.app_context():
        now = now_kst().timestamp()
    row = next(
        r
        for r in client.request("GET", "/api/inventory")["inventory"]
        if r["id"] == stock
    )
    student = {
        "id": accounts.users[0][0],
        "username": accounts.users[0][1],
        "password": accounts.password,
        "synthetic": True,
    }
    scope = dict(
        SCOPE,
        inventory_id=stock,
        menu_id=row["menu_id"],
        service_date=row["service_date"],
        expires_epoch=now + 300,
    )
    receipt = business.workflow(
        client, student, scope, tmp_path / "business", RUN, now=lambda: now
    )
    assert receipt["cancellation_confirmed"] and receipt["created_orders"] == 1
    observed = ledger(stock)
    assert observed["remaining"] == observed["supply"] == 3
    assert (
        observed["orders"] == observed["placed_events"] == observed["request_keys"] == 1
    )
