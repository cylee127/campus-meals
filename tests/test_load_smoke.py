import copy
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from scenarios import smoke


class FakeClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.inventory = {
            "inventory": [
                {
                    "id": index + 1,
                    "restaurant_name": name,
                    "service_date": datetime.now(smoke.KST).date().isoformat(),
                    "is_available": True,
                    "remaining": 100000,
                    "opens_at": "00:00:00",
                    "closes_at": "24:00:00",
                }
                for index, name in enumerate(sorted(smoke.CORNERS))
            ]
        }
        self.orders: dict[str, dict[str, Any]] = {}
        self.fail_at: int | None = None
        self.repeat_wrong = False
        self.stock_wrong = False

    def request(self, method, path, body=None, headers=None):
        self.calls.append((method, path))
        if self.fail_at == len(self.calls):
            raise TimeoutError("uncertain HTTP outcome")
        if path == "/api/menus":
            return 200, {"menus": []}, ""
        if path == "/api/inventory":
            value = copy.deepcopy(self.inventory)
            if self.stock_wrong and self.orders:
                value["inventory"][0]["remaining"] -= 1
            return 200, value, ""
        if path == "/api/session":
            if method == "DELETE":
                return 200, {"status": "ok"}, ""
            return (
                200,
                {
                    "user": {"username": body["username"], "role": "STUDENT"},
                    "csrf_token": "secret-csrf",
                },
                "meal_session=secret-cookie; HttpOnly",
            )
        if path == "/api/orders":
            key = headers["Idempotency-Key"]
            if key in self.orders:
                order = copy.deepcopy(self.orders[key])
                if self.repeat_wrong:
                    order["id"] += 100
                return 200, {"order": order}, ""
            order = {"id": len(self.orders) + 1, **body, "status": "PLACED"}
            self.orders[key] = copy.deepcopy(order)
            return 201, {"order": order}, ""
        if path.endswith("/cancel"):
            return (
                200,
                {"order": {"id": int(path.split("/")[3]), "status": "CANCELLED"}},
                "",
            )
        raise AssertionError("Unexpected request")


def execute(client, tmp_path, **changes):
    args = {
        "password": "secret-password",
        "service_date": datetime.now(smoke.KST).date().isoformat(),
        "run_id": "loadgen-20261211t130000z-smoke",
        "expires_epoch": time.time() + 120,
        "journal": tmp_path / "smoke.json",
        "guard": lambda: None,
        **changes,
    }
    return smoke.workflow(client, **args)


def test_all_five_corners_two_students_and_exact_bounded_requests(tmp_path):
    client = FakeClient()
    result = execute(client, tmp_path)
    assert result["status"] == "PASS"
    assert result["actual_requests"] == len(client.calls) == 22
    assert len(client.orders) == result["created_orders"] == 5
    assert result["repeated_requests"] == result["cancelled_orders"] == 5
    assert result["stock_net_change"] == result["automatic_retries"] == 0
    assert {r["restaurant"] for r in result["orders"]} == smoke.CORNERS
    assert {r["username"] for r in result["orders"]} == {"load-0000", "load-0001"}
    raw = (tmp_path / "smoke.json").read_text()
    assert all(
        s not in raw for s in ("secret-password", "secret-cookie", "secret-csrf")
    )
    assert client.calls[-2:] == [("DELETE", "/api/session")] * 2


@pytest.mark.parametrize("fail_at", [1, 3, 5, 6, 7, 19, 22])
def test_uncertain_http_is_never_retried_and_intent_is_retained(tmp_path, fail_at):
    client = FakeClient()
    client.fail_at = fail_at
    with pytest.raises(TimeoutError):
        execute(client, tmp_path)
    assert len(client.calls) == fail_at
    record = json.loads((tmp_path / "smoke.json").read_text())
    assert record["status"] == "started"
    assert record["events"][-1]["state"] == "sent_or_not_sent"


@pytest.mark.parametrize(
    "changed", ["missing", "duplicate", "wrong-date", "sold-out", "closed"]
)
def test_invalid_cohort_stops_before_authentication(tmp_path, changed):
    client = FakeClient()
    rows = client.inventory["inventory"]
    if changed == "missing":
        rows.pop()
    elif changed == "duplicate":
        rows[0]["restaurant_name"] = rows[1]["restaurant_name"]
    elif changed == "wrong-date":
        rows[0]["service_date"] = "2000-01-01"
    elif changed == "sold-out":
        rows[0]["remaining"] = 0
    else:
        rows[0]["closes_at"] = "00:00:00"
    with pytest.raises(ValueError, match="one reviewed"):
        execute(client, tmp_path)
    assert len(client.calls) == 2


@pytest.mark.parametrize(
    "change",
    [
        {"run_id": "old"},
        {"password": ""},
        {"service_date": "2000-01-01"},
        {"expires_epoch": 0},
        {"expires_epoch": float("nan")},
    ],
)
def test_invalid_execution_scope_sends_nothing(tmp_path, change):
    client = FakeClient()
    with pytest.raises(ValueError):
        execute(client, tmp_path, **change)
    assert not client.calls


def test_existing_run_cannot_repeat_orders(tmp_path):
    client = FakeClient()
    execute(client, tmp_path)
    with pytest.raises(FileExistsError):
        execute(client, tmp_path)
    assert len(client.calls) == 22


def test_global_request_cap_stops_before_next_request(tmp_path, monkeypatch):
    monkeypatch.setattr(smoke, "REQUEST_LIMIT", 2)
    client = FakeClient()
    with pytest.raises(ValueError, match="budget"):
        execute(client, tmp_path)
    assert len(client.calls) == 2


def test_guard_failure_prevents_transmission(tmp_path):
    client = FakeClient()

    def guard():
        raise ValueError("scope expired")

    with pytest.raises(ValueError, match="scope expired"):
        execute(client, tmp_path, guard=guard)
    assert not client.calls


def test_same_key_different_order_aborts_without_more_writes(tmp_path):
    client = FakeClient()
    client.repeat_wrong = True
    with pytest.raises(ValueError, match="Same-key"):
        execute(client, tmp_path)
    assert len(client.orders) == 1 and len(client.calls) == 6


def test_stock_mismatch_is_not_reported_as_pass(tmp_path):
    client = FakeClient()
    client.stock_wrong = True
    with pytest.raises(ValueError, match="Stock"):
        execute(client, tmp_path)
    assert len(client.calls) == 20
    assert json.loads((tmp_path / "smoke.json").read_text())["status"] == "started"


def test_journal_write_failure_prevents_request(tmp_path, monkeypatch):
    client = FakeClient()
    original = smoke.os.replace

    def fail_pending(source: Path, destination: Path):
        raise OSError("cannot persist intent")

    monkeypatch.setattr(smoke.os, "replace", fail_pending)
    with pytest.raises(OSError):
        execute(client, tmp_path)
    monkeypatch.setattr(smoke.os, "replace", original)
    assert not client.calls
