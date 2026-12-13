"""Bounded HTTP state machine, durable intent failures and real application flow."""

import copy
import json
import time
from datetime import datetime

import pytest

from deploy.p8 import operational_trial as trial

VERSION = "p4-0123456789abcdef"


def options(tmp_path):
    return dict(
        password="synthetic-credential-only",
        service_date=datetime.now(trial.KST).date().isoformat(),
        version=VERSION,
        run_id="e-live-20261210t223500z-trial-1",
        expires_epoch=time.time() + 300,
        journal=tmp_path / "trial.json",
        guard=lambda: None,
    )


class Fake:
    def __init__(self, day, fail=0):
        self.day = day
        self.calls = []
        self.orders = {}
        self.fail = fail

    def request(self, target, method, path, body, headers):
        self.calls.append((target, method, path))
        count = len(self.calls)
        if count == self.fail:
            raise TimeoutError("Synthetic response loss")
        meta = {
            "node": "edge-app-0" + str(1 + count % 2),
            "version": VERSION,
            "cookie": "meal_session=synthetic-cookie",
            "cache": "MISS",
        }
        if path == "/api/menus":
            return 200, {"menus": []}, meta
        if path == "/api/inventory":
            return (
                200,
                {
                    "inventory": [
                        {
                            "id": i,
                            "is_available": True,
                            "price_won": 1000,
                            "remaining": 100000,
                            "service_date": self.day,
                        }
                        for i in range(1, 6)
                    ]
                },
                meta,
            )
        if path == "/api/session":
            return (
                200,
                {
                    "user": {"username": body["username"], "role": "STUDENT"},
                    "csrf_token": "synthetic-csrf",
                },
                meta,
            )
        if path == "/api/orders":
            key = headers["Idempotency-Key"]
            if key in self.orders:
                return 200, {"order": copy.deepcopy(self.orders[key])}, meta
            order = {
                "id": len(self.orders) + 1,
                "inventory_id": body["inventory_id"],
                "quantity": body["quantity"],
                "status": "PLACED",
            }
            self.orders[key] = order
            return 201, {"order": copy.deepcopy(order)}, meta
        assert path.endswith("/cancel")
        order = next(
            o for o in self.orders.values() if o["id"] == int(path.split("/")[3])
        )
        order["status"] = "CANCELLED"
        return 200, {"order": copy.deepcopy(order)}, meta


class GrowthFake(Fake):
    def __init__(self, day, *, fail=0, missing=None, wrong_ingress=False):
        super().__init__(day, fail)
        self.missing = missing
        self.wrong_ingress = wrong_ingress
        self.edges = ("edge-app-01", "edge-app-02")

    def request(self, target, method, path, body, headers):
        status, data, meta = super().request(target, method, path, body, headers)
        pool = self.edges if self.missing == target else (*self.edges, "app-03")
        count = sum(edge == target for edge, *_ in self.calls)
        meta["node"] = pool[(count - 1) % len(pool)]
        meta["ingress"] = self.edges[1 - target if self.wrong_ingress else target]
        return status, data, meta


def test_growth_covers_every_app_behind_both_edges_without_extra_writes(tmp_path):
    args = options(tmp_path)
    fake = GrowthFake(args["service_date"])
    result = trial.workflow(fake, app_count=3, **args)
    assert result["status"] == "PASS" and result["app_count"] == 3
    assert result["observed_nodes"] == dict.fromkeys(
        fake.edges, ["app-03", *fake.edges]
    )
    assert len(fake.calls) == 12 and len(fake.orders) == 2
    assert all(method == "GET" for target, method, _ in fake.calls if target == 1)
    assert all(o["status"] == "CANCELLED" for o in fake.orders.values())
    assert result["stock_net_change"] == result["automatic_retries"] == 0
    assert {e["ingress"] for e in result["events"]} == set(fake.edges)
    assert args["password"] not in args["journal"].read_text()


@pytest.mark.parametrize("missing", [0, 1])
def test_growth_refuses_partial_coverage_without_a_thirteenth_request(
    tmp_path, missing
):
    args = options(tmp_path)
    fake = GrowthFake(args["service_date"], missing=missing)
    with pytest.raises(ValueError, match="coverage"):
        trial.workflow(fake, app_count=3, **args)
    assert len(fake.calls) == (5 if missing == 0 else 12)
    assert len(fake.orders) == (0 if missing == 0 else 2)
    assert json.loads(args["journal"].read_text())["status"] != "PASS"


def test_wrong_actual_ingress_fails_before_login(tmp_path):
    args = options(tmp_path)
    fake = GrowthFake(args["service_date"], wrong_ingress=True)
    with pytest.raises(ValueError, match="identity"):
        trial.workflow(fake, app_count=3, **args)
    assert len(fake.calls) == 1


def test_two_app_default_rejects_unapproved_third_backend(tmp_path):
    args = options(tmp_path)
    fake = GrowthFake(args["service_date"])
    with pytest.raises(ValueError, match="identity"):
        trial.workflow(fake, **args)
    assert not fake.orders


@pytest.mark.parametrize("value", [True, 3.0, "3", 1, 4])
def test_invalid_app_count_fails_before_http(tmp_path, value):
    args = options(tmp_path)
    fake = GrowthFake(args["service_date"])
    with pytest.raises(ValueError):
        trial.workflow(fake, app_count=value, **args)
    assert not fake.calls and not args["journal"].exists()


@pytest.mark.parametrize("failure", [6, 7, 8, 9, 10, 11])
def test_growth_does_not_retry_unknown_writes(tmp_path, failure):
    args = options(tmp_path)
    fake = GrowthFake(args["service_date"], fail=failure)
    with pytest.raises(TimeoutError):
        trial.workflow(fake, app_count=3, **args)
    assert len(fake.calls) == failure
    assert (
        json.loads(args["journal"].read_text())["events"][-1]["state"]
        == "sent_or_not_sent"
    )


def test_exact_bounds_and_no_credentials_in_journal(tmp_path):
    args = options(tmp_path)
    fake = Fake(args["service_date"])
    result = trial.workflow(fake, **args)
    assert (
        result["created_orders"]
        == result["repeated_requests"]
        == result["cancelled_orders"]
        == 2
    )
    assert len(fake.orders) == 2 and all(
        o["status"] == "CANCELLED" for o in fake.orders.values()
    )
    assert len(fake.calls) == 12 and result["stock_net_change"] == 0
    text = args["journal"].read_text()
    assert all(
        secret not in text
        for secret in (args["password"], "synthetic-cookie", "synthetic-csrf")
    )
    with pytest.raises(FileExistsError):
        trial.workflow(fake, **args)
    assert len(fake.calls) == 12


@pytest.mark.parametrize("failure", range(1, 13))
def test_unknown_http_outcome_never_retries_or_cancels_automatically(tmp_path, failure):
    args = options(tmp_path)
    fake = Fake(args["service_date"], failure)
    with pytest.raises(TimeoutError):
        trial.workflow(fake, **args)
    assert len(fake.calls) == failure
    record = json.loads(args["journal"].read_text())
    assert (
        record["status"] == "started"
        and record["events"][-1]["state"] == "sent_or_not_sent"
    )


def test_lock_failure_prevents_first_http_request(tmp_path):
    args = options(tmp_path)
    fake = Fake(args["service_date"])

    def denied():
        raise ValueError("Lock changed")

    args["guard"] = denied
    with pytest.raises(ValueError, match="Lock"):
        trial.workflow(fake, **args)
    assert fake.calls == []


def test_intent_write_failure_prevents_network(tmp_path, monkeypatch):
    args = options(tmp_path)
    fake = Fake(args["service_date"])

    def broken(*a):
        raise OSError("Synthetic disk failure")

    monkeypatch.setattr(trial.os, "replace", broken)
    with pytest.raises(OSError):
        trial.workflow(fake, **args)
    assert fake.calls == []


def test_confirmed_response_record_failure_stops_next_request(tmp_path, monkeypatch):
    args = options(tmp_path)
    fake = Fake(args["service_date"])
    replace = trial.os.replace
    calls = []

    def broken(*a):
        calls.append(a)
        if len(calls) == 2:
            raise OSError("Synthetic confirmation failure")
        replace(*a)

    monkeypatch.setattr(trial.os, "replace", broken)
    with pytest.raises(OSError):
        trial.workflow(fake, **args)
    assert len(fake.calls) == 1


@pytest.mark.parametrize(
    "field,value",
    [
        ("service_date", "2000-01-01"),
        ("expires_epoch", 0),
        ("run_id", "work"),
        ("version", "unknown"),
        ("password", ""),
    ],
)
def test_unreviewed_scope_rejected_before_journal_and_http(tmp_path, field, value):
    args = options(tmp_path)
    fake = Fake(args["service_date"])
    args[field] = value
    with pytest.raises(ValueError):
        trial.workflow(fake, **args)
    assert fake.calls == [] and not args["journal"].exists()


def test_wrong_backend_identity_stops_without_credentials_in_error(tmp_path):
    args = options(tmp_path)
    fake = Fake(args["service_date"])
    request = fake.request

    def bad(*a):
        status, data, meta = request(*a)
        meta["node"] = "unreviewed"
        return status, data, meta

    fake.request = bad
    with pytest.raises(ValueError, match="identity"):
        trial.workflow(fake, **args)
    assert len(fake.calls) == 1


def test_real_application_two_orders_repeats_cancellations_and_stock_preserved(
    app, tmp_path, monkeypatch
):
    from werkzeug.security import generate_password_hash

    from app.db import transaction

    fixed = app.config["NOW"]()
    day = fixed.date().isoformat()
    args = options(tmp_path)
    args["service_date"] = day

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return fixed

    monkeypatch.setattr(trial, "datetime", Clock)
    monkeypatch.setenv("APP_VERSION", VERSION)
    with app.app_context(), transaction() as cur:
        hashed = generate_password_hash(args["password"], method="pbkdf2:sha256:10000")
        cur.executemany(
            "INSERT INTO users(username,password_hash,role) VALUES (%s,%s,'STUDENT')",
            [(n, hashed) for n in ("load-0000", "load-0001")],
        )
        cur.execute(
            "SELECT MIN(id) id FROM menus WHERE is_available AND price_won>0 GROUP BY restaurant_id"
        )
        for row in cur.fetchall():
            cur.execute(
                "INSERT INTO daily_inventory(menu_id,service_date,supply,remaining,opens_at,closes_at) VALUES (%s,%s,100000,100000,'00:00:00','24:00:00')",
                (row["id"], day),
            )

    class Actual:
        def request(self, target, method, path, body, headers):
            monkeypatch.setenv("APP_NODE", "edge-app-0" + str(target + 1))
            response = app.test_client(use_cookies=False).open(
                path, method=method, json=body, headers=headers
            )
            return (
                response.status_code,
                response.get_json(),
                {
                    "node": response.headers["X-App-Node"],
                    "version": response.headers["X-App-Version"],
                    "cookie": response.headers.get("Set-Cookie", "").split(";")[0],
                },
            )

    result = trial.workflow(Actual(), **args)
    assert result["status"] == "PASS" and len(result["order_ids"]) == 2
    with app.app_context(), transaction() as cur:
        cur.execute(
            "SELECT status,quantity FROM orders WHERE id IN %s",
            (tuple(result["order_ids"]),),
        )
        assert all(
            row["status"] == "CANCELLED" and row["quantity"] == 1
            for row in cur.fetchall()
        )
