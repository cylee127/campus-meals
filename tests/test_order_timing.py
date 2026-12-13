"""Order telemetry is opt-in, aggregate only and never a source of business state."""

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest
from conftest import ledger
from flask import Response
from pymysql.err import OperationalError

from app import create_app, orders
from app import order_timing as timing


@pytest.mark.parametrize(
    ("flag", "db", "active"),
    [
        (None, "campus_meals_test", False),
        ("0", "campus_meals_test", False),
        ("true", "campus_meals_bench", False),
        ("1", "campus_meals", False),
        ("1", "unknown", False),
        ("1", "campus_meals_bench", True),
        ("1", "campus_meals_test", True),
    ],
)
def test_gate(monkeypatch, flag, db, active):
    if flag is None:
        monkeypatch.delenv("ORDER_TIMING", raising=False)
    else:
        monkeypatch.setenv("ORDER_TIMING", flag)
    app = create_app({"TESTING": True, "DB_NAME": db})
    assert ("order_timing" in app.extensions) == active


def test_disabled_paths_never_start_a_clock(monkeypatch):
    app = create_app(
        {"TESTING": True, "ORDER_TIMING": True, "DB_NAME": "campus_meals_test"}
    )

    def forbid():
        raise AssertionError("unexpected timer")

    monkeypatch.setattr(timing, "perf_counter_ns", forbid)
    client = app.test_client()
    assert client.post("/orders").status_code == 302
    assert client.get("/api/orders").status_code == 401
    app.config["DB_NAME"] = "campus_meals"
    assert client.post("/api/orders").status_code == 401
    assert client.get("/metrics").status_code == 404


def test_worker_window_and_slow_boundary(monkeypatch):
    minutes = iter([60, 119, 120])
    monkeypatch.setattr(timing, "time", lambda: next(minutes))
    reports = []
    store = timing.OrderTimings(reports.append)
    for n in (700_000_000, 700_000_001, 5_000_000_000):
        t = timing._Trace()
        t.elapsed.update(handler=n, write=n - 20)
        t.calls.update(handler=1, write=1, sql=11)
        store.record(t, "created")
    assert len(reports) == 1
    store.flush()
    store.flush()
    a, b = reports
    assert [a["minute_utc"], b["minute_utc"]] == [60, 120]
    assert a["sql_calls"] == {"created": 22}
    i = a["upper_ms"].index(700)
    assert a["created"]["handler"]["bins"][i : i + 2] == [1, 1]
    assert a["handler_over_700ms"] == {
        "count": 1,
        "stage_ns": {"handler": 700_000_001, "write": 699_999_981},
    }
    assert b["created"]["handler"]["bins"][-1] == 1


def test_simultaneous_scopes_do_not_mix(monkeypatch):
    app = create_app(
        {"TESTING": True, "ORDER_TIMING": True, "DB_NAME": "campus_meals_test"}
    )
    barrier = Barrier(2, timeout=5)
    reports = []
    app.extensions["order_timing"] = timing.OrderTimings(reports.append)
    monkeypatch.setattr(timing, "time", lambda: 1)

    @timing.measure_submit
    def view():
        with timing.phase("write"):
            barrier.wait()
            with timing.phase("commit"):
                pass
            return Response(status=201)

    def invoke(_):
        with app.test_request_context("/api/orders", method="POST"):
            assert view().status_code == 201
            assert timing._active.get() is None

    with ThreadPoolExecutor(2) as pool:
        list(pool.map(invoke, range(2)))
    app.extensions["order_timing"].flush()
    assert reports[0]["outcomes"] == {"created": 2}
    assert reports[0]["created"]["write_commit"]["calls"] == 2


def test_failed_export_does_not_hide_response_or_error(monkeypatch):
    app = create_app(
        {"TESTING": True, "ORDER_TIMING": True, "DB_NAME": "campus_meals_test"}
    )

    def fail(*args):
        raise OSError("unavailable")

    monkeypatch.setattr(app.extensions["order_timing"], "record", fail)
    with app.test_request_context("/api/orders", method="POST"):
        assert timing.measure_submit(lambda: Response(status=201))().status_code == 201
        with pytest.raises(ValueError, match="original"):

            @timing.measure_submit
            def bad():
                raise ValueError("original")

            bad()
        assert timing._active.get() is None


def sign_in(app, accounts, enabled=True):
    instance = create_app(
        {"TESTING": True, "NOW": app.config["NOW"], "ORDER_TIMING": enabled}
    )
    reports = []
    if enabled:
        assert "order_timing" in instance.extensions
        instance.extensions["order_timing"] = timing.OrderTimings(reports.append)
    client = instance.test_client()
    login = client.post(
        "/api/session",
        json={"username": accounts.users[0][1], "password": accounts.password},
    )
    assert login.status_code == 200
    return client, login.get_json()["csrf_token"], reports


def submit(client, csrf, stock, key, quantity=1):
    return client.post(
        "/api/orders",
        json={"inventory_id": stock, "quantity": quantity},
        headers={"X-CSRF-Token": csrf, "Idempotency-Key": key},
    )


def test_real_order_sql_and_privacy(app, inventory, accounts, monkeypatch):
    monkeypatch.setattr(timing, "time", lambda: 1)
    stock = inventory(1)
    client, csrf, reports = sign_in(app, accounts)
    key = uuid4().hex
    first = submit(client, csrf, stock, key)
    assert first.status_code == 201
    repeat = submit(client, csrf, stock, key)
    assert repeat.status_code == 200 and first.get_json() == repeat.get_json()
    assert submit(client, csrf, stock, key, 2).status_code == 409
    assert submit(client, csrf, stock, uuid4().hex).status_code == 409
    assert submit(client, "", stock, key).status_code == 403
    assert client.get("/api/orders").status_code == 200
    assert not reports
    client.application.extensions["order_timing"].flush()
    assert len(reports) == 1
    report = reports[0]
    assert report["outcomes"] == {"created": 1, "replayed": 1, "failed": 3}
    assert report["sql_calls"] == {"created": 11, "replayed": 4, "failed": 11}
    assert report["rollbacks"] == 2 and report["write_retries"] == 0
    stages = report["created"]
    assert set(stages) == {
        "handler",
        "auth",
        "auth_connect",
        "session_read",
        "auth_commit",
        "write",
        "write_connect",
        "key_reserve",
        "key_lock",
        "menu_lookup",
        "menu_lock",
        "stock_lock",
        "stock_update",
        "order_insert",
        "key_link",
        "event_insert",
        "order_read",
        "write_commit",
        "response",
    }
    assert all(
        x["calls"] == 1 and sum(x["bins"]) == 1 and x["total_ns"] >= 0
        for x in stages.values()
    )
    assert stages["handler"]["total_ns"] >= sum(
        stages[k]["total_ns"] for k in ("auth", "write", "response")
    )
    assert stages["auth"]["total_ns"] >= sum(
        stages[k]["total_ns"] for k in ("auth_connect", "session_read", "auth_commit")
    )
    body = json.dumps(report)
    for private in [
        key,
        csrf,
        accounts.password,
        accounts.users[0][1],
        client.get_cookie("meal_session").value,
        "SELECT ",
        "inventory_id",
        "order_id",
    ]:
        assert private not in body
    assert "Server-Timing" not in first.headers
    assert ledger(stock)["sold"] == 1


def test_retry_adds_time_without_double_count(app, inventory, accounts, monkeypatch):
    client, csrf, reports = sign_in(app, accounts)
    stock = inventory(1)
    original = orders._order
    attempts = 0

    def delayed(*args):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise OperationalError(1213, "synthetic deadlock")
        return original(*args)

    monkeypatch.setattr(orders, "_order", delayed)
    assert submit(client, csrf, stock, uuid4().hex).status_code == 201
    client.application.extensions["order_timing"].flush()
    report = reports[0]
    assert report["write_retries"] == report["rollbacks"] == 1
    assert report["sql_calls"] == {"created": 20}
    assert report["created"]["order_insert"]["calls"] == 2
    assert sum(report["created"]["order_insert"]["bins"]) == 1
    assert report["created"]["write_commit"]["calls"] == 1
    assert report["created"]["write_rollback"]["calls"] == 1
    assert ledger(stock)["orders"] == 1


def test_same_order_with_and_without_timing(app, inventory, accounts):
    stock = inventory(1)
    on, csrf, reports = sign_in(app, accounts)
    off, csrf2, _ = sign_in(app, accounts, False)
    key = uuid4().hex
    first = submit(off, csrf2, stock, key)
    replay1 = submit(on, csrf, stock, key)
    replay2 = submit(off, csrf2, stock, key)
    assert (
        first.status_code == 201 and replay1.status_code == replay2.status_code == 200
    )
    assert first.get_json() == replay1.get_json() == replay2.get_json()
    assert replay1.headers == replay2.headers
    assert "order_timing" not in off.application.extensions
    on.application.extensions["order_timing"].flush()
    assert reports[0]["created"] == {}
    assert ledger(stock)["sold"] == 1
