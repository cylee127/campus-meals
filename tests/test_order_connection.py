"""Observe the real MariaDB connection lifetime using synthetic accounts only."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest
from conftest import ledger
from pymysql.err import OperationalError
from test_order_timing import sign_in, submit

from app import db, orders


@pytest.fixture
def opened(monkeypatch):
    sessions = []
    connect = db.connect

    def track():
        c = connect()
        sessions.append((c.thread_id(), c))
        return c

    monkeypatch.setattr(db, "connect", track)
    return sessions


@pytest.mark.parametrize("enabled", [False, True])
def test_connection_and_commit_boundaries(
    app, accounts, inventory, opened, monkeypatch, enabled
):
    stock = inventory(1)
    client, csrf, _ = sign_in(app, accounts, enabled)
    key = uuid4().hex
    opened.clear()
    commits = []
    original = db.Connection.commit

    def commit(c):
        original(c)
        commits.append(c.thread_id())

    monkeypatch.setattr(db.Connection, "commit", commit)
    first = submit(client, csrf, stock, key)
    assert first.status_code == 201
    assert len(opened) == 1
    conn = opened[0][0]
    assert commits == [conn, conn] and not opened[0][1].open
    again = submit(client, csrf, stock, key)
    assert again.status_code == 200 and again.get_json() == first.get_json()
    assert len(opened) == 2 and opened[-1][0] != conn
    assert commits[2:] == [opened[-1][0]] * 2 and not opened[-1][1].open
    state = ledger(stock)
    assert (
        state["remaining"] == 0
        and state["orders"] == state["placed_events"] == state["request_keys"] == 1
    )


@pytest.mark.parametrize(
    "failure",
    ["csrf", "missing_key", "quantity", "body", "role", "anonymous", "conflict"],
)
def test_rejected_orders_never_leave_open_session(
    app, accounts, inventory, opened, failure
):
    stock = inventory(1)
    client, csrf, _ = sign_in(app, accounts)
    if failure == "role":
        logged = client.post(
            "/api/session",
            json={"username": accounts.staff[1], "password": accounts.password},
        )
        assert logged.status_code == 200
        csrf = logged.get_json()["csrf_token"]
    if failure == "anonymous":
        client = app.test_client()
    key = uuid4().hex
    if failure == "conflict":
        assert submit(client, csrf, stock, key).status_code == 201
    opened.clear()
    if failure in ("body", "missing_key"):
        response = client.post(
            "/api/orders",
            json=[] if failure == "body" else {},
            headers={"X-CSRF-Token": csrf},
        )
    else:
        response = submit(
            client,
            "bad" if failure == "csrf" else csrf,
            stock,
            key,
            4 if failure == "quantity" else 2 if failure == "conflict" else 1,
        )
    assert response.status_code == dict(
        csrf=403, role=403, anonymous=401, conflict=409
    ).get(failure, 400)
    assert len(opened) == (0 if failure == "anonymous" else 1)
    assert all(not c.open for _, c in opened)
    assert ledger(stock)["orders"] == int(failure == "conflict")


@pytest.mark.parametrize("error", [1205, 1213, 2006])
def test_failed_write_discards_connection_and_only_retries_lock_errors(
    app, inventory, accounts, opened, monkeypatch, error
):
    client, csrf, _ = sign_in(app, accounts)
    stock = inventory(1)
    orig = orders._order
    calls = 0

    def fail_first(*args):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OperationalError(error, "synthetic failure")
        assert not opened[0][1].open
        return orig(*args)

    monkeypatch.setattr(orders, "_order", fail_first)
    opened.clear()
    response = submit(client, csrf, stock, uuid4().hex)
    retry = error != 2006
    assert response.status_code == (201 if retry else 503)
    assert calls == len(opened) == len({i for i, _ in opened}) == 1 + int(retry)
    assert all(not c.open for _, c in opened)
    assert ledger(stock)["orders"] == int(retry)


def test_simultaneous_sessions_are_distinct(
    app, accounts, inventory, monkeypatch, opened
):
    stock = inventory(2)
    clients = [sign_in(app, accounts, False)[:2] for _ in range(2)]
    gate = Barrier(2, timeout=10)
    seen = []
    orig = orders.place_order

    def place(*args, **kw):
        seen.append(kw["order_db"].pending.thread_id())
        gate.wait()
        return orig(*args, **kw)

    monkeypatch.setattr(orders, "place_order", place)
    opened.clear()

    def post(pair):
        return submit(*pair, stock, uuid4().hex).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(post, clients)) == [201, 201]
    assert set(seen) == {i for i, _ in opened} and len(set(seen)) == len(opened) == 2
    assert all(not c.open for _, c in opened)
    assert ledger(stock)["sold"] == 2
