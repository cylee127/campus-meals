"""Real loopback HTTP bursts followed by independent reads from the test MariaDB."""

import json
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.cookies import SimpleCookie
from threading import Barrier, Thread
from uuid import uuid4

import pytest
from conftest import ledger
from flask import Flask
from werkzeug.serving import make_server

from app.db import transaction


@pytest.fixture
def http_port(app: Flask) -> Iterator[int]:
    with make_server("127.0.0.1", 0, app, threaded=True) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def login(port: int, username: str, password: str) -> dict[str, str]:
    connection = HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request(
            "POST",
            "/api/session",
            json.dumps({"username": username, "password": password}),
            {"Content-Type": "application/json"},
        )
        reply = connection.getresponse()
        assert reply.status == 200
        token = json.load(reply)["csrf_token"]
        cookies = SimpleCookie()
        for name, value in reply.getheaders():
            if name.lower() == "set-cookie":
                cookies.load(value)
        return {
            "Cookie": "meal_session=" + cookies["meal_session"].value,
            "X-CSRF-Token": token,
        }
    finally:
        connection.close()


def order_burst(port, stock, sessions):
    start = Barrier(len(sessions), timeout=60)
    body = json.dumps({"inventory_id": stock, "quantity": 1})

    def send(headers):
        connection = HTTPConnection("127.0.0.1", port, timeout=90)
        try:
            start.wait()
            connection.request(
                "POST",
                "/api/orders",
                body,
                {"Content-Type": "application/json", **headers},
            )
            reply = connection.getresponse()
            return reply.status, json.load(reply)
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=len(sessions)) as pool:
        return list(pool.map(send, sessions))


@pytest.mark.parametrize(
    ("students", "attempts", "supply", "expected"),
    [(100, 100, 30, {201: 30, 409: 70}), (1, 20, 1, {201: 1, 200: 19})],
    ids=["students-100", "retries-20"],
)
def test_concurrent_orders(
    http_port, inventory, accounts, students, attempts, supply, expected
):
    stock = inventory(supply)
    sessions = [
        {**login(http_port, name, accounts.password), "Idempotency-Key": uuid4().hex}
        for _, name in accounts.users[:students]
    ]
    requests = sessions if students == attempts else sessions * attempts
    responses = order_burst(http_port, stock, requests)
    counts = Counter(code for code, _ in responses)
    assert counts == expected
    assert all("재고" in payload["error"] for code, payload in responses if code == 409)
    response_ids = {
        payload["order"]["id"] for code, payload in responses if code in (200, 201)
    }

    row = ledger(stock)
    with transaction() as cur:
        cur.execute("SELECT id,user_id FROM orders WHERE inventory_id=%s", (stock,))
        orders = cur.fetchall()
        cur.execute(
            """SELECT r.name AS corner, m.name AS menu FROM daily_inventory i
               JOIN menus m ON m.id=i.menu_id JOIN restaurants r ON r.id=m.restaurant_id
               WHERE i.id=%s""",
            (stock,),
        )
        menu = cur.fetchone()
    assert response_ids == {order["id"] for order in orders}
    assert len({order["user_id"] for order in orders}) == expected[201]
    assert row["supply"] == row["sold"] == row["orders"] == expected[201]
    assert row["remaining"] == 0
    print(
        "P2_HTTP_SQL",
        json.dumps(
            {
                "students": students,
                "requests": attempts,
                "http_statuses": counts,
                "unique_order_numbers": len(response_ids),
                "menu": menu,
                "supply": row["supply"],
                "remaining": row["remaining"],
                "sold": int(row["sold"]),
                "orders": row["orders"],
                "placed_events": row["placed_events"],
                "request_keys": row["request_keys"],
            },
            ensure_ascii=False,
            sort_keys=True,
        ),
    )
