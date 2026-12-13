from uuid import uuid4

from conftest import ledger
from flask import Flask
from flask.testing import FlaskClient

from app import create_app


def sign_in(app: Flask, name: str, password: str) -> tuple[FlaskClient, str]:
    client = app.test_client()
    reply = client.post("/api/session", json={"username": name, "password": password})
    assert reply.status_code == 200
    return client, reply.get_json()["csrf_token"]


def submit(client, csrf, stock, key, quantity=1):
    return client.post(
        "/api/orders",
        json={"inventory_id": stock, "quantity": quantity},
        headers={"X-CSRF-Token": csrf, "Idempotency-Key": key},
    )


def test_order_permissions_and_session_reuse(app, inventory, accounts):
    stock = inventory(2)
    student, csrf = sign_in(app, accounts.users[0][1], accounts.password)
    stranger, other_csrf = sign_in(app, accounts.users[1][1], accounts.password)
    assert submit(student, "", stock, uuid4().hex).status_code == 403
    assert submit(app.test_client(), "", stock, uuid4().hex).status_code == 401
    reply = submit(student, csrf, stock, uuid4().hex, quantity=2)
    assert reply.status_code == 201
    order_id = reply.get_json()["order"]["id"]
    detail = f"/api/orders/{order_id}"
    assert stranger.get(detail).status_code == 404
    assert (
        stranger.post(
            f"{detail}/cancel", headers={"X-CSRF-Token": other_csrf}
        ).status_code
        == 404
    )
    assert (
        student.post(
            f"/api/staff/orders/{order_id}/status",
            json={"status": "PREPARING"},
            headers={"X-CSRF-Token": csrf},
        ).status_code
        == 403
    )
    second_app = create_app({"TESTING": True, "NOW": app.config["NOW"]})
    second_client = second_app.test_client()
    cookie = student.get_cookie("meal_session")
    assert cookie is not None and cookie.http_only
    second_client.set_cookie("meal_session", cookie.value)
    assert second_client.get(detail).get_json()["order"]["id"] == order_id
    assert student.delete(
        "/api/session", headers={"X-CSRF-Token": csrf}
    ).status_code in (200, 204)
    assert second_client.get(detail).status_code == 401
    assert ledger(stock)["sold"] == 2


def test_public_catalog_cache_and_live_stock(app, inventory, accounts):
    stock = inventory(3)
    with app.app_context():
        from app.routes import invalidate_catalog

        invalidate_catalog()
    public = app.test_client()
    first = public.get("/api/menus")
    assert first.status_code == 200 and "Set-Cookie" not in first.headers
    assert first.headers["X-Menu-Cache"] == "MISS"
    assert public.get("/api/menus").headers["X-Menu-Cache"] == "HIT"
    assert all("remaining" not in row for row in first.get_json()["menus"])
    student, csrf = sign_in(app, accounts.users[0][1], accounts.password)
    assert submit(student, csrf, stock, uuid4().hex).status_code == 201
    rows = public.get("/api/inventory").get_json()["inventory"]
    assert next(row["remaining"] for row in rows if row["id"] == stock) == 2


def test_orders_continue_when_redis_is_unavailable(app, inventory, accounts):
    import os

    offline = create_app(
        {
            "TESTING": True,
            "NOW": app.config["NOW"],
            "REDIS_URL": os.environ["REDIS_URL"]
            if os.getenv("EXPECT_REDIS_OFFLINE")
            else "redis://127.0.0.1:1/0",
        }
    )
    stock = inventory(1)
    public = offline.test_client().get("/api/menus")
    assert public.status_code == 200 and public.headers["X-Menu-Cache"] == "BYPASS"
    assert public.get_json()["menus"]
    student, csrf = sign_in(offline, accounts.users[0][1], accounts.password)
    assert submit(student, csrf, stock, uuid4().hex).status_code == 201
    assert ledger(stock)["remaining"] == 0
