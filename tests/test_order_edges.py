from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, time, timedelta
from threading import Barrier
from typing import Any

import pytest
from flask import Flask

from app import orders
from app.db import KST, transaction


def stock_record(inventory_id: int) -> dict[str, Any]:
    with transaction() as cur:
        cur.execute("SELECT * FROM daily_inventory WHERE id=%s", (inventory_id,))
        row = cur.fetchone()
        assert row is not None
        return dict(row)


def events(order_id: int) -> list[str]:
    with transaction() as cur:
        cur.execute(
            "SELECT status FROM order_events WHERE order_id=%s ORDER BY status",
            (order_id,),
        )
        return [row["status"] for row in cur.fetchall()]


def test_error_before_commit_rolls_back_all_order_writes(
    app: Flask,
    inventory: Callable[[int], int],
    user_ids: list[int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inventory_id = inventory(1)
    key = f"rollback-{inventory_id}"
    with app.app_context():
        with monkeypatch.context() as patch:
            # The response projection runs after the stock, order, key and event writes.
            def fail_projection(*args: object) -> orders.Row:
                raise RuntimeError("test response projection failed")

            patch.setattr(orders, "_order", fail_projection)
            with pytest.raises(RuntimeError, match="test response projection failed"):
                orders.place_order(user_ids[0], inventory_id, 1, key)
        assert stock_record(inventory_id)["remaining"] == 1
        with transaction() as cur:
            cur.execute("SELECT id FROM orders WHERE inventory_id=%s", (inventory_id,))
            assert not cur.fetchall()
            cur.execute(
                "SELECT order_id FROM idempotency_requests WHERE user_id=%s AND request_key=%s",
                (user_ids[0], key),
            )
            assert cur.fetchone() is None
        order, created = orders.place_order(user_ids[0], inventory_id, 1, key)
        assert created and stock_record(inventory_id)["remaining"] == 0
        assert events(order["id"]) == ["PLACED"]


def test_lost_response_can_be_replayed_and_cancelled_on_following_day(
    app: Flask,
    inventory: Callable[[int], int],
    user_ids: list[int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inventory_id = inventory(1)
    user_id = user_ids[0]
    key = f"lost-response-{inventory_id}"
    with app.app_context():
        day = stock_record(inventory_id)["service_date"]
        original, created = orders.place_order(user_id, inventory_id, 1, key)
        assert created
        monkeypatch.setitem(
            app.config,
            "NOW",
            lambda: datetime.combine(day + timedelta(days=1), time(12), KST),
        )
        replay, created = orders.place_order(user_id, inventory_id, 1, key)
        assert replay == original and not created
        with pytest.raises(orders.DomainError) as mismatch:
            orders.place_order(user_id, inventory_id, 2, key)
        assert mismatch.value.status == 409
        for _ in range(2):
            cancelled = orders.change_status(
                original["id"], "CANCELLED", user_id, "STUDENT"
            )
            assert cancelled["status"] == "CANCELLED"
        stock = stock_record(inventory_id)
        assert stock["service_date"] == day
        assert stock["remaining"] == 1
        assert events(original["id"]) == ["PLACED", "CANCELLED"]
        with pytest.raises(orders.DomainError) as past_day:
            orders.place_order(user_id, inventory_id, 1, f"late-{inventory_id}")
        assert past_day.value.status == 409


def test_menu_changes_apply_to_new_orders_and_stock_is_locked_after_open(
    app: Flask, inventory: Callable[[int], int], user_ids: list[int]
) -> None:
    inventory_id = inventory(2)
    with app.app_context():
        menu_id = stock_record(inventory_id)["menu_id"]
        first, _ = orders.place_order(
            user_ids[0], inventory_id, 1, f"initial-{inventory_id}"
        )
        new_price = first["unit_price_won"] + 200
        orders.update_menu(menu_id, "변경된 설명", new_price, False)
        with pytest.raises(orders.DomainError) as paused:
            orders.place_order(user_ids[1], inventory_id, 1, f"paused-{inventory_id}")
        assert paused.value.status == 409
        assert stock_record(inventory_id)["remaining"] == 1
        orders.update_menu(menu_id, "판매 재개", new_price, True)
        second, created = orders.place_order(
            user_ids[1], inventory_id, 1, f"paused-{inventory_id}"
        )
        assert created and second["unit_price_won"] == new_price
        assert (
            orders.get_order(first["id"], user_ids[0], "STUDENT")["unit_price_won"]
            == first["unit_price_won"]
        )
        with pytest.raises(orders.DomainError) as open_stock:
            orders.set_supply(menu_id, stock_record(inventory_id)["service_date"], 10)
        assert open_stock.value.status == 409
        assert stock_record(inventory_id)["remaining"] == 0
        future = stock_record(inventory_id)["service_date"] + timedelta(days=1)
        first_supply = orders.set_supply(menu_id, future, 6)
        updated_supply = orders.set_supply(menu_id, future, 4)
        assert first_supply["id"] == updated_supply["id"]
        assert updated_supply["supply"] == updated_supply["remaining"] == 4


def test_insufficient_stock_does_not_consume_request_key(
    app: Flask, inventory: Callable[[int], int], user_ids: list[int]
) -> None:
    inventory_id = inventory(1)
    with app.app_context():
        first, _ = orders.place_order(
            user_ids[0], inventory_id, 1, f"first-{inventory_id}"
        )
        key = f"waiting-{inventory_id}"
        with pytest.raises(orders.DomainError) as sold_out:
            orders.place_order(user_ids[1], inventory_id, 1, key)
        assert sold_out.value.status == 409
        orders.change_status(first["id"], "CANCELLED", user_ids[0], "STUDENT")
        recovered, created = orders.place_order(user_ids[1], inventory_id, 1, key)
        assert created and recovered["id"] != first["id"]
        assert stock_record(inventory_id)["remaining"] == 0


def test_cancel_and_prepare_have_one_winner(
    app: Flask, inventory: Callable[[int], int], user_ids: list[int], staff_id: int
) -> None:
    inventory_id = inventory(1)
    with app.app_context():
        order, _ = orders.place_order(
            user_ids[0], inventory_id, 1, f"race-{inventory_id}"
        )
    barrier = Barrier(2, timeout=10)

    def attempt(target: str, actor_id: int, role: str) -> str | int:
        with app.app_context():
            barrier.wait()
            try:
                result = orders.change_status(order["id"], target, actor_id, role)
            except orders.DomainError as error:
                return error.status
            return str(result["status"])

    with ThreadPoolExecutor(max_workers=2) as pool:
        cancel = pool.submit(attempt, "CANCELLED", user_ids[0], "STUDENT")
        prepare = pool.submit(attempt, "PREPARING", staff_id, "STAFF")
        outcomes = {cancel.result(timeout=20), prepare.result(timeout=20)}
    with app.app_context():
        current = orders.get_order(order["id"], user_ids[0], "STUDENT")
        status = current["status"]
        assert outcomes == {status, 409}
        assert stock_record(inventory_id)["remaining"] == int(status == "CANCELLED")
        assert events(order["id"]) == ["PLACED", status]


def test_duplicate_pickup_records_one_event(
    app: Flask, inventory: Callable[[int], int], user_ids: list[int], staff_id: int
) -> None:
    inventory_id = inventory(1)
    with app.app_context():
        order, _ = orders.place_order(
            user_ids[0], inventory_id, 1, f"pickup-{inventory_id}"
        )
        with pytest.raises(orders.DomainError) as skipped:
            orders.change_status(order["id"], "PICKED_UP", staff_id, "STAFF")
        assert skipped.value.status == 409
        for target in ["PREPARING", "READY", "PICKED_UP", "PICKED_UP"]:
            orders.change_status(order["id"], target, staff_id, "STAFF")
        assert events(order["id"]) == ["PLACED", "PREPARING", "READY", "PICKED_UP"]
        assert stock_record(inventory_id)["remaining"] == 0
