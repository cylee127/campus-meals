import csv
from collections import Counter
from datetime import datetime
from uuid import uuid4

import pytest
from flask import Flask

from app.db import KST, transaction
from app.orders import (
    change_status,
    get_order,
    list_inventory,
    place_order,
    update_menu,
)
from app.seed import CATALOG, SNAPSHOT_DATE, read_catalog, seed


def test_published_jukjeon_snapshot() -> None:
    menus = read_catalog()
    by_name = {(m.corner, m.name): m for m in menus}
    assert len(menus) == len(by_name) == 116
    assert len({m.corner for m in menus}) == 10
    with CATALOG.open(encoding="utf-8", newline="") as source:
        assert len({int(r["source_menu_id"]) for r in csv.DictReader(source)}) == 116
    assert sum(m.price_won > 0 for m in menus) == 115
    assert sum(m.source_sold_out for m in menus) == 12
    default_counts = {
        "51장국밥": 20,
        "경성카츠": 7,
        "포포 420": 19,
        "광뚝": 10,
        "비비고고": 10,
    }
    assert (
        Counter(m.corner for m in menus if m.corner in default_counts) == default_counts
    )
    assert by_name["51장국밥", "고기만국밥"].price_won == 6500
    assert by_name["포포 420", "쉬림프나시고랭+직화구이"].price_won == 10800
    assert by_name["가오슝", "가오슝 짬뽕"].source_sold_out
    assert by_name["도쿄야", "음료"].price_won == 0


def test_reseed_preserves_stock_staff_edits_and_placed_order(
    app: Flask, monkeypatch: pytest.MonkeyPatch, seed_credentials: tuple[str, str]
) -> None:
    day = SNAPSHOT_DATE
    monkeypatch.setitem(
        app.config,
        "NOW",
        lambda: datetime(day.year, day.month, day.day, 12, tzinfo=KST),
    )
    with app.app_context():
        with transaction() as cur:
            cur.execute("SELECT DATABASE() AS db")
            assert cur.fetchone() == {"db": "campus_meals_test"}
        seed(day, *seed_credentials)

        stock = next(
            row
            for row in list_inventory(day)
            if row["is_available"] and row["price_won"] > 0 and row["remaining"] > 0
        )
        with transaction() as cur:
            cur.execute("SELECT id FROM users WHERE username=%s", ("student",))
            user = cur.fetchone()
            assert user is not None
            student_id = user["id"]
            cur.execute(
                "SELECT description FROM menus WHERE id=%s", (stock["menu_id"],)
            )
            menu = cur.fetchone()
            assert menu is not None

        order, created = place_order(student_id, stock["id"], 1, uuid4().hex)
        assert created
        try:
            edited = "재실행 보존 확인 " + uuid4().hex
            update_menu(stock["menu_id"], edited, stock["price_won"] + 1, False)
            seed(day, *seed_credentials)
            after = next(row for row in list_inventory(day) if row["id"] == stock["id"])
            assert after["supply"] == stock["supply"]
            assert after["remaining"] == stock["remaining"] - 1
            assert after["price_won"] == stock["price_won"] + 1
            assert not after["is_available"]
            with transaction() as cur:
                cur.execute(
                    "SELECT description FROM menus WHERE id=%s", (stock["menu_id"],)
                )
                assert cur.fetchone() == {"description": edited}
            assert get_order(order["id"], student_id, "STUDENT") == order
        finally:
            update_menu(
                stock["menu_id"],
                menu["description"],
                stock["price_won"],
                bool(stock["is_available"]),
            )
            change_status(order["id"], "CANCELLED", student_id, "STUDENT")
