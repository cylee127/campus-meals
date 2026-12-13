import hmac
import os
import secrets
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta
from uuid import uuid4

import pytest
from flask import Flask
from werkzeug.security import generate_password_hash

from app import create_app
from app.db import KST, now_kst, transaction
from app.seed import SNAPSHOT_DATE, seed


@pytest.fixture(scope="session")
def seed_credentials() -> tuple[str, str]:
    if os.getenv("DB_NAME") != "campus_meals_test":
        pytest.fail(
            "Start the isolated campus_meals_test database for integration tests."
        )
    key = os.environ["DB_PASSWORD"].encode()
    return (
        hmac.digest(key, b"seed test student", "sha256").hex(),
        hmac.digest(key, b"seed test staff", "sha256").hex(),
    )


@pytest.fixture(scope="session")
def database(seed_credentials: tuple[str, str]) -> Iterator[None]:
    if os.getenv("DB_NAME") != "campus_meals_test":
        pytest.fail(
            "Integration tests require the isolated campus_meals_test database."
        )
    with transaction() as cur:
        cur.execute("SELECT DATABASE() AS db")
        assert cur.fetchone()["db"] == "campus_meals_test"
    with create_app().app_context():
        seed(SNAPSHOT_DATE, *seed_credentials)
    yield
    with transaction() as cur:
        cur.execute(
            """SELECT COUNT(*) AS mismatches FROM daily_inventory i
               LEFT JOIN (SELECT inventory_id, SUM(quantity) AS sold
                          FROM orders WHERE status <> 'CANCELLED' GROUP BY inventory_id) sold
                 ON sold.inventory_id=i.id
               WHERE i.remaining < 0 OR i.supply <> i.remaining + COALESCE(sold.sold, 0)"""
        )
        mismatches = cur.fetchone()["mismatches"]
        assert mismatches == 0
        cur.execute(
            """SELECT COUNT(*) AS broken_orders FROM orders o
               LEFT JOIN idempotency_requests k ON k.order_id=o.id
               LEFT JOIN order_events e ON e.order_id=o.id AND e.status='PLACED'
               WHERE k.order_id IS NULL OR e.order_id IS NULL OR k.user_id<>o.user_id
                 OR k.quantity<>o.quantity OR k.inventory_id<>o.inventory_id"""
        )
        broken_orders = cur.fetchone()["broken_orders"]
        cur.execute(
            "SELECT COUNT(*) AS orphan_keys FROM idempotency_requests WHERE order_id IS NULL"
        )
        orphan_keys = cur.fetchone()["orphan_keys"]
        cur.execute(
            """SELECT COUNT(*) AS duplicate_events FROM
               (SELECT order_id, status FROM order_events GROUP BY order_id, status
                HAVING COUNT(*)>1) duplicates"""
        )
        duplicate_events = cur.fetchone()["duplicate_events"]
        assert (broken_orders, orphan_keys, duplicate_events) == (0, 0, 0)
        print(
            f"SQL inventory reconciliation | mismatches={mismatches} broken_orders={broken_orders}"
            f" orphan_keys={orphan_keys} duplicate_events={duplicate_events}"
        )


@pytest.fixture
def app(database: None) -> Flask:
    # Keep each test's actual published menu in a separate business day.
    with transaction() as cur:
        cur.execute("SELECT MAX(service_date) AS last_day FROM daily_inventory")
        day = cur.fetchone()["last_day"] + timedelta(days=1)
    fixed = datetime.combine(day, time(12), tzinfo=KST)
    return create_app({"TESTING": True, "NOW": lambda: fixed})


@dataclass(frozen=True)
class Accounts:
    users: list[tuple[int, str]]
    staff: tuple[int, str]
    password: str = field(repr=False)


@pytest.fixture(scope="session")
def accounts(database: None) -> Accounts:
    password = secrets.token_urlsafe(24)
    # These short-lived accounts exist only in the isolated integration database.
    hashed = generate_password_hash(password, method="pbkdf2:sha256:10000")
    prefix = uuid4().hex
    names = [f"{prefix}-student-{i}" for i in range(100)]
    staff = f"{prefix}-staff"
    with transaction() as cur:
        cur.executemany(
            "INSERT INTO users(username,password_hash,role) VALUES (%s,%s,%s)",
            [(name, hashed, "STUDENT") for name in names] + [(staff, hashed, "STAFF")],
        )
        cur.execute(
            "SELECT id,username FROM users WHERE username LIKE %s", (f"{prefix}-%",)
        )
        ids = {row["username"]: row["id"] for row in cur.fetchall()}
    return Accounts([(ids[n], n) for n in names], (ids[staff], staff), password)


@pytest.fixture(scope="session")
def user_ids(accounts: Accounts) -> list[int]:
    return [user_id for user_id, _ in accounts.users]


@pytest.fixture(scope="session")
def staff_id(accounts: Accounts) -> int:
    return accounts.staff[0]


@pytest.fixture
def inventory(app: Flask) -> Callable[[int], int]:
    def make(supply: int = 1) -> int:
        with app.app_context(), transaction() as cur:
            cur.execute(
                """SELECT m.id FROM menus m JOIN restaurants r ON r.id=m.restaurant_id
                   WHERE r.name=%s AND m.is_available AND m.price_won>0
                     AND NOT EXISTS (SELECT 1 FROM daily_inventory i
                                     WHERE i.menu_id=m.id AND i.service_date=%s)
                   ORDER BY m.id LIMIT 1""",
                (app.config["ACTIVE_CORNERS"][0], now_kst().date()),
            )
            menu_id = cur.fetchone()["id"]
            cur.execute(
                "INSERT INTO daily_inventory(menu_id,service_date,supply,remaining,opens_at,closes_at) "
                "VALUES (%s,%s,%s,%s,'00:00:00','24:00:00')",
                (menu_id, now_kst().date(), supply, supply),
            )
            return int(cur.lastrowid)

    return make


def ledger(stock: int) -> dict:
    with transaction() as cur:
        cur.execute(
            """SELECT i.supply, i.remaining, COUNT(o.id) AS orders,
                      COALESCE(SUM(IF(o.status != 'CANCELLED', o.quantity, 0)),0) AS sold
               FROM daily_inventory i LEFT JOIN orders o ON o.inventory_id=i.id
               WHERE i.id=%s GROUP BY i.id,i.supply,i.remaining""",
            (stock,),
        )
        row = cur.fetchone()
        assert row["remaining"] >= 0
        assert row["supply"] == row["remaining"] + row["sold"]
        cur.execute(
            """SELECT COUNT(*) AS placed FROM order_events e JOIN orders o ON o.id=e.order_id
               WHERE o.inventory_id=%s AND e.status='PLACED'""",
            (stock,),
        )
        row["placed_events"] = cur.fetchone()["placed"]
        assert row["placed_events"] == row["orders"]
        cur.execute(
            "SELECT COUNT(*) AS keys_used FROM idempotency_requests WHERE inventory_id=%s",
            (stock,),
        )
        row["request_keys"] = cur.fetchone()["keys_used"]
        assert row["request_keys"] == row["orders"]
        return row
