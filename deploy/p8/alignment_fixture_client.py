"""Synthetic E fixture actions inside its isolated application client container."""

import argparse
import hashlib
import http.client
import importlib
import json
import os
import re
import secrets
import socket
import ssl
import time
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any

import pymysql
from pymysql.cursors import DictCursor, SSDictCursor
from redis import Redis

from app.db import now_kst
from app.seed import seed

TABLES = (
    "users",
    "sessions",
    "restaurants",
    "menus",
    "daily_inventory",
    "orders",
    "idempotency_requests",
    "order_events",
)
DATABASES = {"work": "campus_meals", "benchmark": "campus_meals_bench"}
STATE = Path("/state")


def guard() -> None:
    run = os.environ.get("FIXTURE_RUN_ID", "")
    if not Path("/.dockerenv").exists() or not re.fullmatch(
        r"cm-alignment-[0-9a-f]{16}", run
    ):
        raise RuntimeError("This command only supports the disposable local E fixture.")


def connect(
    database: str, node: str = "primary", *, application_user: bool = False
) -> pymysql.Connection:
    if database not in set(DATABASES.values()) | {
        "campus_meals_restore_work",
        "campus_meals_restore_benchmark",
        "campus_meals_restore_concurrent",
    }:
        raise ValueError("Unapproved local fixture database.")
    if node not in {"primary", "replica", "restore"}:
        raise ValueError("Unapproved local fixture node.")
    user = "meals_bench" if application_user else "root"
    password = os.environ["BENCH_DB_PASSWORD" if application_user else "ROOT_PASSWORD"]
    return pymysql.connect(
        host=os.environ["FIXTURE_RUN_ID"] + "-" + node,
        user=user,
        password=password,
        database=database,
        charset="utf8mb4",
        cursorclass=DictCursor,
        autocommit=False,
        connect_timeout=5,
        init_command="SET time_zone='+00:00'",
    )


def canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str
    ).encode()


def snapshot(database: str, node: str = "primary") -> dict[str, Any]:
    tables: dict[str, Any] = {}
    schema: dict[str, str] = {}
    with connect(database, node) as connection:
        with connection.cursor(DictCursor) as cursor:
            cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            cursor.execute("START TRANSACTION WITH CONSISTENT SNAPSHOT")
            cursor.execute(
                "SELECT table_name AS name FROM information_schema.tables WHERE table_schema=DATABASE()"
            )
            if {row["name"] for row in cursor.fetchall()} != set(TABLES):
                raise RuntimeError("Unexpected fixture schema tables.")
        for table in TABLES:
            with connection.cursor(DictCursor) as cursor:
                cursor.execute(f"SHOW KEYS FROM `{table}` WHERE Key_name='PRIMARY'")
                primary = sorted(
                    cursor.fetchall(), key=lambda row: int(row["Seq_in_index"])
                )
                columns = ",".join("`" + row["Column_name"] + "`" for row in primary)
                cursor.execute(f"SHOW CREATE TABLE `{table}`")
                row = cursor.fetchone()
                assert row
                schema[table] = re.sub(
                    r" AUTO_INCREMENT=\d+", "", str(row["Create Table"])
                )
            digest = hashlib.sha256()
            count = 0
            with connection.cursor(SSDictCursor) as stream:
                stream.execute(f"SELECT * FROM `{table}` ORDER BY {columns}")
                for item in stream:
                    digest.update(canonical(item) + b"\n")
                    count += 1
            tables[table] = {"rows": count, "sha256": digest.hexdigest()}
        with connection.cursor(DictCursor) as cursor:
            cursor.execute(
                "SELECT COUNT(*) AS n FROM daily_inventory i LEFT JOIN (SELECT inventory_id,SUM(quantity) sold FROM orders WHERE status<>'CANCELLED' GROUP BY inventory_id) o ON o.inventory_id=i.id WHERE i.supply<>i.remaining+COALESCE(o.sold,0)"
            )
            violation = cursor.fetchone()
            assert violation and violation["n"] == 0, "Inventory conservation failed."
    return {
        "tables": tables,
        "ledger_sha256": hashlib.sha256(canonical(tables)).hexdigest(),
        "schema_live_sha256": hashlib.sha256(canonical(schema)).hexdigest(),
        "inventory_mismatches": 0,
    }


def request(
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    session: dict[str, Any] | None = None,
    expected: int = 200,
) -> tuple[dict[str, Any], str, dict[str, str]]:
    context = ssl.create_default_context(cafile="/fixture/tls/edge.crt")
    connection = http.client.HTTPSConnection(
        "campus-meals.test", context=context, timeout=10
    )
    raw = socket.create_connection((os.environ["INGRESS_IP"], 443), timeout=10)
    connection.sock = context.wrap_socket(raw, server_hostname="campus-meals.test")
    headers = {"Content-Type": "application/json"}
    if session:
        headers.update(
            {
                "Cookie": session["cookie"],
                "X-CSRF-Token": session["csrf"],
                "Idempotency-Key": session["key"],
            }
        )
    try:
        connection.request(
            method, path, json.dumps(body) if body is not None else None, headers
        )
        response = connection.getresponse()
        data = response.read()
        if response.status != expected:
            raise RuntimeError(
                f"Local fixture HTTP status {response.status}, expected {expected}."
            )
        cookies: SimpleCookie = SimpleCookie()
        for name, value in response.getheaders():
            if name.lower() == "set-cookie":
                cookies.load(value)
        cookie = (
            "meal_session=" + cookies["meal_session"].value
            if "meal_session" in cookies
            else ""
        )
        identity = {
            "node": response.getheader("X-App-Node", ""),
            "version": response.getheader("X-App-Version", ""),
            "cache": response.getheader("X-Menu-Cache", ""),
        }
        return (
            (
                json.loads(data)
                if data.startswith(b"{")
                else {"status": response.status}
            ),
            cookie,
            identity,
        )
    finally:
        connection.close()


def initialize() -> dict[str, Any]:
    os.environ.update(
        DB_HOST=os.environ["FIXTURE_RUN_ID"] + "-primary",
        DB_USER="root",
        DB_PASSWORD=os.environ["ROOT_PASSWORD"],
    )
    os.environ["DB_NAME"] = DATABASES["work"]
    seed(now_kst().date(), os.environ["STUDENT_PASSWORD"], os.environ["STAFF_PASSWORD"])
    with connect(DATABASES["work"]) as connection:
        with connection.cursor(DictCursor) as cursor:
            cursor.execute(
                "UPDATE daily_inventory SET opens_at='00:00:00',closes_at='24:00:00'"
            )
        connection.commit()
    os.environ["DB_NAME"] = DATABASES["benchmark"]
    # Copied from the current reviewed source; no alternate benchmark seeder.
    prepare = importlib.import_module("seed_benchmark").prepare

    prepare(os.environ["BENCH_STUDENT_PASSWORD"])
    with connect(DATABASES["benchmark"]) as connection:
        with connection.cursor(DictCursor) as cursor:
            cursor.execute(
                "SELECT (SELECT COUNT(*) FROM users WHERE username LIKE 'load-%') students,(SELECT COUNT(*) FROM orders) orders,(SELECT COUNT(*) FROM order_events) events"
            )
            row = cursor.fetchone()
            assert row and row == {"students": 1000, "orders": 100000, "events": 400000}
    return {
        "students": 1000,
        "historical_orders": 100000,
        "historical_events": 400000,
        "service_date": now_kst().date().isoformat(),
    }


def reject_reseed() -> dict[str, Any]:
    os.environ.update(
        DB_HOST=os.environ["FIXTURE_RUN_ID"] + "-primary",
        DB_USER="root",
        DB_PASSWORD=os.environ["ROOT_PASSWORD"],
        DB_NAME="campus_meals_bench",
    )
    prepare = importlib.import_module("seed_benchmark").prepare

    before = {name: snapshot(database) for name, database in DATABASES.items()}
    try:
        prepare(os.environ["BENCH_STUDENT_PASSWORD"])
    except ValueError:
        pass
    else:
        raise AssertionError("Existing benchmark unexpectedly accepted a second seed.")
    after = {name: snapshot(database) for name, database in DATABASES.items()}
    assert before == after
    return {"reseed_rejected": True, "both_databases_preserved": True}


def login(profile: str) -> dict[str, Any]:
    username = "student" if profile == "work" else "load-0000"
    password = os.environ[
        "STUDENT_PASSWORD" if profile == "work" else "BENCH_STUDENT_PASSWORD"
    ]
    result, cookie, _ = request(
        "POST", "/api/session", body={"username": username, "password": password}
    )
    stock, _, _ = request("GET", "/api/inventory")
    row = next(
        item
        for item in stock["inventory"]
        if item["is_available"] and item["price_won"] > 0 and item["remaining"] > 0
    )
    return {
        "cookie": cookie,
        "csrf": result["csrf_token"],
        "key": secrets.token_hex(24),
        "inventory_id": row["id"],
    }


def order(profile: str, *, cancel: bool = False) -> dict[str, Any]:
    state = login(profile)
    payload, _, _ = request(
        "POST",
        "/api/orders",
        body={"inventory_id": state["inventory_id"], "quantity": 1},
        session=state,
        expected=201,
    )
    state["order_id"] = payload["order"]["id"]
    if cancel:
        request(
            "POST", f"/api/orders/{state['order_id']}/cancel", body={}, session=state
        )
    (STATE / (profile + "-session.json")).write_text(
        json.dumps(state), encoding="utf-8"
    )
    return {"profile": profile, "order_id": state["order_id"], "cancelled": cancel}


def verify_work() -> dict[str, Any]:
    session = json.loads((STATE / "work-session.json").read_text())
    nodes = set()
    for _ in range(6):
        value, _, identity = request(
            "GET", f"/api/orders/{session['order_id']}", session=session
        )
        assert value["order"]["id"] == session["order_id"]
        nodes.add(identity["node"])
    expected = set(os.environ["FIXTURE_APPS"].split(","))
    assert expected in (
        {"edge-app-01", "edge-app-02"},
        {"edge-app-01", "edge-app-02", "app-03"},
    )
    assert nodes == expected
    return {"session_reused": True, "order_id": session["order_id"], "apps": len(nodes)}


def cache(action: str) -> dict[str, Any]:
    urls = os.environ["FIXTURE_CACHES"].split(",")
    assert len(urls) == (3 if "app-03" in os.environ["FIXTURE_APPS"].split(",") else 1)
    count = sum(cache_keys(url, action) for url in urls)
    return {"benchmark_keys": count, "work_cache_preserved": True}


def cache_keys(url: str, action: str) -> int:
    client = Redis.from_url(url, decode_responses=True)
    work_key = "campus-meals:campus_meals:public-menu:v2:fixture-sentinel"
    pattern = "campus-meals:campus_meals_bench:public-menu:v2:*"
    if action == "prepare":
        client.set(work_key, "preserve-work-cache")
        client.set(
            "campus-meals:campus_meals_bench:public-menu:v2:fixture-sentinel",
            "clear-bench-cache",
        )
    if action == "clear":
        keys = list(client.scan_iter(match=pattern))
        if keys:
            client.delete(*keys)
    keys = list(client.scan_iter(match=pattern))
    assert client.get(work_key) == "preserve-work-cache"
    return len(keys)


def hold() -> dict[str, Any]:
    with connect(DATABASES["benchmark"], application_user=True) as connection:
        with connection.cursor(DictCursor) as cursor:
            cursor.execute(
                "SELECT id FROM daily_inventory ORDER BY id LIMIT 1 FOR UPDATE"
            )
            (STATE / "hold-ready").write_text("ready")
            deadline = time.monotonic() + 60
            while not (STATE / "hold-release").exists():
                if time.monotonic() > deadline:
                    raise RuntimeError("Held fixture transaction timeout.")
                time.sleep(0.1)
        connection.rollback()
    return {"held_transaction_released": True}


def writer() -> dict[str, Any]:
    session = login("benchmark")
    (STATE / "writer-ready").write_text("ready")
    written = 0
    deadline = time.monotonic() + 180
    while not (STATE / "writer-stop").exists():
        if time.monotonic() > deadline:
            raise RuntimeError("Fixture writer stop deadline.")
        session["key"] = "overlap-" + secrets.token_hex(20)
        request(
            "POST",
            "/api/orders",
            body={"inventory_id": session["inventory_id"], "quantity": 1},
            session=session,
            expected=201,
        )
        written += 1
        time.sleep(0.1)
    return {"orders_written": written}


def privileges() -> dict[str, Any]:
    denied = 0
    for user, password, database in (
        ("meals_work", os.environ["WORK_DB_PASSWORD"], "campus_meals"),
        ("meals_bench", os.environ["BENCH_DB_PASSWORD"], "campus_meals_bench"),
        ("backup_work", os.environ["REPLICATION_PASSWORD"], "campus_meals"),
        ("backup_bench", os.environ["REPLICATION_PASSWORD"], "campus_meals_bench"),
    ):
        with pymysql.connect(
            host=os.environ["FIXTURE_RUN_ID"] + "-primary",
            user=user,
            password=password,
            database=database,
        ) as connection:
            with connection.cursor() as cursor:
                for target in (
                    "campusXmeals.marker",
                    "campus_mealsXbench.marker",
                    (
                        "campus_meals_bench.users"
                        if database == "campus_meals"
                        else "campus_meals.users"
                    ),
                ):
                    try:
                        cursor.execute("SELECT * FROM " + target + " LIMIT 1")
                    except pymysql.err.OperationalError as error:
                        if error.args[0] not in (1044, 1142):
                            raise
                        denied += 1
                    else:
                        raise AssertionError(
                            "Database privilege escaped the approved scope."
                        )
    return {"denied_cross_schema_reads": denied, "accounts": 4}


def verify_fence() -> dict[str, Any]:
    with connect(DATABASES["benchmark"], application_user=True) as connection:
        with connection.cursor(DictCursor) as cursor:
            try:
                cursor.execute(
                    "UPDATE daily_inventory SET remaining=remaining WHERE id=1"
                )
            except pymysql.err.OperationalError as error:
                if error.args[0] != 1142:
                    raise
            else:
                raise AssertionError("Direct benchmark writer bypassed the DB fence.")
        connection.rollback()
    return {"direct_benchmark_write_denied": True}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=(
            "initialize",
            "reject-reseed",
            "snapshot",
            "order",
            "cancel",
            "verify-work",
            "maintenance",
            "menu",
            "cache-prepare",
            "cache-clear",
            "cache-verify",
            "hold",
            "writer",
            "privileges",
            "fence-check",
        ),
    )
    parser.add_argument("--profile", choices=tuple(DATABASES), default="work")
    parser.add_argument("--database", default="")
    parser.add_argument("--node", default="primary")
    args = parser.parse_args()
    guard()
    if args.action == "initialize":
        result = initialize()
    elif args.action == "reject-reseed":
        result = reject_reseed()
    elif args.action == "snapshot":
        result = snapshot(args.database or DATABASES[args.profile], args.node)
    elif args.action in {"order", "cancel"}:
        result = order(args.profile, cancel=args.action == "cancel")
    elif args.action == "verify-work":
        result = verify_work()
    elif args.action == "maintenance":
        result = request("GET", "/api/menus", expected=503)[0]
    elif args.action == "menu":
        _, _, first = request("GET", "/api/menus")
        _, _, second = request("GET", "/api/menus")
        result = {"first_cache": first["cache"], "second_cache": second["cache"]}
    elif args.action.startswith("cache-"):
        result = cache(args.action.removeprefix("cache-"))
    elif args.action == "hold":
        result = hold()
    elif args.action == "privileges":
        result = privileges()
    elif args.action == "fence-check":
        result = verify_fence()
    else:
        result = writer()
    print("FIXTURE_RESULT=" + json.dumps(result, ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
