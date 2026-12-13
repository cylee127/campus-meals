"""Exercise a planned, fenced database switchover only inside verify-promotion.sh."""

import json
import logging
import os
import secrets
import sys
import time
import traceback
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pymysql
from pymysql.connections import Connection
from pymysql.cursors import DictCursor
from werkzeug.security import generate_password_hash

from app import create_app
from app.db import KST


def db(node: str, admin: str) -> Connection:
    if node not in {"writer", "follower"} or not Path("/.dockerenv").is_file():
        raise RuntimeError("only disposable Docker aliases are supported")
    return pymysql.connect(
        host=node,
        user="root",
        password=admin,
        autocommit=True,
        cursorclass=DictCursor,
        connect_timeout=3,
        read_timeout=15,
        write_timeout=5,
    )


def row(cur: DictCursor, sql: str, *args: object) -> dict[str, Any]:
    cur.execute(sql, args)
    result = cur.fetchone()
    assert result is not None
    return dict(result)


def setup(writer: DictCursor, replica: DictCursor, password: str) -> None:
    # Only non-privileged accounts may exercise application writes.
    for cur, sid in ((writer, 1), (replica, 2)):
        info = row(cur, "SELECT @@server_id sid, @@read_only ro")
        assert (info["sid"], info["ro"]) == (sid, sid - 1)
        cur.execute("CREATE DATABASE campus_meals CHARACTER SET utf8mb4")
        cur.execute("USE campus_meals")
        for statement in Path("/srv/app/schema.sql").read_text().split(";"):
            if statement.strip():
                cur.execute(statement)
        cur.execute("CREATE USER 'app_lab'@%s IDENTIFIED BY %s", ("%", password))
        cur.execute(
            "GRANT SELECT,INSERT,UPDATE,DELETE ON campus_meals.* TO 'app_lab'@'%'"
        )
    replica_pw = secrets.token_hex(24)
    writer.execute("CREATE USER 'stream_lab'@%s IDENTIFIED BY %s", ("%", replica_pw))
    writer.execute("GRANT REPLICATION SLAVE ON *.* TO 'stream_lab'@'%'")
    pos = row(writer, "SHOW MASTER STATUS")
    replica.execute(
        "CHANGE MASTER TO MASTER_HOST='writer', MASTER_USER='stream_lab', "
        "MASTER_PASSWORD=%s, MASTER_LOG_FILE=%s, MASTER_LOG_POS=%s, MASTER_CONNECT_RETRY=1",
        (replica_pw, pos["File"], pos["Position"]),
    )
    replica.execute("START SLAVE")


def caught_up(writer: DictCursor, replica: DictCursor) -> None:
    pos = row(writer, "SHOW MASTER STATUS")
    for _ in range(70):
        info = row(replica, "SHOW SLAVE STATUS")
        if info["Slave_IO_Running"] == info["Slave_SQL_Running"] == "Yes":
            break
        time.sleep(0.1)
    assert info["Slave_IO_Running"] == info["Slave_SQL_Running"] == "Yes"
    waited = row(
        replica, "SELECT MASTER_POS_WAIT(%s,%s,10) waited", pos["File"], pos["Position"]
    )
    assert waited["waited"] is not None and waited["waited"] >= 0
    info = row(replica, "SHOW SLAVE STATUS")
    assert (
        info["Relay_Master_Log_File"] == pos["File"]
        and info["Exec_Master_Log_Pos"] == pos["Position"]
    )
    assert info["Last_IO_Errno"] == info["Last_SQL_Errno"] == 0


def snapshot(cur: DictCursor) -> list[object]:
    tables = (
        "users",
        "sessions",
        "restaurants",
        "menus",
        "daily_inventory",
        "orders",
        "idempotency_requests",
        "order_events",
    )
    data: list[object] = []
    for table in tables:
        cur.execute(f"SELECT * FROM {table} ORDER BY 1,2")
        data.append(cur.fetchall())
    return data


def fence(password: str, node: str) -> None:
    with (
        pymysql.connect(
            host=node,
            database="campus_meals",
            user="app_lab",
            password=password,
            connect_timeout=2,
        ) as c,
        c.cursor() as cur,
    ):
        try:
            cur.execute("UPDATE daily_inventory SET remaining=remaining WHERE id=1")
        except pymysql.MySQLError as err:
            if err.args[0] == 1290:
                return
            raise
        raise RuntimeError("database was not fenced")


def perform() -> dict[str, Any]:
    if not __debug__ or not Path("/probe.py").exists():
        raise RuntimeError("run the isolated harness with assertions enabled")
    root = os.environ.pop("MARIADB_ROOT_PASSWORD")
    login, password, key = (
        secrets.token_hex(24),
        secrets.token_hex(24),
        secrets.token_hex(16),
    )
    now = datetime.now(KST).replace(hour=12, minute=0, second=0, microsecond=0)
    app = create_app(
        dict(
            DB_HOST="writer",
            DB_NAME="campus_meals",
            DB_USER="app_lab",
            DB_PASSWORD=password,
            DB_PASSWORD_FILE="",
            SESSION_COOKIE_SECURE=False,
            REDIS_URL="redis://cache:6379/0",
            NOW=lambda: now,
            TESTING=True,
        )
    )
    client = app.test_client()
    first = db("writer", root)
    second = db("follower", root)
    writer = first.cursor(DictCursor)
    replica = second.cursor(DictCursor)
    setup(writer, replica, password)
    writer.execute(
        "INSERT INTO users(username,password_hash,role) VALUES ('student',%s,'STUDENT')",
        (generate_password_hash(login),),
    )
    writer.execute(
        "INSERT INTO restaurants(name) VALUES (%s)", (app.config["ACTIVE_CORNERS"][0],)
    )
    writer.execute(
        "INSERT INTO menus(restaurant_id,name,price_won) VALUES(1,'fixture',5000)"
    )
    writer.execute(
        "INSERT INTO daily_inventory(menu_id,service_date,supply,remaining) VALUES(1,%s,30,30)",
        (now.date(),),
    )
    caught_up(writer, replica)
    fence(password, "follower")
    auth = client.post("/api/session", json={"username": "student", "password": login})
    assert auth.status_code == 200
    token = auth.get_json()["csrf_token"]

    def order(k: str, code: int) -> int:
        resp = client.post(
            "/api/orders",
            json=dict(inventory_id=1, quantity=1),
            headers={"X-CSRF-Token": token, "Idempotency-Key": k},
        )
        assert resp.status_code == code
        return int(resp.get_json()["order"]["id"])

    previous = order(key, 201)
    start = time.monotonic()
    writer.execute("SET GLOBAL read_only=ON")
    fence(password, "writer")
    caught_up(writer, replica)
    ledger = snapshot(writer)
    assert ledger == snapshot(replica)
    first.close()
    synced = time.monotonic()
    Path("/tmp/fenced").touch()
    while not Path("/tmp/was-stopped").is_file():
        if time.monotonic() - synced > 40:
            raise TimeoutError("old writer not stopped")
        time.sleep(0.05)
    try:
        db("writer", root).close()
    except pymysql.OperationalError as exc:
        assert exc.args[0] in (2003, 2005)
    else:
        raise RuntimeError("old writer reachable")
    assert (
        row(replica, "SELECT @@read_only ro")["ro"] == 1 and snapshot(replica) == ledger
    )
    replica.execute("STOP SLAVE")
    replica.execute("RESET SLAVE ALL")
    replica.execute("SHOW SLAVE STATUS")
    assert replica.fetchone() is None
    replica.execute("SET GLOBAL read_only=OFF")
    assert row(replica, "SELECT @@read_only ro")["ro"] == 0
    app.config["DB_HOST"] = "follower"
    assert client.get("/readyz").status_code == 200
    assert order(key, 200) == previous
    new = secrets.token_hex(16)
    fresh = order(new, 201)
    resumed = time.monotonic()
    assert fresh != previous and order(new, 200) == fresh
    assert {o["id"] for o in client.get("/api/orders").get_json()["orders"]} == {
        previous,
        fresh,
    }
    counts = row(
        replica,
        "SELECT (SELECT COUNT(*) FROM orders) AS orders, "
        "(SELECT COUNT(*) FROM order_events) AS events, "
        "(SELECT COUNT(DISTINCT order_id) FROM idempotency_requests) AS requests, "
        "(SELECT COUNT(*) FROM sessions) AS sessions, supply, remaining FROM daily_inventory WHERE id=1",
    )
    assert counts == dict(
        orders=2, events=2, requests=2, sessions=1, supply=30, remaining=28
    )
    second.close()
    return dict(
        status="PASS",
        utc=datetime.now(UTC).isoformat(),
        scope="local Docker / controlled switchover / Flask test client",
        sync_s=round(synced - start, 3),
        fence_to_new_201_s=round(resumed - start, 3),
        prior_replica_read_only=True,
        old_primary_denied=1290,
        positions_equal=True,
        verified_tables=8,
        writer_stopped_and_unreachable=True,
        session_preserved=True,
        confirmed_before=1,
        confirmed_lost=0,
        http_codes=[201, 200, 201, 200],
        final=counts,
    )


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    try:
        print(json.dumps(perform(), sort_keys=True))
    except Exception as exc:
        print(
            "STOP",
            type(exc).__name__,
            [
                (Path(x.filename).name, x.lineno)
                for x in traceback.extract_tb(exc.__traceback__)
            ][-5:],
            file=sys.stderr,
        )
        sys.exit(1)
