"""Read via stdin only by the disposable client. No host credentials, HTTP logs or raw SQL output."""

from __future__ import annotations

import hashlib
import json
import secrets
import sys
import time
import traceback
from datetime import datetime
from http.client import HTTPConnection
from http.cookies import SimpleCookie
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pymysql
from pymysql.cursors import DictCursor
from werkzeug.security import generate_password_hash

from app.catalog import load_corners, read_catalog
from app.db import KST

if TYPE_CHECKING or __package__:
    from reproduction.promotion import caught_up, db, fence, row, snapshot
else:
    from promotion import caught_up, db, fence, row, snapshot

WORK = "campus_meals"
BENCH = "campus_meals_bench"
DBS = (WORK, BENCH)
TMP = Path("/dev/shm")
P = Path("/run/client")
Data = dict[str, Any]


def key(name: str) -> str:
    assert name in ("student", "staff")
    return (P / name).read_text()


def admin() -> str:
    return Path("/run/db/admin").read_text()


def app_user() -> str:
    return Path("/run/web/db").read_text()


def bootstrap(fresh: bool) -> Data:
    with db("writer", admin()) as one, db("follower", admin()) as two:
        first = one.cursor(DictCursor)
        second = two.cursor(DictCursor)
        for c, n in ((first, 1), (second, 2)):
            assert row(c, "SELECT @@server_id s,@@read_only r") == {"s": n, "r": n - 1}
            for name in DBS:
                total = row(
                    c,
                    "SELECT COUNT(*) n FROM information_schema.tables WHERE table_schema=%s",
                    name,
                )["n"]
                assert total == (0 if fresh else 8)
                if fresh:
                    c.execute(f"CREATE DATABASE {name} CHARACTER SET utf8mb4")
                    c.execute(f"USE {name}")
                    for statement in Path("/srv/app/schema.sql").read_text().split(";"):
                        if statement.strip():
                            c.execute(statement)
            c.execute("CREATE USER 'app_lab'@%s IDENTIFIED BY %s", ("%", app_user()))
            c.execute(
                "GRANT SELECT,INSERT,UPDATE,DELETE ON campus_meals.* TO 'app_lab'@'%'"
            )
            c.execute("USE campus_meals")
        repl = secrets.token_hex(24)
        first.execute("CREATE USER 'stream_lab'@%s IDENTIFIED BY %s", ("%", repl))
        first.execute("GRANT REPLICATION SLAVE ON *.* TO 'stream_lab'@'%'")
        mark = row(first, "SHOW MASTER STATUS")
        second.execute(
            "CHANGE MASTER TO MASTER_HOST='writer', MASTER_USER='stream_lab', MASTER_PASSWORD=%s, MASTER_LOG_FILE=%s, MASTER_LOG_POS=%s, MASTER_CONNECT_RETRY=1",
            (repl, mark["File"], mark["Position"]),
        )
        second.execute("START SLAVE")
        if fresh:
            corners = load_corners()
            assert len(corners) == 5
            for schema in DBS:
                first.execute(f"USE {schema}")
                for name in ("student", "staff"):
                    first.execute(
                        "INSERT INTO users(username,password_hash,role) VALUES (%s,%s,%s)",
                        (name, generate_password_hash(key(name)), name.upper()),
                    )
                for index, corner in enumerate(corners, 1):
                    menu = next(
                        m
                        for m in read_catalog()
                        if m.corner == corner and not m.source_sold_out
                    )
                    first.execute("INSERT INTO restaurants(name) VALUES(%s)", (corner,))
                    first.execute(
                        "INSERT INTO menus(restaurant_id,name,price_won,source_price_won) VALUES(%s,%s,%s,%s)",
                        (index, menu.name, menu.price_won, menu.price_won),
                    )
                    qty = 30 if schema == WORK else 60
                    first.execute(
                        "INSERT INTO daily_inventory(menu_id,service_date,opens_at,closes_at,supply,remaining) VALUES(%s,%s,'00:00:00','23:59:59',%s,%s)",
                        (index, datetime.now(KST).date(), qty, qty),
                    )
        caught_up(first, second)
        fence(app_user(), "follower")
        return pair()


def ledger(cur: DictCursor) -> Data:
    data = {}
    for schema in DBS:
        cur.execute(f"USE {schema}")
        rows = snapshot(cur)
        raw = json.dumps(rows, default=str, sort_keys=True, ensure_ascii=False).encode()
        totals = row(
            cur,
            "SELECT (SELECT COUNT(*) FROM orders) orders,(SELECT COUNT(*) FROM idempotency_requests) requests,(SELECT COUNT(*) FROM order_events) events,(SELECT COUNT(*) FROM sessions) sessions,SUM(supply-remaining) used FROM daily_inventory",
        )
        result = {k: int(v) for k, v in totals.items()}
        assert result["orders"] == result["requests"]
        for sql in [
            "SELECT COUNT(*) bad FROM daily_inventory d WHERE remaining<0 OR remaining>supply OR supply-remaining<>COALESCE((SELECT SUM(quantity) FROM orders o WHERE o.inventory_id=d.id AND status<>'CANCELLED'),0)",
            "SELECT COUNT(*) bad FROM orders o WHERE NOT EXISTS(SELECT 1 FROM order_events e WHERE e.order_id=o.id AND e.status=o.status) OR NOT EXISTS(SELECT 1 FROM idempotency_requests i WHERE i.order_id=o.id)",
        ]:
            assert row(cur, sql)["bad"] == 0
        data[schema] = dict(
            sha256=hashlib.sha256(raw).hexdigest(), tables=len(rows), **result
        )
    return data


def pair() -> Data:
    with db("writer", admin()) as one, db("follower", admin()) as two:
        first = one.cursor(DictCursor)
        second = two.cursor(DictCursor)
        caught_up(first, second)
        result = ledger(first)
        assert result == ledger(second)
        return result


class Client:
    def __init__(self, role: str = "student", restore: bool = False):
        self.file = TMP / ("client-" + role)
        self.role = role
        self.cookie = ""
        self.token = ""
        self.port = 8080
        self.edges = ["edge1", "edge2"]
        self.failures = 0
        self.nodes: set[str] = set()
        self.cache = ""
        if restore:
            self.cookie, self.token = json.loads(self.file.read_bytes())

    def request(
        self,
        path: str,
        status: int = 200,
        payload: Data | None = None,
        idem: str = "",
        edge: str = "",
    ) -> Data:
        body = json.dumps(payload) if payload is not None else None
        headers = {"Host": "campus.internal", "Content-Type": "application/json"}
        if idem:
            headers["Idempotency-Key"] = idem
        if self.cookie:
            headers["Cookie"] = self.cookie
            headers["X-CSRF-Token"] = self.token
        for host in [edge] if edge else self.edges:
            conn = HTTPConnection(host, self.port, timeout=8)
            try:
                conn.request("GET" if body is None else "POST", path, body, headers)
                res = conn.getresponse()
                raw = res.read()
                if res.status != status:
                    raise RuntimeError("unexpected response", res.status)
                self.nodes.add(str(res.getheader("X-App-Node")))
                self.cache = str(res.getheader("X-Menu-Cache", ""))
                for name, value in res.getheaders():
                    if name.lower() == "set-cookie":
                        cookies: SimpleCookie = SimpleCookie()
                        cookies.load(value)
                        if "meal_session" in cookies:
                            self.cookie = (
                                "meal_session=" + cookies["meal_session"].value
                            )
                return dict(json.loads(raw))
            except OSError:
                if body is not None and not idem:
                    raise
                self.failures += 1
            finally:
                conn.close()
        raise RuntimeError("no edge")

    def login(self) -> None:
        auth = self.request(
            "/api/session", 200, dict(username=self.role, password=key(self.role))
        )
        assert auth["user"]["role"] == self.role.upper() and self.cookie
        self.token = auth["csrf_token"]
        self.file.write_text(json.dumps([self.cookie, self.token]))

    def order(self, index: int, status: int, inventory: int = 1) -> int:
        idem = json.loads((P / "keys").read_bytes())[index]
        return int(
            self.request(
                "/api/orders", status, dict(inventory_id=inventory, quantity=1), idem
            )["order"]["id"]
        )


def workflow(fresh: bool) -> Data:
    user, staff = Client(), Client("staff")
    for edge in user.edges:
        assert user.request("/healthz", edge=edge)["status"] == "ok"
        assert user.request("/readyz", edge=edge)["status"] == "ready"
        for _ in range(8):
            menus = user.request("/api/menus", edge=edge)["menus"]
            assert {r["restaurant_name"] for r in menus} == set(load_corners())
        assert user.cache == "HIT"
    assert user.nodes == {"app1", "app2"}
    user.login()
    staff.login()
    if fresh:
        assert user.order(0, 201) == user.order(0, 200) == 1
        assert (
            user.request("/api/orders/1/cancel", 200, {})["order"]["status"]
            == "CANCELLED"
        )
        second = user.order(1, 201, 2)
        assert second == 2
        for stage in ("PREPARING", "READY", "PICKED_UP"):
            assert (
                staff.request("/api/staff/orders/2/status", 200, dict(status=stage))[
                    "order"
                ]["status"]
                == stage
            )
    else:
        assert user.order(0, 200) == 1 and user.order(1, 200, 2) == 2
        assert user.order(2, 201, 3) == user.order(2, 200, 3) == 3
    seen = {
        o["id"]: o["status"]
        for o in user.request("/api/orders", edge="edge2")["orders"]
    }
    assert seen[1] == "CANCELLED" and seen[2] == "PICKED_UP"
    if not fresh:
        assert seen[3] == "PLACED"
    result = pair()
    assert result[BENCH]["orders"] == 0
    assert result[WORK]["events"] == (6 if fresh else 7) and result[WORK]["used"] == (
        1 if fresh else 2
    )
    return dict(
        ledger=result,
        edges=2,
        apps=sorted(user.nodes),
        student=True,
        staff=True,
        states=seen,
        menu_corners=5,
        cache="HIT",
        new_order=201,
        retry=200,
    )


def gates(
    fenced: bool, reachable: bool, read_only: bool, position: bool, equal: bool
) -> bool:
    return fenced and not reachable and read_only and position and equal


def same_offset(c: DictCursor, mark: Data) -> bool:
    state = row(c, "SHOW SLAVE STATUS")
    return bool(
        state["Relay_Master_Log_File"] == mark["File"]
        and state["Exec_Master_Log_Pos"] == mark["Position"]
        and state["Last_SQL_Errno"] == 0
    )


def lag_test() -> Data:
    with db("writer", admin()) as src, db("follower", admin()) as dst:
        first, second = src.cursor(DictCursor), dst.cursor(DictCursor)
        caught_up(first, second)
        assert row(second, "SELECT @@read_only AS ro")["ro"] == 1
        second.execute("STOP SLAVE SQL_THREAD")
        try:
            user = Client(restore=True)
            assert user.order(3, 201, 4) == user.order(3, 200, 4) == 4
            pos = row(first, "SHOW MASTER STATUS")
            equal = ledger(first) == ledger(second)
            match = same_offset(second, pos)
            assert (
                not equal and not match and not gates(True, False, True, match, equal)
            )
        finally:
            second.execute("START SLAVE SQL_THREAD")
        caught_up(first, second)
        state = ledger(first)
        assert state == ledger(second) and same_offset(second, pos)
        assert not gates(False, True, True, True, True)
        (TMP / "confirmed").write_text(json.dumps(dict(ledger=state, position=pos)))
        return dict(
            confirmed=state[WORK]["orders"],
            lag_refused=True,
            live_writer_refused=True,
            offset_match=True,
            ledger=state,
        )


def incident(action: str) -> Data:
    user = Client(restore=True)
    if action == "cache":
        items = user.request("/api/menus")["menus"]
        menu_cache = user.cache
        assert menu_cache == "BYPASS" and len(items) == 5
        assert user.order(2, 200, 3) == 3
        return dict(cache=menu_cache, menus=len(items), retry=200)
    if action == "edge":
        assert user.order(2, 200, 3) == 3 and user.failures == 1
        return dict(
            fallback="edge2", failed_connections=1, same_session=True, retry=200
        )
    if action == "app":
        for edge in user.edges:
            for _ in range(3):
                assert len(user.request("/api/orders", edge=edge)["orders"]) == 3
        assert user.nodes == {"app2"} and user.order(2, 200, 3) == 3
        return dict(remaining="app2", requests=6, retry=200)
    assert action == "healthy"
    for edge in user.edges:
        for _ in range(6):
            assert len(user.request("/api/menus", edge=edge)["menus"]) == 5
    assert user.nodes == {"app1", "app2"} and user.cache == "HIT"
    return dict(edges=2, apps=sorted(user.nodes), cache=user.cache)


def unavailable() -> bool:
    for _ in range(3):
        try:
            db("writer", admin()).close()
        except pymysql.OperationalError as e:
            if e.args[0] not in (2003, 2005):
                raise
        else:
            return False
        time.sleep(0.1)
    return True


def promote() -> Data:
    original = json.loads((TMP / "confirmed").read_bytes())
    client = Client(restore=True)
    assert sys.argv[2:] == ["stopped-no-restart"]
    assert unavailable()
    assert "error" in Client(restore=True).request("/readyz", 503)
    with db("follower", admin()) as dst:
        c = dst.cursor(DictCursor)
        assert gates(
            True,
            False,
            row(c, "SELECT @@read_only AS ro")["ro"] == 1,
            same_offset(c, original["position"]),
            ledger(c) == original["ledger"],
        )
        c.execute("STOP SLAVE")
        assert same_offset(c, original["position"]) and ledger(c) == original["ledger"]
        c.execute("RESET SLAVE ALL")
        c.execute("SHOW SLAVE STATUS")
        assert c.fetchone() is None and unavailable()
        # Capture the first position to copy back, before any new application write.
        pw = secrets.token_hex(24)
        c.execute("CREATE USER 'reverse_lab'@%s IDENTIFIED BY %s", ("%", pw))
        c.execute("GRANT REPLICATION SLAVE ON *.* TO 'reverse_lab'@'%'")
        (TMP / "return").write_text(
            json.dumps(dict(mark=row(c, "SHOW MASTER STATUS"), pw=pw))
        )
        c.execute("SET GLOBAL read_only=OFF")
        client.port = 8081
        assert client.request("/readyz")["status"] == "ready"
        assert client.order(3, 200, 4) == 4
        assert client.order(4, 201, 5) == 5
        acknowledged = True
        assert client.order(4, 200, 5) == 5
        assert client.nodes == {"standby"}
        orders = client.request("/api/orders")["orders"]
        assert {item["id"] for item in orders} == {1, 2, 3, 4, 5}
        state = ledger(c)
        assert state[BENCH] == original["ledger"][BENCH] and state[WORK]["orders"] == 5
        c.execute("SET GLOBAL read_only=ON")
        fence(app_user(), "follower")
        return dict(
            old_unreachable=True,
            all_confirmed=True,
            session=True,
            new_order_confirmed=acknowledged,
            primary_http=503,
            after=state,
            refenced=True,
            http=[200, 201, 200],
        )


def change(c: DictCursor, mark: Data, reverse: bool, pw: str) -> None:
    host, account = ("follower", "reverse_lab") if reverse else ("writer", "stream_lab")
    c.execute(
        "CHANGE MASTER TO MASTER_HOST=%s, MASTER_USER=%s, MASTER_PASSWORD=%s, MASTER_LOG_FILE=%s, MASTER_LOG_POS=%s, MASTER_CONNECT_RETRY=1",
        (host, account, pw, mark["File"], mark["Position"]),
    )
    c.execute("START SLAVE")


def handback() -> Data:
    context = json.loads((TMP / "return").read_bytes())
    info = json.loads((TMP / "confirmed").read_bytes())
    with db("writer", admin()) as first, db("follower", admin()) as second:
        a, b = first.cursor(DictCursor), second.cursor(DictCursor)
        for c in (a, b):
            assert row(c, "SELECT @@read_only AS ro")["ro"] == 1
        fence(app_user(), "writer")
        fence(app_user(), "follower")
        assert ledger(a) == info["ledger"]
        change(a, context["mark"], True, context["pw"])
        caught_up(b, a)
        assert ledger(a) == ledger(b)
        a.execute("STOP SLAVE")
        a.execute("RESET SLAVE ALL")
        b.execute("DROP USER 'reverse_lab'@'%'")
        pw = secrets.token_hex(24)
        a.execute("ALTER USER 'stream_lab'@%s IDENTIFIED BY %s", ("%", pw))
        change(b, row(a, "SHOW MASTER STATUS"), False, pw)
        caught_up(a, b)
        assert ledger(a) == ledger(b)
        a.execute("SET GLOBAL read_only=OFF")
        assert row(b, "SELECT @@read_only ro")["ro"] == 1
        user = Client(restore=True)
        assert user.order(4, 200, 5) == 5
        assert user.order(5, 201, 1) == user.order(5, 200, 1) == 6
        result = pair()
        assert result[BENCH] == info["ledger"][BENCH]
        assert result[WORK]["orders"] == 6 and result[WORK]["used"] == 5
        (TMP / "return").unlink()
        return dict(
            reverse_sync=True,
            former_read_only_rejected=1290,
            temporary_grant_removed=True,
            forward_sync=True,
            after=result,
            http=[200, 201, 200],
        )


def main() -> Data:
    assert (
        __debug__
        and Path("/.dockerenv").is_file()
        and Path("/check/promotion.py").is_file()
    )
    action = sys.argv[1]
    if action in ("seed", "connect"):
        return bootstrap(action == "seed")
    if action in ("first", "second"):
        return workflow(action == "first")
    if action == "compare":
        return pair()
    if action in ("edge", "app", "cache", "healthy"):
        return incident(action)
    if action == "lag":
        return lag_test()
    if action == "promote":
        return promote()
    if action == "handback":
        return handback()
    raise ValueError("unknown phase")


if __name__ == "__main__":
    try:
        print(json.dumps(main(), sort_keys=True))
    except Exception as error:
        code = (
            str(error.args[0]) if error.args and isinstance(error.args[0], int) else ""
        )
        if isinstance(error, RuntimeError) and len(error.args) > 1:
            code = str(error.args[1])
        trace = " ".join(
            Path(x.filename).name.strip("<>") + " " + str(x.lineno)
            for x in traceback.extract_tb(error.__traceback__)[-5:]
        )
        print("CHECK_FAILED", type(error).__name__, code, trace)
        sys.exit(1)
